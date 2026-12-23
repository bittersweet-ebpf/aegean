// SPDX-License-Identifier: GPL-2.0
/*
 * Phase 3b: High-risk isolated function return override & livepatch boundary.
 *
 * - AEGEAN_HOOK_FMOD_RET : dynamic, revertible ftrace IPMODIFY short-circuit
 *   (surpasses eBPF fmod_ret — works on any allowed ftrace-able function, not
 *   restricted to ALLOW_ERROR_INJECTION, and unloads cleanly on rmmod).
 * - aegean_klp_enable()  : safety-checked wrapper over klp_enable_patch() for
 *   full livepatch modules (MODULE_INFO(livepatch, "Y")).
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/ftrace.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "internal.h"

static atomic64_t stat_fmod_calls     = ATOMIC64_INIT(0);
static atomic64_t stat_fmod_overrides = ATOMIC64_INIT(0);
static atomic64_t stat_klp_enabled    = ATOMIC64_INIT(0);

/*
 * Explicit safety denylist: forbid patching Aegean itself, ftrace/klp/RCU/
 * scheduler/locking core primitives to prevent instant self-recursion or
 * unrecoverable kernel livelocks.
 */
static const char * const fmod_denied_prefixes[] = {
	"aegean_",
	"ftrace_",
	"__fentry__",
	"klp_",
	"rcu_",
	"__rcu_",
	"percpu_ref_",
	"printk",
	"_printk",
	"vprintk",
	"panic",
	"schedule",
	"__schedule",
	"mutex_",
	"_raw_spin_",
	"queued_spin_",
	"preempt_",
};

static bool aegean_fmod_symbol_allowed(const char *sym)
{
	size_t i;

	if (!sym || !sym[0])
		return false;

	/* Reject wildcards / multi-symbol lists for IPMODIFY safety */
	if (strchr(sym, '*') || strchr(sym, '?') || strchr(sym, ','))
		return false;

	for (i = 0; i < ARRAY_SIZE(fmod_denied_prefixes); i++) {
		if (strncmp(sym, fmod_denied_prefixes[i],
			    strlen(fmod_denied_prefixes[i])) == 0)
			return false;
	}
	return true;
}

/*
 * Pure C, compiler-generated return stub:
 *  - notrace: never triggers ftrace recursion
 *  - noinline: stable address for IPMODIFY jump target
 *  - conforms natively to CONFIG_MITIGATION_RETHUNK, objtool, and IBT
 */
static noinline notrace long aegean_fmod_return_val(long val)
{
	return val;
}

struct aegean_fmod_priv {
	struct ftrace_ops   ops;
	struct aegean_slot *slot;
};

static void notrace aegean_fmod_cb(unsigned long ip, unsigned long parent_ip,
				   struct ftrace_ops *op,
				   struct ftrace_regs *fregs)
{
	struct aegean_fmod_priv *priv =
		container_of(op, struct aegean_fmod_priv, ops);
	struct aegean_slot *slot = priv->slot;
	struct pt_regs *regs = ftrace_get_regs(fregs);
	struct aegean_cb_chain *chain;
	struct aegean_fmod_ctx ctx = {
		.ip          = ip,
		.regs        = regs,
		.override_ret = 0,
		.do_override = false,
	};
	int arg_i;
	u32 i;

	if (regs) {
		for (arg_i = 0; arg_i < 6; arg_i++)
			ctx.args[arg_i] = regs_get_kernel_argument(regs, arg_i);
	}

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (cb->fmod_ret.on_call &&
			    aegean_scope_matches_current(&cb->scope)) {
				aegean_slot_inc_calls(slot);
				atomic64_inc(&stat_fmod_calls);
				cb->fmod_ret.on_call(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
			if (ctx.do_override)
				break;
		}
	}
	rcu_read_unlock();

	if (ctx.do_override && regs) {
		atomic64_inc(&stat_fmod_overrides);
#if defined(CONFIG_X86_64)
		regs->di = (unsigned long)ctx.override_ret;
#elif defined(CONFIG_ARM64)
		regs->regs[0] = (unsigned long)ctx.override_ret;
#endif
		ftrace_regs_set_instruction_pointer(
			fregs, (unsigned long)aegean_fmod_return_val);
	}
}

static int fmod_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->fmod_ret.symbol || !desc->fmod_ret.symbol[0] ||
	    !desc->fmod_ret.on_call)
		return -EINVAL;
	if (strnlen(desc->fmod_ret.symbol, 128) >= 128)
		return -ENAMETOOLONG;
	if (!aegean_fmod_symbol_allowed(desc->fmod_ret.symbol))
		return -EPERM;
	return 0;
}

static int fmod_init_cb(struct aegean_active_cb *cb,
			const struct aegean_hook_desc *desc)
{
	cb->fmod_ret.on_call = desc->fmod_ret.on_call;
	return 0;
}

static int fmod_init_slot(struct aegean_slot *slot,
			  const struct aegean_hook_desc *desc)
{
	strscpy(slot->target_sym, desc->fmod_ret.symbol,
		sizeof(slot->target_sym));
	return 0;
}

static bool fmod_target_matches(const struct aegean_slot *slot,
				const struct aegean_hook_desc *desc)
{
	return desc->fmod_ret.symbol &&
	       strcmp(slot->target_sym, desc->fmod_ret.symbol) == 0;
}

static void fmod_format_target(const struct aegean_slot *slot,
			       struct seq_file *m)
{
	seq_printf(m, "fmod=%-16s", slot->target_sym);
}

static int fmod_attach(struct aegean_slot *slot)
{
	struct aegean_fmod_priv *priv;
	int err;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->slot      = slot;
	priv->ops.func  = aegean_fmod_cb;
	priv->ops.flags = FTRACE_OPS_FL_SAVE_REGS |
			  FTRACE_OPS_FL_IPMODIFY |
			  FTRACE_OPS_FL_RECURSION;

	err = ftrace_set_filter(&priv->ops, (unsigned char *)slot->target_sym,
				strlen(slot->target_sym), 1);
	if (err) {
		kfree(priv);
		return err;
	}

	err = register_ftrace_function(&priv->ops);
	if (err) {
		ftrace_set_filter(&priv->ops, NULL, 0, 1);
		kfree(priv);
		return err;
	}

	slot->backend_priv = priv;
	pr_info("fmod_ret attached to '%s'\n", slot->target_sym);
	return 0;
}

static void fmod_detach(struct aegean_slot *slot)
{
	struct aegean_fmod_priv *priv = slot->backend_priv;

	if (!priv)
		return;
	slot->backend_priv = NULL;
	unregister_ftrace_function(&priv->ops);
	ftrace_set_filter(&priv->ops, NULL, 0, 1);
	synchronize_rcu();
	pr_info("fmod_ret cleanly reverted '%s'\n", slot->target_sym);
	kfree(priv);
}

static void fmod_dump(struct seq_file *m)
{
	seq_puts(m, "[Fmod_ret / Livepatch Backend]\n");
	seq_printf(m, "  fmod_calls=%-10lld fmod_overrides=%-10lld klp_enabled=%lld\n",
		   atomic64_read(&stat_fmod_calls),
		   atomic64_read(&stat_fmod_overrides),
		   atomic64_read(&stat_klp_enabled));
}

static const struct aegean_backend_ops fmod_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_FMOD_RET,
	.name           = "FMOD_RET",
	.validate       = fmod_validate,
	.init_cb        = fmod_init_cb,
	.init_slot      = fmod_init_slot,
	.target_matches = fmod_target_matches,
	.attach         = fmod_attach,
	.detach         = fmod_detach,
	.format_target  = fmod_format_target,
	.dump           = fmod_dump,
};

/* ==================== Safe klp_enable_patch() wrapper ==================== */

int aegean_klp_enable(struct klp_patch *patch)
{
#if IS_ENABLED(CONFIG_LIVEPATCH)
	struct klp_object *obj;
	struct klp_func *func;
	int err;

	if (!patch || !patch->mod || !patch->objs)
		return -EINVAL;

	klp_for_each_object_static(patch, obj) {
		if (!obj->funcs)
			continue;
		klp_for_each_func_static(obj, func) {
			if (!aegean_fmod_symbol_allowed(func->old_name)) {
				pr_warn("klp denied unsafe symbol '%s'\n",
					func->old_name ?: "(null)");
				return -EPERM;
			}
		}
	}

	err = klp_enable_patch(patch);
	if (!err)
		atomic64_inc(&stat_klp_enabled);
	return err;
#else
	return -EOPNOTSUPP;
#endif
}
EXPORT_SYMBOL_GPL(aegean_klp_enable);

int aegean_klp_init(void)
{
	return aegean_backend_register(&fmod_backend);
}

void aegean_klp_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_FMOD_RET);
	rcu_barrier();
}
