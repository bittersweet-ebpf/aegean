// SPDX-License-Identifier: GPL-2.0
/*
 * Phase 3a: Full-spectrum stock-kernel tracing & profiling backends (zero eBPF):
 *  - AEGEAN_HOOK_TRACEPOINT : generic static/raw writable tracepoint
 *  - AEGEAN_HOOK_FTRACE     : fentry + glob/multi-function tracing
 *  - AEGEAN_HOOK_KPROBE     : kprobe & kretprobe (entry + return)
 *  - AEGEAN_HOOK_PERF       : per-CPU PMU / software counter profiling
 *  - AEGEAN_HOOK_UPROBE     : userspace uprobe & uretprobe
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/cpumask.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/ftrace.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/namei.h>
#include <linux/perf_event.h>
#include <linux/ptrace.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/smp.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <linux/uprobes.h>

#include "internal.h"

static atomic64_t stat_tp_hits     = ATOMIC64_INIT(0);
static atomic64_t stat_ftrace_hits = ATOMIC64_INIT(0);
static atomic64_t stat_kprobe_hits = ATOMIC64_INIT(0);
static atomic64_t stat_perf_hits   = ATOMIC64_INIT(0);
static atomic64_t stat_uprobe_hits = ATOMIC64_INIT(0);

static inline void aegean_extract_kargs(struct pt_regs *regs,
					unsigned long args[6])
{
	int i;

	if (unlikely(!regs)) {
		memset(args, 0, sizeof(unsigned long) * 6);
		return;
	}
	for (i = 0; i < 6; i++)
		args[i] = regs_get_kernel_argument(regs, i);
}

/* ==================== 1. AEGEAN_HOOK_TRACEPOINT ==================== */

struct aegean_tp_find_ctx {
	const char        *name;
	struct tracepoint *tp;
};

struct aegean_tp_priv {
	struct tracepoint  *tp;
	struct aegean_slot *slot;
};

static void aegean_tp_find_cb(struct tracepoint *tp, void *priv)
{
	struct aegean_tp_find_ctx *ctx = priv;

	if (!ctx->tp && strcmp(tp->name, ctx->name) == 0)
		ctx->tp = tp;
}

/*
 * 6-register-argument ABI trampoline: (data, a0..a4) stay entirely in CPU
 * registers on x86_64/arm64 and never read caller stack slots even for
 * tracepoints with fewer arguments.
 */
static void notrace aegean_tp_trampoline(void *data,
					 unsigned long a0, unsigned long a1,
					 unsigned long a2, unsigned long a3,
					 unsigned long a4)
{
	struct aegean_tp_priv *priv = data;
	struct aegean_slot *slot = priv->slot;
	struct aegean_cb_chain *chain;
	struct aegean_tp_ctx ctx = {
		.tp_name = slot->target_sym,
		.args    = { a0, a1, a2, a3, a4 },
		.cpu     = raw_smp_processor_id(),
		.pid     = current ? (u32)current->pid : 0,
	};
	u32 i;

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (cb->tracepoint.on_event &&
			    aegean_scope_matches_current(&cb->scope)) {
				aegean_slot_inc_calls(slot);
				atomic64_inc(&stat_tp_hits);
				cb->tracepoint.on_event(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
}

static int tp_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->tracepoint.tp_name || !desc->tracepoint.tp_name[0] ||
	    !desc->tracepoint.on_event)
		return -EINVAL;
	if (strnlen(desc->tracepoint.tp_name, 128) >= 128)
		return -ENAMETOOLONG;
	return 0;
}

static int tp_init_cb(struct aegean_active_cb *cb,
		      const struct aegean_hook_desc *desc)
{
	cb->tracepoint.on_event = desc->tracepoint.on_event;
	return 0;
}

static int tp_init_slot(struct aegean_slot *slot,
			const struct aegean_hook_desc *desc)
{
	strscpy(slot->target_sym, desc->tracepoint.tp_name,
		sizeof(slot->target_sym));
	return 0;
}

static bool tp_target_matches(const struct aegean_slot *slot,
			      const struct aegean_hook_desc *desc)
{
	return desc->tracepoint.tp_name &&
	       strcmp(slot->target_sym, desc->tracepoint.tp_name) == 0;
}

static void tp_format_target(const struct aegean_slot *slot, struct seq_file *m)
{
	seq_printf(m, "tp=%-18s", slot->target_sym);
}

static int tp_attach(struct aegean_slot *slot)
{
	struct aegean_tp_find_ctx find = { .name = slot->target_sym };
	struct aegean_tp_priv *priv;
	int err;

	for_each_kernel_tracepoint(aegean_tp_find_cb, &find);
	if (!find.tp)
		return -ENOENT;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->tp   = find.tp;
	priv->slot = slot;

	err = tracepoint_probe_register(priv->tp, aegean_tp_trampoline, priv);
	if (err) {
		kfree(priv);
		return err;
	}

	slot->backend_priv = priv;
	return 0;
}

static void tp_detach(struct aegean_slot *slot)
{
	struct aegean_tp_priv *priv = slot->backend_priv;

	if (!priv)
		return;
	slot->backend_priv = NULL;
	tracepoint_probe_unregister(priv->tp, aegean_tp_trampoline, priv);
	tracepoint_synchronize_unregister();
	kfree(priv);
}

static void tp_dump(struct seq_file *m)
{
	seq_puts(m, "[Tracepoint Backend]\n");
	seq_printf(m, "  hits=%lld\n", atomic64_read(&stat_tp_hits));
}

static const struct aegean_backend_ops tp_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_TRACEPOINT,
	.name           = "TRACEPOINT",
	.validate       = tp_validate,
	.init_cb        = tp_init_cb,
	.init_slot      = tp_init_slot,
	.target_matches = tp_target_matches,
	.attach         = tp_attach,
	.detach         = tp_detach,
	.format_target  = tp_format_target,
	.dump           = tp_dump,
};

/* ==================== 2. AEGEAN_HOOK_FTRACE (fentry / MULTI) ==================== */

struct aegean_ftrace_priv {
	struct ftrace_ops   ops;
	struct aegean_slot *slot;
};

static void notrace aegean_ftrace_cb(unsigned long ip, unsigned long parent_ip,
				     struct ftrace_ops *op,
				     struct ftrace_regs *fregs)
{
	struct aegean_ftrace_priv *priv =
		container_of(op, struct aegean_ftrace_priv, ops);
	struct aegean_slot *slot = priv->slot;
	struct pt_regs *regs = ftrace_get_regs(fregs);
	struct aegean_cb_chain *chain;
	struct aegean_ftrace_ctx ctx = {
		.ip        = ip,
		.parent_ip = parent_ip,
		.regs      = regs,
		.cpu       = raw_smp_processor_id(),
		.pid       = current ? (u32)current->pid : 0,
	};
	u32 i;

	aegean_extract_kargs(regs, ctx.args);

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (cb->ftrace.on_entry &&
			    aegean_scope_matches_current(&cb->scope)) {
				aegean_slot_inc_calls(slot);
				atomic64_inc(&stat_ftrace_hits);
				cb->ftrace.on_entry(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
}

static int ftrace_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->ftrace.filter || !desc->ftrace.filter[0] ||
	    !desc->ftrace.on_entry)
		return -EINVAL;
	if (strnlen(desc->ftrace.filter, 128) >= 128)
		return -ENAMETOOLONG;
	return 0;
}

static int ftrace_init_cb(struct aegean_active_cb *cb,
			  const struct aegean_hook_desc *desc)
{
	cb->ftrace.on_entry = desc->ftrace.on_entry;
	return 0;
}

static int ftrace_init_slot(struct aegean_slot *slot,
			    const struct aegean_hook_desc *desc)
{
	strscpy(slot->target_sym, desc->ftrace.filter,
		sizeof(slot->target_sym));
	return 0;
}

static bool ftrace_target_matches(const struct aegean_slot *slot,
				  const struct aegean_hook_desc *desc)
{
	return desc->ftrace.filter &&
	       strcmp(slot->target_sym, desc->ftrace.filter) == 0;
}

static void ftrace_format_target(const struct aegean_slot *slot,
				 struct seq_file *m)
{
	seq_printf(m, "fn=%-18s", slot->target_sym);
}

static int ftrace_attach(struct aegean_slot *slot)
{
	struct aegean_ftrace_priv *priv;
	char filter_copy[128];
	char *p, *tok;
	int reset = 1;
	int err = -EINVAL;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->slot      = slot;
	priv->ops.func  = aegean_ftrace_cb;
	priv->ops.flags = FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_RECURSION;

	strscpy(filter_copy, slot->target_sym, sizeof(filter_copy));
	p = filter_copy;
	while ((tok = strsep(&p, ",")) != NULL) {
		if (!tok[0])
			continue;
		err = ftrace_set_filter(&priv->ops, (unsigned char *)tok,
					strlen(tok), reset);
		if (err) {
			kfree(priv);
			return err;
		}
		reset = 0;
	}
	if (reset) {
		kfree(priv);
		return -EINVAL;
	}

	err = register_ftrace_function(&priv->ops);
	if (err) {
		ftrace_set_filter(&priv->ops, NULL, 0, 1);
		kfree(priv);
		return err;
	}

	slot->backend_priv = priv;
	return 0;
}

static void ftrace_detach(struct aegean_slot *slot)
{
	struct aegean_ftrace_priv *priv = slot->backend_priv;

	if (!priv)
		return;
	slot->backend_priv = NULL;
	unregister_ftrace_function(&priv->ops);
	ftrace_set_filter(&priv->ops, NULL, 0, 1);
	synchronize_rcu();
	kfree(priv);
}

static void aegean_ftrace_dump(struct seq_file *m)
{
	seq_puts(m, "[Ftrace Backend]\n");
	seq_printf(m, "  hits=%lld\n", atomic64_read(&stat_ftrace_hits));
}

static const struct aegean_backend_ops ftrace_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_FTRACE,
	.name           = "FTRACE",
	.validate       = ftrace_validate,
	.init_cb        = ftrace_init_cb,
	.init_slot      = ftrace_init_slot,
	.target_matches = ftrace_target_matches,
	.attach         = ftrace_attach,
	.detach         = ftrace_detach,
	.format_target  = ftrace_format_target,
	.dump           = aegean_ftrace_dump,
};

/* ==================== 3. AEGEAN_HOOK_KPROBE (kprobe / kretprobe) ==================== */

struct aegean_kp_priv {
	bool                is_kret;
	struct kprobe       kp;
	struct kretprobe    krp;
	struct aegean_slot *slot;
};

static void aegean_kp_dispatch(struct aegean_slot *slot,
			       struct pt_regs *regs, bool is_ret)
{
	struct aegean_cb_chain *chain;
	struct aegean_kprobe_ctx ctx = {
		.ip     = regs ? instruction_pointer(regs) : 0,
		.regs   = regs,
		.retval = is_ret && regs ? (long)regs_return_value(regs) : 0,
		.is_ret = is_ret,
		.cpu    = raw_smp_processor_id(),
		.pid    = current ? (u32)current->pid : 0,
	};
	u32 i;

	if (!is_ret)
		aegean_extract_kargs(regs, ctx.args);

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];
			aegean_kprobe_fn fn = is_ret ? cb->kprobe.on_ret :
						       cb->kprobe.on_entry;

			if (!aegean_cb_tryget(cb))
				continue;
			if (fn && aegean_scope_matches_current(&cb->scope)) {
				aegean_slot_inc_calls(slot);
				atomic64_inc(&stat_kprobe_hits);
				fn(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
}

static int aegean_kp_pre_cb(struct kprobe *p, struct pt_regs *regs)
{
	struct aegean_kp_priv *priv = container_of(p, struct aegean_kp_priv, kp);

	aegean_kp_dispatch(priv->slot, regs, false);
	return 0;
}

static int aegean_krp_entry_cb(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct aegean_kp_priv *priv =
		container_of(get_kretprobe(ri), struct aegean_kp_priv, krp);

	aegean_kp_dispatch(priv->slot, regs, false);
	return 0;
}

static int aegean_krp_ret_cb(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct aegean_kp_priv *priv =
		container_of(get_kretprobe(ri), struct aegean_kp_priv, krp);

	aegean_kp_dispatch(priv->slot, regs, true);
	return 0;
}

static int kp_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->kprobe.symbol || !desc->kprobe.symbol[0])
		return -EINVAL;
	if (strnlen(desc->kprobe.symbol, 128) >= 128)
		return -ENAMETOOLONG;
	if (!desc->kprobe.on_entry && !desc->kprobe.on_ret)
		return -EINVAL;
	if (desc->kprobe.on_ret && desc->kprobe.offset != 0)
		return -EINVAL;
	return 0;
}

static int kp_init_cb(struct aegean_active_cb *cb,
		      const struct aegean_hook_desc *desc)
{
	cb->kprobe.on_entry = desc->kprobe.on_entry;
	cb->kprobe.on_ret   = desc->kprobe.on_ret;
	return 0;
}

static int kp_init_slot(struct aegean_slot *slot,
			const struct aegean_hook_desc *desc)
{
	strscpy(slot->target_sym, desc->kprobe.symbol,
		sizeof(slot->target_sym));
	slot->target_off = desc->kprobe.offset;
	slot->l4_proto   = desc->kprobe.on_ret ? 1 : 0; /* 1 = kretprobe mode */
	return 0;
}

static bool kp_target_matches(const struct aegean_slot *slot,
			      const struct aegean_hook_desc *desc)
{
	u8 want_ret = desc->kprobe.on_ret ? 1 : 0;

	return desc->kprobe.symbol &&
	       strcmp(slot->target_sym, desc->kprobe.symbol) == 0 &&
	       slot->target_off == desc->kprobe.offset &&
	       (slot->l4_proto >= want_ret);
}

static void kp_format_target(const struct aegean_slot *slot, struct seq_file *m)
{
	seq_printf(m, "sym=%-16s+%llu", slot->target_sym, slot->target_off);
}

static int kp_attach(struct aegean_slot *slot)
{
	struct aegean_kp_priv *priv;
	int err;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->slot    = slot;
	priv->is_kret = (slot->l4_proto != 0);

	if (priv->is_kret) {
		priv->krp.kp.symbol_name = slot->target_sym;
		priv->krp.entry_handler  = aegean_krp_entry_cb;
		priv->krp.handler        = aegean_krp_ret_cb;
		priv->krp.maxactive      = 64;
		err = register_kretprobe(&priv->krp);
	} else {
		priv->kp.symbol_name = slot->target_sym;
		priv->kp.offset      = (unsigned int)slot->target_off;
		priv->kp.pre_handler = aegean_kp_pre_cb;
		err = register_kprobe(&priv->kp);
	}

	if (err) {
		kfree(priv);
		return err;
	}

	slot->backend_priv = priv;
	return 0;
}

static void kp_detach(struct aegean_slot *slot)
{
	struct aegean_kp_priv *priv = slot->backend_priv;

	if (!priv)
		return;
	slot->backend_priv = NULL;
	if (priv->is_kret)
		unregister_kretprobe(&priv->krp);
	else
		unregister_kprobe(&priv->kp);
	synchronize_rcu();
	kfree(priv);
}

static void kp_dump(struct seq_file *m)
{
	seq_puts(m, "[Kprobe Backend]\n");
	seq_printf(m, "  hits=%lld\n", atomic64_read(&stat_kprobe_hits));
}

static const struct aegean_backend_ops kp_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_KPROBE,
	.name           = "KPROBE",
	.validate       = kp_validate,
	.init_cb        = kp_init_cb,
	.init_slot      = kp_init_slot,
	.target_matches = kp_target_matches,
	.attach         = kp_attach,
	.detach         = kp_detach,
	.format_target  = kp_format_target,
	.dump           = kp_dump,
};

/* ==================== 4. AEGEAN_HOOK_PERF (PMU / SW Profiling) ==================== */

struct aegean_perf_priv {
	struct aegean_slot  *slot;
	struct perf_event  **events;
	int                  nr_cpus;
};

static void aegean_perf_overflow(struct perf_event *event,
				 struct perf_sample_data *data,
				 struct pt_regs *regs)
{
	struct aegean_slot *slot = event->overflow_handler_context;
	struct aegean_cb_chain *chain;
	struct aegean_perf_ctx ctx = {
		.regs          = regs,
		.ip            = regs ? instruction_pointer(regs) : 0,
		.sample_period = data ? data->period : 0,
		.cpu           = raw_smp_processor_id(),
		.pid           = current ? (u32)current->pid : 0,
		.tgid          = current ? (u32)current->tgid : 0,
	};
	u32 i;

	if (unlikely(!slot))
		return;

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (cb->perf.on_sample) {
				aegean_slot_inc_calls(slot);
				atomic64_inc(&stat_perf_hits);
				cb->perf.on_sample(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
}

static int perf_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->perf.on_sample || desc->perf.sample_period == 0)
		return -EINVAL;
	if (desc->perf.cpu >= 0 && !cpu_online(desc->perf.cpu))
		return -EINVAL;
	return 0;
}

static int perf_init_cb(struct aegean_active_cb *cb,
			const struct aegean_hook_desc *desc)
{
	cb->perf.on_sample = desc->perf.on_sample;
	return 0;
}

static int perf_init_slot(struct aegean_slot *slot,
			  const struct aegean_hook_desc *desc)
{
	slot->perf_type   = desc->perf.attr_type;
	slot->perf_config = desc->perf.config;
	slot->perf_period = desc->perf.sample_period;
	slot->perf_cpu    = desc->perf.cpu;
	return 0;
}

static bool perf_target_matches(const struct aegean_slot *slot,
				const struct aegean_hook_desc *desc)
{
	return slot->perf_type == desc->perf.attr_type &&
	       slot->perf_config == desc->perf.config &&
	       slot->perf_period == desc->perf.sample_period &&
	       slot->perf_cpu == desc->perf.cpu;
}

static void perf_format_target(const struct aegean_slot *slot,
			       struct seq_file *m)
{
	seq_printf(m, "t=%u cfg=%llu p=%llu",
		   slot->perf_type, slot->perf_config, slot->perf_period);
}

static int perf_attach(struct aegean_slot *slot)
{
	struct aegean_perf_priv *priv;
	struct perf_event_attr attr = { 0 };
	int cpu, nr = nr_cpu_ids;
	int err = 0;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	priv->events = kcalloc(nr, sizeof(*priv->events), GFP_KERNEL);
	if (!priv->events) {
		kfree(priv);
		return -ENOMEM;
	}
	priv->slot    = slot;
	priv->nr_cpus = nr;

	attr.type          = slot->perf_type;
	attr.size          = sizeof(attr);
	attr.config        = slot->perf_config;
	attr.sample_period = slot->perf_period;
	attr.disabled      = 0;

	for_each_online_cpu(cpu) {
		struct perf_event *ev;

		if (slot->perf_cpu >= 0 && cpu != slot->perf_cpu)
			continue;

		ev = perf_event_create_kernel_counter(&attr, cpu, NULL,
						      aegean_perf_overflow,
						      slot);
		if (IS_ERR(ev)) {
			err = PTR_ERR(ev);
			goto err_release;
		}
		priv->events[cpu] = ev;
	}

	slot->backend_priv = priv;
	return 0;

err_release:
	for (cpu = 0; cpu < nr; cpu++) {
		if (priv->events[cpu])
			perf_event_release_kernel(priv->events[cpu]);
	}
	kfree(priv->events);
	kfree(priv);
	return err;
}

static void perf_detach(struct aegean_slot *slot)
{
	struct aegean_perf_priv *priv = slot->backend_priv;
	int cpu;

	if (!priv)
		return;
	slot->backend_priv = NULL;

	for (cpu = 0; cpu < priv->nr_cpus; cpu++) {
		if (priv->events[cpu]) {
			perf_event_disable(priv->events[cpu]);
			perf_event_release_kernel(priv->events[cpu]);
		}
	}
	synchronize_rcu();
	kfree(priv->events);
	kfree(priv);
}

static void perf_dump(struct seq_file *m)
{
	seq_puts(m, "[Perf Event Backend]\n");
	seq_printf(m, "  samples=%lld\n", atomic64_read(&stat_perf_hits));
}

static const struct aegean_backend_ops perf_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_PERF,
	.name           = "PERF",
	.validate       = perf_validate,
	.init_cb        = perf_init_cb,
	.init_slot      = perf_init_slot,
	.target_matches = perf_target_matches,
	.attach         = perf_attach,
	.detach         = perf_detach,
	.format_target  = perf_format_target,
	.dump           = perf_dump,
};

/* ==================== 5. AEGEAN_HOOK_UPROBE (uprobe / uretprobe) ==================== */

struct aegean_uprobe_priv {
	struct path            path;
	struct uprobe         *uprobe;
	struct uprobe_consumer uc;
	struct aegean_slot    *slot;
};

static void aegean_uprobe_dispatch(struct aegean_slot *slot,
				   struct pt_regs *regs, bool is_ret)
{
	struct aegean_cb_chain *chain;
	struct aegean_uprobe_ctx ctx = {
		.regs   = regs,
		.ip     = regs ? instruction_pointer(regs) : 0,
		.offset = (unsigned long)slot->target_off,
		.retval = is_ret && regs ? (long)regs_return_value(regs) : 0,
		.is_ret = is_ret,
		.pid    = current ? (u32)current->pid : 0,
		.tgid   = current ? (u32)current->tgid : 0,
	};
	u32 i;

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];
			aegean_uprobe_fn fn = is_ret ? cb->uprobe.on_ret :
						       cb->uprobe.on_entry;

			if (!aegean_cb_tryget(cb))
				continue;
			if (fn && aegean_scope_matches_current(&cb->scope)) {
				aegean_slot_inc_calls(slot);
				atomic64_inc(&stat_uprobe_hits);
				fn(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
}

static int aegean_uprobe_handler(struct uprobe_consumer *self,
				 struct pt_regs *regs, __u64 *data)
{
	struct aegean_uprobe_priv *priv =
		container_of(self, struct aegean_uprobe_priv, uc);

	aegean_uprobe_dispatch(priv->slot, regs, false);
	return 0;
}

static int aegean_uprobe_ret_handler(struct uprobe_consumer *self,
				     unsigned long func,
				     struct pt_regs *regs, __u64 *data)
{
	struct aegean_uprobe_priv *priv =
		container_of(self, struct aegean_uprobe_priv, uc);

	aegean_uprobe_dispatch(priv->slot, regs, true);
	return 0;
}

static int uprobe_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->uprobe.path || !desc->uprobe.path[0])
		return -EINVAL;
	if (strnlen(desc->uprobe.path, 128) >= 128)
		return -ENAMETOOLONG;
	if (!desc->uprobe.on_entry && !desc->uprobe.on_ret)
		return -EINVAL;
	return 0;
}

static int uprobe_init_cb(struct aegean_active_cb *cb,
			  const struct aegean_hook_desc *desc)
{
	cb->uprobe.on_entry = desc->uprobe.on_entry;
	cb->uprobe.on_ret   = desc->uprobe.on_ret;
	return 0;
}

static int uprobe_init_slot(struct aegean_slot *slot,
			    const struct aegean_hook_desc *desc)
{
	strscpy(slot->target_sym, desc->uprobe.path, sizeof(slot->target_sym));
	slot->target_off = desc->uprobe.offset;
	slot->l4_proto   = desc->uprobe.on_ret ? 1 : 0;
	return 0;
}

static bool uprobe_target_matches(const struct aegean_slot *slot,
				  const struct aegean_hook_desc *desc)
{
	u8 want_ret = desc->uprobe.on_ret ? 1 : 0;

	return desc->uprobe.path &&
	       strcmp(slot->target_sym, desc->uprobe.path) == 0 &&
	       slot->target_off == desc->uprobe.offset &&
	       (slot->l4_proto >= want_ret);
}

static void uprobe_format_target(const struct aegean_slot *slot,
				 struct seq_file *m)
{
	seq_printf(m, "elf=%-14s+0x%llx", slot->target_sym, slot->target_off);
}

static int uprobe_attach(struct aegean_slot *slot)
{
	struct aegean_uprobe_priv *priv;
	struct inode *inode;
	int err;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	err = kern_path(slot->target_sym, LOOKUP_FOLLOW, &priv->path);
	if (err) {
		kfree(priv);
		return err;
	}

	inode = d_inode(priv->path.dentry);
	if (!inode || !S_ISREG(inode->i_mode)) {
		path_put(&priv->path);
		kfree(priv);
		return -EINVAL;
	}

	priv->slot       = slot;
	priv->uc.handler = aegean_uprobe_handler;
	if (slot->l4_proto)
		priv->uc.ret_handler = aegean_uprobe_ret_handler;

	priv->uprobe = uprobe_register(inode, (loff_t)slot->target_off, 0,
				       &priv->uc);
	if (IS_ERR(priv->uprobe)) {
		err = PTR_ERR(priv->uprobe);
		path_put(&priv->path);
		kfree(priv);
		return err;
	}

	slot->backend_priv = priv;
	return 0;
}

static void uprobe_detach(struct aegean_slot *slot)
{
	struct aegean_uprobe_priv *priv = slot->backend_priv;

	if (!priv)
		return;
	slot->backend_priv = NULL;
	uprobe_unregister_nosync(priv->uprobe, &priv->uc);
	uprobe_unregister_sync();
	path_put(&priv->path);
	kfree(priv);
}

static void uprobe_dump(struct seq_file *m)
{
	seq_puts(m, "[Uprobe Backend]\n");
	seq_printf(m, "  hits=%lld\n", atomic64_read(&stat_uprobe_hits));
}

static const struct aegean_backend_ops uprobe_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_UPROBE,
	.name           = "UPROBE",
	.validate       = uprobe_validate,
	.init_cb        = uprobe_init_cb,
	.init_slot      = uprobe_init_slot,
	.target_matches = uprobe_target_matches,
	.attach         = uprobe_attach,
	.detach         = uprobe_detach,
	.format_target  = uprobe_format_target,
	.dump           = uprobe_dump,
};

/* ==================== Init / Exit ==================== */

int aegean_trace_init(void)
{
	int err;

	err = aegean_backend_register(&tp_backend);
	if (err)
		return err;

	err = aegean_backend_register(&ftrace_backend);
	if (err)
		goto err_ftrace;

	err = aegean_backend_register(&kp_backend);
	if (err)
		goto err_kp;

	err = aegean_backend_register(&perf_backend);
	if (err)
		goto err_perf;

	err = aegean_backend_register(&uprobe_backend);
	if (err)
		goto err_uprobe;

	return 0;

err_uprobe:
	aegean_backend_unregister(AEGEAN_HOOK_PERF);
err_perf:
	aegean_backend_unregister(AEGEAN_HOOK_KPROBE);
err_kp:
	aegean_backend_unregister(AEGEAN_HOOK_FTRACE);
err_ftrace:
	aegean_backend_unregister(AEGEAN_HOOK_TRACEPOINT);
	return err;
}

void aegean_trace_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_UPROBE);
	aegean_backend_unregister(AEGEAN_HOOK_PERF);
	aegean_backend_unregister(AEGEAN_HOOK_KPROBE);
	aegean_backend_unregister(AEGEAN_HOOK_FTRACE);
	aegean_backend_unregister(AEGEAN_HOOK_TRACEPOINT);
	rcu_barrier();
}
