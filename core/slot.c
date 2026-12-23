// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/cgroup.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/nsproxy.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <net/net_namespace.h>

#include "internal.h"

#define AEGEAN_VALID_HOOK_FLAGS	(AEGEAN_HOOK_F_EXCL)
#define AEGEAN_VALID_SCOPE_FLAGS \
	(AEGEAN_SCOPE_F_NETNS | AEGEAN_SCOPE_F_CGROUP)

static DEFINE_MUTEX(slot_mutex);
static LIST_HEAD(slot_list);
static const struct aegean_backend_ops *backend_table[AEGEAN_HOOK_TYPE_MAX];
static u64 slot_entry_seq;

/* ==================== Scope helpers ==================== */

u32 aegean_current_netns_inum(void)
{
	u32 inum = 0;

	rcu_read_lock();
	if (current->nsproxy && current->nsproxy->net_ns)
		inum = current->nsproxy->net_ns->ns.inum;
	rcu_read_unlock();
	return inum;
}
EXPORT_SYMBOL_GPL(aegean_current_netns_inum);

u64 aegean_current_cgroup_id(void)
{
	u64 id = 0;

#ifdef CONFIG_CGROUPS
	rcu_read_lock();
	{
		struct cgroup *cgrp = task_dfl_cgroup(current);

		if (cgrp)
			id = cgroup_id(cgrp);
	}
	rcu_read_unlock();
#endif
	return id;
}
EXPORT_SYMBOL_GPL(aegean_current_cgroup_id);

/* ==================== Backend registry ==================== */

int aegean_backend_register(const struct aegean_backend_ops *ops)
{
	if (!ops || ops->type <= 0 || ops->type >= AEGEAN_HOOK_TYPE_MAX ||
	    !ops->name || !ops->validate || !ops->init_cb || !ops->init_slot ||
	    !ops->target_matches || !ops->attach || !ops->detach)
		return -EINVAL;

	mutex_lock(&slot_mutex);
	if (backend_table[ops->type]) {
		mutex_unlock(&slot_mutex);
		return -EEXIST;
	}
	backend_table[ops->type] = ops;
	mutex_unlock(&slot_mutex);

	pr_info("registered backend '%s' (type=%d)\n", ops->name, ops->type);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_backend_register);

void aegean_backend_unregister(enum aegean_hook_type type)
{
	const struct aegean_backend_ops *ops;

	if (type <= 0 || type >= AEGEAN_HOOK_TYPE_MAX)
		return;

	mutex_lock(&slot_mutex);
	ops = backend_table[type];
	backend_table[type] = NULL;
	mutex_unlock(&slot_mutex);

	if (ops)
		pr_info("unregistered backend '%s' (type=%d)\n",
			ops->name, type);
}
EXPORT_SYMBOL_GPL(aegean_backend_unregister);

void aegean_backend_dump_all(struct seq_file *m)
{
	int i;

	mutex_lock(&slot_mutex);
	for (i = 1; i < AEGEAN_HOOK_TYPE_MAX; i++) {
		const struct aegean_backend_ops *ops = backend_table[i];

		if (ops && ops->dump) {
			ops->dump(m);
			seq_puts(m, "\n");
		}
	}
	mutex_unlock(&slot_mutex);
}

/* ==================== Active callback & chain helpers ==================== */

static void aegean_cb_release(struct percpu_ref *ref)
{
	struct aegean_active_cb *cb =
		container_of(ref, struct aegean_active_cb, ref);

	complete(&cb->drained);
}

static void aegean_cb_kill_and_wait(struct aegean_active_cb *cb)
{
	if (!cb || cb->killed)
		return;

	cb->killed = true;
	synchronize_rcu();
	percpu_ref_kill(&cb->ref);
	wait_for_completion(&cb->drained);
	percpu_ref_exit(&cb->ref);

	/* Now zero hook callbacks can start; drain any bound timers/works. */
	aegean_async_drain_cb(cb);
}

static struct aegean_active_cb *
aegean_cb_alloc(const struct aegean_backend_ops *ops,
		const struct aegean_hook_desc *desc,
		const char *entry_name)
{
	struct aegean_active_cb *cb;
	int err;

	cb = kzalloc(sizeof(*cb), GFP_KERNEL);
	if (!cb)
		return ERR_PTR(-ENOMEM);

	INIT_LIST_HEAD(&cb->node);
	init_completion(&cb->drained);
	spin_lock_init(&cb->async_lock);
	INIT_LIST_HEAD(&cb->timers);
	INIT_LIST_HEAD(&cb->works);

	err = percpu_ref_init(&cb->ref, aegean_cb_release, 0, GFP_KERNEL);
	if (err) {
		kfree(cb);
		return ERR_PTR(err);
	}

	strscpy(cb->entry_name, entry_name, sizeof(cb->entry_name));
	cb->priority = desc->priority;
	cb->scope = desc->scope;
	cb->priv = desc->priv;

	err = ops->init_cb(cb, desc);
	if (err) {
		percpu_ref_exit(&cb->ref);
		kfree(cb);
		return ERR_PTR(err);
	}

	return cb;
}

static struct aegean_cb_chain *aegean_chain_alloc(u32 capacity)
{
	return kzalloc(struct_size((struct aegean_cb_chain *)NULL,
				   entries, capacity),
		       GFP_KERNEL);
}

static void aegean_chain_fill_locked(struct aegean_cb_chain *chain,
				     struct aegean_slot *slot)
{
	struct aegean_active_cb *cb;
	u32 idx = 0;

	list_for_each_entry(cb, &slot->entries, node)
		chain->entries[idx++] = cb;
	chain->count = idx;
}

static void aegean_slot_publish_chain_locked(struct aegean_slot *slot,
					     struct aegean_cb_chain *new_chain)
{
	struct aegean_cb_chain *old_chain;

	old_chain = rcu_dereference_protected(slot->chain,
					      lockdep_is_held(&slot_mutex));
	rcu_assign_pointer(slot->chain, new_chain);
	if (old_chain)
		kfree_rcu(old_chain, rcu);
}

/* Insert cb into slot->entries ordered by (priority ASC, seq ASC). */
static void aegean_slot_insert_cb_locked(struct aegean_slot *slot,
					 struct aegean_active_cb *new_cb)
{
	struct aegean_active_cb *pos;

	list_for_each_entry(pos, &slot->entries, node) {
		if (new_cb->priority < pos->priority ||
		    (new_cb->priority == pos->priority &&
		     new_cb->seq < pos->seq)) {
			list_add_tail(&new_cb->node, &pos->node);
			return;
		}
	}
	list_add_tail(&new_cb->node, &slot->entries);
}

static struct aegean_active_cb *
aegean_slot_find_entry_locked(struct aegean_slot *slot, const char *entry_name)
{
	struct aegean_active_cb *cb;

	list_for_each_entry(cb, &slot->entries, node) {
		if (!strcmp(cb->entry_name, entry_name))
			return cb;
	}
	return NULL;
}

static void aegean_slot_free_rcu(struct rcu_head *rcu)
{
	struct aegean_slot *slot = container_of(rcu, struct aegean_slot, rcu);

	free_percpu(slot->invocations);
	kfree(slot);
}

void aegean_slot_put(struct aegean_slot *slot)
{
	if (refcount_dec_and_test(&slot->refcnt))
		call_rcu(&slot->rcu, aegean_slot_free_rcu);
}
EXPORT_SYMBOL_GPL(aegean_slot_put);

static struct aegean_slot *aegean_slot_find_locked(const char *name)
{
	struct aegean_slot *s;

	list_for_each_entry(s, &slot_list, list) {
		if (!strcmp(s->name, name))
			return s;
	}
	return NULL;
}

static int aegean_validate_scope(const struct aegean_scope *scope)
{
	if (scope->flags & ~AEGEAN_VALID_SCOPE_FLAGS)
		return -EINVAL;
	if ((scope->flags & AEGEAN_SCOPE_F_NETNS) && scope->netns_inum == 0)
		return -EINVAL;
	if ((scope->flags & AEGEAN_SCOPE_F_CGROUP) && scope->cgroup_id == 0)
		return -EINVAL;
	return 0;
}

/* ==================== Public hook registration API ==================== */

struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc)
{
	const struct aegean_backend_ops *ops;
	struct aegean_active_cb *new_cb, *old_cb;
	struct aegean_cb_chain *new_chain;
	struct aegean_handle *handle;
	struct aegean_slot *slot;
	const char *entry_name;
	int err;

	if (!desc || !desc->slot_name || !desc->slot_name[0])
		return ERR_PTR(-EINVAL);
	if (strnlen(desc->slot_name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	entry_name = desc->entry_name ? desc->entry_name : desc->slot_name;
	if (!entry_name[0])
		return ERR_PTR(-EINVAL);
	if (strnlen(entry_name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	if (desc->flags & ~AEGEAN_VALID_HOOK_FLAGS)
		return ERR_PTR(-EINVAL);

	err = aegean_validate_scope(&desc->scope);
	if (err)
		return ERR_PTR(err);

	if (desc->type <= 0 || desc->type >= AEGEAN_HOOK_TYPE_MAX)
		return ERR_PTR(-EINVAL);

	mutex_lock(&slot_mutex);

	ops = backend_table[desc->type];
	if (!ops) {
		mutex_unlock(&slot_mutex);
		return ERR_PTR(-EOPNOTSUPP);
	}

	err = ops->validate(desc);
	if (err) {
		mutex_unlock(&slot_mutex);
		return ERR_PTR(err);
	}

	new_cb = aegean_cb_alloc(ops, desc, entry_name);
	if (IS_ERR(new_cb)) {
		mutex_unlock(&slot_mutex);
		return ERR_CAST(new_cb);
	}

	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle) {
		err = -ENOMEM;
		goto err_free_cb;
	}

	slot = aegean_slot_find_locked(desc->slot_name);
	if (slot) {
		if (slot->type != desc->type ||
		    !slot->ops->target_matches(slot, desc)) {
			err = -EEXIST;
			goto err_free_handle;
		}

		old_cb = aegean_slot_find_entry_locked(slot, entry_name);
		if (old_cb) {
			if (desc->flags & AEGEAN_HOOK_F_EXCL) {
				err = -EEXIST;
				goto err_free_handle;
			}

			new_chain = aegean_chain_alloc(slot->entry_count);
			if (!new_chain) {
				err = -ENOMEM;
				goto err_free_handle;
			}

			new_cb->seq = ++slot_entry_seq;
			list_del_init(&old_cb->node);
			old_cb->superseded = true;
			aegean_slot_insert_cb_locked(slot, new_cb);

			aegean_chain_fill_locked(new_chain, slot);
			aegean_slot_publish_chain_locked(slot, new_chain);

			atomic64_inc(&slot->replacements);
			refcount_inc(&slot->refcnt);

			handle->slot = slot;
			handle->cb = new_cb;

			aegean_cb_kill_and_wait(old_cb);
			pr_info("hot-replaced slot '%s' entry '%s' (prio=%d, replacements=%lld)\n",
				slot->name, new_cb->entry_name,
				new_cb->priority,
				atomic64_read(&slot->replacements));
			mutex_unlock(&slot_mutex);
			return handle;
		}

		if (slot->entry_count >= AEGEAN_SLOT_MAX_CHAIN) {
			err = -ENOSPC;
			goto err_free_handle;
		}

		new_chain = aegean_chain_alloc(slot->entry_count + 1);
		if (!new_chain) {
			err = -ENOMEM;
			goto err_free_handle;
		}

		new_cb->seq = ++slot_entry_seq;
		aegean_slot_insert_cb_locked(slot, new_cb);
		slot->entry_count++;

		aegean_chain_fill_locked(new_chain, slot);
		aegean_slot_publish_chain_locked(slot, new_chain);
		refcount_inc(&slot->refcnt);

		handle->slot = slot;
		handle->cb = new_cb;

		pr_info("appended entry '%s' to slot '%s' (prio=%d, chain_len=%u)\n",
			new_cb->entry_name, slot->name, new_cb->priority,
			slot->entry_count);
		mutex_unlock(&slot_mutex);
		return handle;
	}

	/* Create a brand-new slot */
	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot) {
		err = -ENOMEM;
		goto err_free_handle;
	}

	slot->invocations = alloc_percpu(u64);
	if (!slot->invocations) {
		err = -ENOMEM;
		goto err_free_slot;
	}

	new_chain = aegean_chain_alloc(1);
	if (!new_chain) {
		err = -ENOMEM;
		goto err_free_pcpu;
	}

	INIT_LIST_HEAD(&slot->list);
	INIT_LIST_HEAD(&slot->entries);
	refcount_set(&slot->refcnt, 1);
	strscpy(slot->name, desc->slot_name, sizeof(slot->name));
	slot->type = desc->type;
	slot->ops = ops;

	err = ops->init_slot(slot, desc);
	if (err)
		goto err_free_chain;

	new_cb->seq = ++slot_entry_seq;
	list_add_tail(&new_cb->node, &slot->entries);
	slot->entry_count = 1;
	aegean_chain_fill_locked(new_chain, slot);
	RCU_INIT_POINTER(slot->chain, new_chain);

	if (!try_module_get(ops->owner)) {
		err = -ENODEV;
		goto err_free_chain;
	}

	err = ops->attach(slot);
	if (err) {
		module_put(ops->owner);
		goto err_free_chain;
	}

	slot->backend_attached = true;
	list_add_tail(&slot->list, &slot_list);

	handle->slot = slot;
	handle->cb = new_cb;

	pr_info("registered slot '%s' entry '%s' (backend=%s, prio=%d)\n",
		slot->name, new_cb->entry_name, ops->name, new_cb->priority);
	mutex_unlock(&slot_mutex);
	return handle;

err_free_chain:
	kfree(new_chain);
err_free_pcpu:
	free_percpu(slot->invocations);
err_free_slot:
	kfree(slot);
err_free_handle:
	kfree(handle);
err_free_cb:
	percpu_ref_exit(&new_cb->ref);
	kfree(new_cb);
	mutex_unlock(&slot_mutex);
	return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(aegean_hook_register);

void aegean_hook_unregister(struct aegean_handle *h)
{
	struct aegean_slot *slot;
	struct aegean_active_cb *cb;

	if (IS_ERR_OR_NULL(h))
		return;

	mutex_lock(&slot_mutex);

	slot = h->slot;
	cb = h->cb;

	if (!cb->superseded) {
		list_del_init(&cb->node);
		slot->entry_count--;

		if (slot->entry_count == 0) {
			aegean_slot_publish_chain_locked(slot, NULL);
			if (slot->backend_attached) {
				slot->ops->detach(slot);
				slot->backend_attached = false;
				module_put(slot->ops->owner);
			}
			if (!list_empty(&slot->list))
				list_del_init(&slot->list);
			pr_info("unregistered slot '%s' (last entry '%s')\n",
				slot->name, cb->entry_name);
		} else {
			struct aegean_cb_chain *new_chain;

			new_chain = aegean_chain_alloc(slot->entry_count);
			if (likely(new_chain)) {
				aegean_chain_fill_locked(new_chain, slot);
				aegean_slot_publish_chain_locked(slot, new_chain);
			} else {
				/*
				 * Extreme OOM fallback: detach chain so cb is
				 * guaranteed unreachable before kfree(cb).
				 */
				pr_warn("OOM shrinking chain for slot '%s', clearing chain\n",
					slot->name);
				aegean_slot_publish_chain_locked(slot, NULL);
			}
			pr_info("removed entry '%s' from slot '%s' (remaining=%u)\n",
				cb->entry_name, slot->name, slot->entry_count);
		}
	} else {
		pr_info("released superseded handle for slot '%s' entry '%s'\n",
			slot->name, cb->entry_name);
	}

	aegean_cb_kill_and_wait(cb);
	kfree(cb);
	kfree(h);
	aegean_slot_put(slot);

	mutex_unlock(&slot_mutex);
}
EXPORT_SYMBOL_GPL(aegean_hook_unregister);

struct net *aegean_get_net_by_inum(u32 netns_inum)
{
	struct net *net, *found = NULL;

	if (netns_inum == 0)
		return get_net(&init_net);

	rcu_read_lock();
	for_each_net_rcu(net) {
		if (net->ns.inum == netns_inum) {
			found = maybe_get_net(net);
			break;
		}
	}
	rcu_read_unlock();
	return found;
}
EXPORT_SYMBOL_GPL(aegean_get_net_by_inum);

struct aegean_slot *aegean_slot_get_by_name(const char *name,
					    enum aegean_hook_type type)
{
	struct aegean_slot *slot;

	if (!name || !name[0])
		return NULL;

	mutex_lock(&slot_mutex);
	slot = aegean_slot_find_locked(name);
	if (slot && (type == 0 || slot->type == type) &&
	    refcount_inc_not_zero(&slot->refcnt)) {
		mutex_unlock(&slot_mutex);
		return slot;
	}
	mutex_unlock(&slot_mutex);
	return NULL;
}
EXPORT_SYMBOL_GPL(aegean_slot_get_by_name);

/* ==================== Control-plane slot queries & detach ==================== */

u32 aegean_slot_count(void)
{
	struct aegean_slot *s;
	u32 n = 0;

	mutex_lock(&slot_mutex);
	list_for_each_entry(s, &slot_list, list)
		n++;
	mutex_unlock(&slot_mutex);
	return n;
}

u32 aegean_slot_snapshot(struct aegean_ctl_slot_info *out, u32 max_slots)
{
	struct aegean_slot *s;
	u32 n = 0;

	if (!out || max_slots == 0)
		return 0;

	mutex_lock(&slot_mutex);
	list_for_each_entry(s, &slot_list, list) {
		if (n >= max_slots)
			break;
		memset(&out[n], 0, sizeof(out[n]));
		strscpy(out[n].name, s->name, sizeof(out[n].name));
		out[n].type      = (u32)s->type;
		out[n].port      = s->port;
		out[n].chain_len = (u16)s->entry_count;
		out[n].calls     = aegean_slot_sum_calls(s);
		out[n].swaps     = (u64)atomic64_read(&s->replacements);
		n++;
	}
	mutex_unlock(&slot_mutex);
	return n;
}

int aegean_slot_verify_entry(const char *slot_name, const char *entry_name)
{
	struct aegean_slot *slot;
	struct aegean_active_cb *cb;
	const char *ename;

	if (!slot_name || !slot_name[0])
		return -EINVAL;
	ename = (entry_name && entry_name[0]) ? entry_name : slot_name;

	mutex_lock(&slot_mutex);
	slot = aegean_slot_find_locked(slot_name);
	if (!slot) {
		mutex_unlock(&slot_mutex);
		return -ENOENT;
	}
	cb = aegean_slot_find_entry_locked(slot, ename);
	mutex_unlock(&slot_mutex);
	return cb ? 0 : -ENOENT;
}

/*
 * Detach an active entry by name (used by FD-bound link release on process
 * exit / kill -9, and by aegeanctl detach). Marks cb->superseded so the
 * owning plugin's later aegean_hook_unregister(h) frees cb & h cleanly.
 */
int aegean_slot_detach_by_name(const char *slot_name, const char *entry_name)
{
	struct aegean_slot *slot;
	struct aegean_active_cb *cb;
	const char *ename;

	if (!slot_name || !slot_name[0])
		return -EINVAL;
	ename = (entry_name && entry_name[0]) ? entry_name : slot_name;

	mutex_lock(&slot_mutex);
	slot = aegean_slot_find_locked(slot_name);
	if (!slot) {
		mutex_unlock(&slot_mutex);
		return -ENOENT;
	}

	cb = aegean_slot_find_entry_locked(slot, ename);
	if (!cb) {
		mutex_unlock(&slot_mutex);
		return -ENOENT;
	}

	list_del_init(&cb->node);
	cb->superseded = true;
	slot->entry_count--;

	if (slot->entry_count == 0) {
		aegean_slot_publish_chain_locked(slot, NULL);
		if (slot->backend_attached) {
			slot->ops->detach(slot);
			slot->backend_attached = false;
			module_put(slot->ops->owner);
		}
		if (!list_empty(&slot->list))
			list_del_init(&slot->list);
		pr_info("detached slot '%s' entry '%s' via control plane (last entry)\n",
			slot->name, cb->entry_name);
	} else {
		struct aegean_cb_chain *new_chain;

		new_chain = aegean_chain_alloc(slot->entry_count);
		if (likely(new_chain)) {
			aegean_chain_fill_locked(new_chain, slot);
			aegean_slot_publish_chain_locked(slot, new_chain);
		} else {
			aegean_slot_publish_chain_locked(slot, NULL);
		}
		pr_info("detached entry '%s' from slot '%s' via control plane (remaining=%u)\n",
			cb->entry_name, slot->name, slot->entry_count);
	}

	aegean_cb_kill_and_wait(cb);
	mutex_unlock(&slot_mutex);
	return 0;
}

/* ==================== Debugfs dump & lifecycle ==================== */

void aegean_slot_dump(struct seq_file *m)
{
	struct aegean_slot *s;

	seq_puts(m, "[Slots]\n");
	mutex_lock(&slot_mutex);
	if (list_empty(&slot_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(s, &slot_list, list) {
			struct aegean_active_cb *cb;

			seq_printf(m, "  %-24s type=%-11s ",
				   s->name, s->ops ? s->ops->name : "UNKNOWN");
			if (s->ops && s->ops->format_target)
				s->ops->format_target(s, m);
			seq_printf(m, " chain=%-2u calls=%-10llu swaps=%lld\n",
				   s->entry_count, aegean_slot_sum_calls(s),
				   atomic64_read(&s->replacements));

			list_for_each_entry(cb, &s->entries, node) {
				seq_printf(m,
					   "    -> entry=%-20s prio=%-5d scope=0x%x",
					   cb->entry_name, cb->priority,
					   cb->scope.flags);
				if (cb->scope.flags & AEGEAN_SCOPE_F_NETNS)
					seq_printf(m, " netns=%u",
						   cb->scope.netns_inum);
				if (cb->scope.flags & AEGEAN_SCOPE_F_CGROUP)
					seq_printf(m, " cgrp=%llu",
						   cb->scope.cgroup_id);
				seq_puts(m, "\n");
			}
		}
	}
	mutex_unlock(&slot_mutex);
}

int aegean_slot_init(void)
{
	return 0;
}

void aegean_slot_exit(void)
{
	mutex_lock(&slot_mutex);
	WARN_ON(!list_empty(&slot_list));
	mutex_unlock(&slot_mutex);
	rcu_barrier();
}
