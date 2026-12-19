// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/err.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "internal.h"

static DEFINE_MUTEX(slot_mutex);
static LIST_HEAD(slot_list);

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
}

static struct aegean_active_cb *
aegean_cb_alloc(const struct aegean_hook_desc *desc)
{
	struct aegean_active_cb *cb;
	int err;

	cb = kzalloc(sizeof(*cb), GFP_KERNEL);
	if (!cb)
		return ERR_PTR(-ENOMEM);

	init_completion(&cb->drained);
	err = percpu_ref_init(&cb->ref, aegean_cb_release, 0, GFP_KERNEL);
	if (err) {
		kfree(cb);
		return ERR_PTR(err);
	}

	cb->priv = desc->priv;
	switch (desc->type) {
	case AEGEAN_HOOK_SOCK_DGRAM:
		cb->dgram.on_rx = desc->dgram.on_rx;
		cb->dgram.on_tx = desc->dgram.on_tx;
		break;
	case AEGEAN_HOOK_SOCK_STREAM:
		cb->stream.on_rx = desc->stream.on_rx;
		cb->stream.on_tx = desc->stream.on_tx;
		break;
	default:
		percpu_ref_exit(&cb->ref);
		kfree(cb);
		return ERR_PTR(-EINVAL);
	}

	return cb;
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

static struct aegean_slot *aegean_slot_find_locked(const char *name)
{
	struct aegean_slot *s;

	list_for_each_entry(s, &slot_list, list) {
		if (!strcmp(s->name, name))
			return s;
	}
	return NULL;
}

static int aegean_slot_attach_backend(struct aegean_slot *slot)
{
	switch (slot->type) {
	case AEGEAN_HOOK_SOCK_DGRAM:
		return aegean_dgram_attach(slot);
	case AEGEAN_HOOK_SOCK_STREAM:
		return aegean_stream_attach(slot);
	default:
		return -EINVAL;
	}
}

static void aegean_slot_detach_backend(struct aegean_slot *slot)
{
	if (!slot->backend_attached)
		return;

	switch (slot->type) {
	case AEGEAN_HOOK_SOCK_DGRAM:
		aegean_dgram_detach(slot);
		break;
	case AEGEAN_HOOK_SOCK_STREAM:
		aegean_stream_detach(slot);
		break;
	default:
		break;
	}
	slot->backend_attached = false;
}

static bool aegean_slot_target_matches(const struct aegean_slot *slot,
				       const struct aegean_hook_desc *desc)
{
	if (slot->type != desc->type)
		return false;

	switch (slot->type) {
	case AEGEAN_HOOK_SOCK_DGRAM:
		return slot->port == desc->dgram.port;
	case AEGEAN_HOOK_SOCK_STREAM:
		return slot->port == desc->stream.port;
	default:
		return false;
	}
}

struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc)
{
	struct aegean_active_cb *new_cb, *old_cb;
	struct aegean_handle *handle;
	struct aegean_slot *slot;
	int err;

	if (!desc || !desc->slot_name || !desc->slot_name[0])
		return ERR_PTR(-EINVAL);
	if (strnlen(desc->slot_name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	switch (desc->type) {
	case AEGEAN_HOOK_SOCK_DGRAM:
		if (desc->dgram.port == 0 || !desc->dgram.on_rx)
			return ERR_PTR(-EINVAL);
		break;
	case AEGEAN_HOOK_SOCK_STREAM:
		if (desc->stream.port == 0 || !desc->stream.on_rx)
			return ERR_PTR(-EINVAL);
		break;
	default:
		return ERR_PTR(-EINVAL);
	}

	new_cb = aegean_cb_alloc(desc);
	if (IS_ERR(new_cb))
		return ERR_CAST(new_cb);

	handle = kzalloc(sizeof(*handle), GFP_KERNEL);
	if (!handle) {
		percpu_ref_exit(&new_cb->ref);
		kfree(new_cb);
		return ERR_PTR(-ENOMEM);
	}

	mutex_lock(&slot_mutex);

	slot = aegean_slot_find_locked(desc->slot_name);
	if (slot) {
		if (!aegean_slot_target_matches(slot, desc)) {
			mutex_unlock(&slot_mutex);
			percpu_ref_exit(&new_cb->ref);
			kfree(new_cb);
			kfree(handle);
			return ERR_PTR(-EEXIST);
		}

		old_cb = rcu_dereference_protected(slot->active,
						   lockdep_is_held(&slot_mutex));
		rcu_assign_pointer(slot->active, new_cb);
		atomic64_inc(&slot->replacements);
		refcount_inc(&slot->refcnt);

		handle->slot = slot;
		handle->cb = new_cb;

		aegean_cb_kill_and_wait(old_cb);
		pr_info("hot-replaced slot '%s' (replacements=%lld)\n",
			slot->name, atomic64_read(&slot->replacements));
		mutex_unlock(&slot_mutex);
		return handle;
	}

	slot = kzalloc(sizeof(*slot), GFP_KERNEL);
	if (!slot) {
		err = -ENOMEM;
		goto err_unlock;
	}

	slot->invocations = alloc_percpu(u64);
	if (!slot->invocations) {
		kfree(slot);
		err = -ENOMEM;
		goto err_unlock;
	}

	INIT_LIST_HEAD(&slot->list);
	refcount_set(&slot->refcnt, 1);
	strscpy(slot->name, desc->slot_name, sizeof(slot->name));
	slot->type = desc->type;
	slot->port = (desc->type == AEGEAN_HOOK_SOCK_DGRAM) ?
		     desc->dgram.port : desc->stream.port;
	RCU_INIT_POINTER(slot->active, new_cb);

	err = aegean_slot_attach_backend(slot);
	if (err) {
		free_percpu(slot->invocations);
		kfree(slot);
		goto err_unlock;
	}

	slot->backend_attached = true;
	list_add_tail(&slot->list, &slot_list);

	handle->slot = slot;
	handle->cb = new_cb;

	pr_info("registered slot '%s' (type=%d port=%u)\n",
		slot->name, slot->type, slot->port);
	mutex_unlock(&slot_mutex);
	return handle;

err_unlock:
	mutex_unlock(&slot_mutex);
	percpu_ref_exit(&new_cb->ref);
	kfree(new_cb);
	kfree(handle);
	return ERR_PTR(err);
}
EXPORT_SYMBOL_GPL(aegean_hook_register);

void aegean_hook_unregister(struct aegean_handle *h)
{
	struct aegean_active_cb *cur;
	struct aegean_slot *slot;
	struct aegean_active_cb *cb;

	if (IS_ERR_OR_NULL(h))
		return;

	mutex_lock(&slot_mutex);

	slot = h->slot;
	cb = h->cb;
	cur = rcu_dereference_protected(slot->active,
					lockdep_is_held(&slot_mutex));

	if (cur == cb) {
		rcu_assign_pointer(slot->active, NULL);
		aegean_slot_detach_backend(slot);
		if (!list_empty(&slot->list))
			list_del_init(&slot->list);
		pr_info("unregistered active slot '%s'\n", slot->name);
	} else {
		pr_info("released superseded handle for slot '%s'\n", slot->name);
	}

	aegean_cb_kill_and_wait(cb);
	kfree(cb);
	kfree(h);
	aegean_slot_put(slot);

	mutex_unlock(&slot_mutex);
}
EXPORT_SYMBOL_GPL(aegean_hook_unregister);

static const char *aegean_hook_type_str(enum aegean_hook_type type)
{
	switch (type) {
	case AEGEAN_HOOK_SOCK_DGRAM:
		return "SOCK_DGRAM";
	case AEGEAN_HOOK_SOCK_STREAM:
		return "SOCK_STREAM";
	default:
		return "UNKNOWN";
	}
}

void aegean_slot_dump(struct seq_file *m)
{
	struct aegean_slot *s;

	seq_puts(m, "[Slots]\n");
	mutex_lock(&slot_mutex);
	if (list_empty(&slot_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(s, &slot_list, list) {
			seq_printf(m,
				   "  %-24s type=%-11s port=%-6u calls=%-10llu swaps=%lld\n",
				   s->name, aegean_hook_type_str(s->type),
				   s->port, aegean_slot_sum_calls(s),
				   atomic64_read(&s->replacements));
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
