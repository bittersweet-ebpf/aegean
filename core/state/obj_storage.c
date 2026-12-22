// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/rhashtable.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tracepoint.h>
#include <net/sock.h>

#include "internal.h"

struct aegean_obj_elem {
	struct rhash_head          node;
	struct rcu_head            rcu;
	unsigned long              key;
	struct aegean_obj_storage *st;
	u8                         data[] __aligned(8);
};

struct aegean_obj_storage {
	struct list_head          list;		/* Global dump list (obj_mutex) */
	struct list_head          type_node;	/* RCU list per object type */
	struct rcu_head           rcu;
	char                      name[AEGEAN_NAME_MAX];
	enum aegean_obj_type      type;
	size_t                    value_size;
	u32                       max_entries;
	aegean_obj_dtor_fn        dtor;
	void                     *dtor_priv;
	struct rhashtable         rht;
	atomic64_t                count;
	atomic64_t                auto_purged;
	bool                      destroying;
};

static const struct rhashtable_params aegean_obj_rht_params = {
	.key_len             = sizeof(unsigned long),
	.key_offset          = offsetof(struct aegean_obj_elem, key),
	.head_offset         = offsetof(struct aegean_obj_elem, node),
	.automatic_shrinking = true,
};

static DEFINE_MUTEX(obj_mutex);
static LIST_HEAD(obj_all_list);
static struct list_head obj_type_lists[AEGEAN_OBJ_TYPE_MAX];
static int obj_type_users[AEGEAN_OBJ_TYPE_MAX];

/* ==================== Destructor hooks ==================== */

static void aegean_obj_elem_free_rcu(struct rcu_head *rcu)
{
	struct aegean_obj_elem *elem =
		container_of(rcu, struct aegean_obj_elem, rcu);
	struct aegean_obj_storage *st = elem->st;

	if (st && st->dtor)
		st->dtor(elem->data, st->dtor_priv);
	kfree(elem);
}

static void aegean_obj_purge_key(enum aegean_obj_type type, const void *obj_ptr)
{
	struct aegean_obj_storage *st;
	unsigned long key = (unsigned long)obj_ptr;

	if (unlikely(!obj_ptr))
		return;

	rcu_read_lock();
	list_for_each_entry_rcu(st, &obj_type_lists[type], type_node) {
		struct aegean_obj_elem *elem;

		if (unlikely(READ_ONCE(st->destroying)))
			continue;

		elem = rhashtable_lookup(&st->rht, &key, aegean_obj_rht_params);
		if (elem && rhashtable_remove_fast(&st->rht, &elem->node,
						   aegean_obj_rht_params) == 0) {
			atomic64_dec(&st->count);
			atomic64_inc(&st->auto_purged);
			call_rcu(&elem->rcu, aegean_obj_elem_free_rcu);
		}
	}
	rcu_read_unlock();
}

/* 1. TASK: sched_process_free tracepoint */
static struct tracepoint *tp_sched_process_free;

static void aegean_find_tp_cb(struct tracepoint *tp, void *priv)
{
	if (!strcmp(tp->name, "sched_process_free"))
		tp_sched_process_free = tp;
}

static void aegean_tp_task_free(void *data, struct task_struct *p)
{
	aegean_obj_purge_key(AEGEAN_OBJ_TASK, p);
}

/* 2. SK: kprobe on __sk_destruct(struct rcu_head *head) */
static int aegean_kp_sk_destruct(struct kprobe *p, struct pt_regs *regs)
{
	struct rcu_head *head = (struct rcu_head *)regs_get_kernel_argument(regs, 0);

	if (head) {
		struct sock *sk = container_of(head, struct sock, sk_rcu);

		aegean_obj_purge_key(AEGEAN_OBJ_SK, sk);
	}
	return 0;
}

static struct kprobe kp_sk_destruct;

/* 3. INODE: kprobe on destroy_inode(struct inode *inode) */
static int aegean_kp_destroy_inode(struct kprobe *p, struct pt_regs *regs)
{
	struct inode *inode = (struct inode *)regs_get_kernel_argument(regs, 0);

	if (inode)
		aegean_obj_purge_key(AEGEAN_OBJ_INODE, inode);
	return 0;
}

static struct kprobe kp_destroy_inode;

/* 4. CGRP: kretprobe on cgroup_destroy_locked(struct cgroup *cgrp) */
struct aegean_cgrp_ret_data {
	struct cgroup *cgrp;
};

static int aegean_krp_cgrp_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct aegean_cgrp_ret_data *d = (struct aegean_cgrp_ret_data *)ri->data;

	d->cgrp = (struct cgroup *)regs_get_kernel_argument(regs, 0);
	return 0;
}

static int aegean_krp_cgrp_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct aegean_cgrp_ret_data *d = (struct aegean_cgrp_ret_data *)ri->data;
	int ret = (int)regs_return_value(regs);

	if (ret == 0 && d->cgrp)
		aegean_obj_purge_key(AEGEAN_OBJ_CGRP, d->cgrp);
	return 0;
}

static struct kretprobe krp_cgrp_destroy;

static int aegean_obj_hook_acquire_locked(enum aegean_obj_type type)
{
	int err = 0;

	if (obj_type_users[type] > 0) {
		obj_type_users[type]++;
		return 0;
	}

	switch (type) {
	case AEGEAN_OBJ_TASK:
		if (!tp_sched_process_free)
			for_each_kernel_tracepoint(aegean_find_tp_cb, NULL);
		if (!tp_sched_process_free)
			return -ENOENT;
		err = tracepoint_probe_register(tp_sched_process_free,
						aegean_tp_task_free, NULL);
		break;

	case AEGEAN_OBJ_SK:
		memset(&kp_sk_destruct, 0, sizeof(kp_sk_destruct));
		kp_sk_destruct.symbol_name = "__sk_destruct";
		kp_sk_destruct.pre_handler = aegean_kp_sk_destruct;
		err = register_kprobe(&kp_sk_destruct);
		break;

	case AEGEAN_OBJ_INODE:
		memset(&kp_destroy_inode, 0, sizeof(kp_destroy_inode));
		kp_destroy_inode.symbol_name = "destroy_inode";
		kp_destroy_inode.pre_handler = aegean_kp_destroy_inode;
		err = register_kprobe(&kp_destroy_inode);
		break;

	case AEGEAN_OBJ_CGRP:
		memset(&krp_cgrp_destroy, 0, sizeof(krp_cgrp_destroy));
		krp_cgrp_destroy.kp.symbol_name = "cgroup_destroy_locked";
		krp_cgrp_destroy.entry_handler  = aegean_krp_cgrp_entry;
		krp_cgrp_destroy.handler        = aegean_krp_cgrp_ret;
		krp_cgrp_destroy.data_size      = sizeof(struct aegean_cgrp_ret_data);
		krp_cgrp_destroy.maxactive      = 32;
		err = register_kretprobe(&krp_cgrp_destroy);
		break;

	default:
		return -EINVAL;
	}

	if (!err)
		obj_type_users[type] = 1;
	return err;
}

static void aegean_obj_hook_release_locked(enum aegean_obj_type type)
{
	if (obj_type_users[type] <= 0)
		return;

	obj_type_users[type]--;
	if (obj_type_users[type] > 0)
		return;

	switch (type) {
	case AEGEAN_OBJ_TASK:
		if (tp_sched_process_free)
			tracepoint_probe_unregister(tp_sched_process_free,
						    aegean_tp_task_free, NULL);
		break;
	case AEGEAN_OBJ_SK:
		unregister_kprobe(&kp_sk_destruct);
		break;
	case AEGEAN_OBJ_INODE:
		unregister_kprobe(&kp_destroy_inode);
		break;
	case AEGEAN_OBJ_CGRP:
		unregister_kretprobe(&krp_cgrp_destroy);
		break;
	default:
		break;
	}
}

/* ==================== Public API ==================== */

struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
			  size_t value_size, u32 max_entries,
			  aegean_obj_dtor_fn dtor, void *dtor_priv)
{
	struct aegean_obj_storage *st;
	int err;

	if (!name || !name[0] || value_size == 0 ||
	    type <= 0 || type >= AEGEAN_OBJ_TYPE_MAX)
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	st = kzalloc(sizeof(*st), GFP_KERNEL);
	if (!st)
		return ERR_PTR(-ENOMEM);

	strscpy(st->name, name, sizeof(st->name));
	st->type        = type;
	st->value_size  = value_size;
	st->max_entries = max_entries;
	st->dtor        = dtor;
	st->dtor_priv   = dtor_priv;
	INIT_LIST_HEAD(&st->list);
	INIT_LIST_HEAD(&st->type_node);

	err = rhashtable_init(&st->rht, &aegean_obj_rht_params);
	if (err) {
		kfree(st);
		return ERR_PTR(err);
	}

	mutex_lock(&obj_mutex);
	err = aegean_obj_hook_acquire_locked(type);
	if (err) {
		mutex_unlock(&obj_mutex);
		rhashtable_destroy(&st->rht);
		kfree(st);
		return ERR_PTR(err);
	}

	list_add_tail(&st->list, &obj_all_list);
	list_add_tail_rcu(&st->type_node, &obj_type_lists[type]);
	mutex_unlock(&obj_mutex);

	pr_info("obj_storage '%s' created (type=%d val_size=%zu max=%u)\n",
		st->name, type, value_size, max_entries);
	return st;
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_create);

void *aegean_obj_storage_get(struct aegean_obj_storage *st,
			     const void *obj_ptr, bool create)
{
	struct aegean_obj_elem *elem, *existing;
	unsigned long key = (unsigned long)obj_ptr;

	if (unlikely(IS_ERR_OR_NULL(st) || !obj_ptr ||
		     READ_ONCE(st->destroying)))
		return NULL;

	elem = rhashtable_lookup_fast(&st->rht, &key, aegean_obj_rht_params);
	if (elem || !create)
		return elem ? elem->data : NULL;

	if (st->max_entries &&
	    atomic64_read(&st->count) >= (s64)st->max_entries)
		return NULL;

	elem = kzalloc(sizeof(*elem) + st->value_size, GFP_ATOMIC);
	if (unlikely(!elem))
		return NULL;

	elem->key = key;
	elem->st  = st;

	existing = rhashtable_lookup_get_insert_fast(&st->rht, &elem->node,
						     aegean_obj_rht_params);
	if (IS_ERR(existing)) {
		kfree(elem);
		return NULL;
	}
	if (existing) {
		kfree(elem);
		return existing->data;
	}

	atomic64_inc(&st->count);
	return elem->data;
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_get);

int aegean_obj_storage_del(struct aegean_obj_storage *st, const void *obj_ptr)
{
	struct aegean_obj_elem *elem;
	unsigned long key = (unsigned long)obj_ptr;
	int ret = -ENOENT;

	if (unlikely(IS_ERR_OR_NULL(st) || !obj_ptr))
		return -EINVAL;

	rcu_read_lock();
	elem = rhashtable_lookup(&st->rht, &key, aegean_obj_rht_params);
	if (elem && rhashtable_remove_fast(&st->rht, &elem->node,
					   aegean_obj_rht_params) == 0) {
		atomic64_dec(&st->count);
		call_rcu(&elem->rcu, aegean_obj_elem_free_rcu);
		ret = 0;
	}
	rcu_read_unlock();
	return ret;
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_del);

static void aegean_obj_rht_free_cb(void *ptr, void *arg)
{
	struct aegean_obj_elem *elem = ptr;
	struct aegean_obj_storage *st = arg;

	if (st->dtor)
		st->dtor(elem->data, st->dtor_priv);
	kfree(elem);
}

void aegean_obj_storage_destroy(struct aegean_obj_storage *st)
{
	if (IS_ERR_OR_NULL(st))
		return;

	WRITE_ONCE(st->destroying, true);

	mutex_lock(&obj_mutex);
	list_del_rcu(&st->type_node);
	list_del_init(&st->list);
	aegean_obj_hook_release_locked(st->type);
	mutex_unlock(&obj_mutex);

	/* Ensure all destructor hooks and call_rcu(dtor) callbacks finish. */
	synchronize_rcu();
	rcu_barrier();

	rhashtable_free_and_destroy(&st->rht, aegean_obj_rht_free_cb, st);
	pr_info("obj_storage '%s' destroyed (auto_purged=%lld)\n",
		st->name, atomic64_read(&st->auto_purged));
	kfree(st);
}
EXPORT_SYMBOL_GPL(aegean_obj_storage_destroy);

static const char *aegean_obj_type_str(enum aegean_obj_type type)
{
	switch (type) {
	case AEGEAN_OBJ_TASK:  return "TASK";
	case AEGEAN_OBJ_SK:    return "SK";
	case AEGEAN_OBJ_INODE: return "INODE";
	case AEGEAN_OBJ_CGRP:  return "CGRP";
	default:               return "UNKNOWN";
	}
}

u32 aegean_obj_storage_count(void)
{
	struct aegean_obj_storage *st;
	u32 n = 0;

	mutex_lock(&obj_mutex);
	list_for_each_entry(st, &obj_all_list, list)
		n++;
	mutex_unlock(&obj_mutex);
	return n;
}

void aegean_obj_storage_dump(struct seq_file *m)
{
	struct aegean_obj_storage *st;

	mutex_lock(&obj_mutex);
	seq_puts(m, "[Object Local Storages]\n");
	if (list_empty(&obj_all_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(st, &obj_all_list, list) {
			seq_printf(m,
				   "  %-24s type=%-6s val=%-6zu entries=%-8lld auto_purged=%lld\n",
				   st->name, aegean_obj_type_str(st->type),
				   st->value_size, atomic64_read(&st->count),
				   atomic64_read(&st->auto_purged));
		}
	}
	mutex_unlock(&obj_mutex);
}

int aegean_obj_storage_init(void)
{
	int i;

	for (i = 0; i < AEGEAN_OBJ_TYPE_MAX; i++)
		INIT_LIST_HEAD(&obj_type_lists[i]);
	return 0;
}

void aegean_obj_storage_exit(void)
{
	mutex_lock(&obj_mutex);
	WARN_ON(!list_empty(&obj_all_list));
	mutex_unlock(&obj_mutex);
	rcu_barrier();
}
