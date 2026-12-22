/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AEGEAN_INTERNAL_H_
#define _AEGEAN_INTERNAL_H_

#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/completion.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/percpu-refcount.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <net/net_namespace.h>
#include <net/sock.h>

#include "aegean.h"

#define AEGEAN_NAME_MAX		AEGEAN_UAPI_NAME_MAX

struct aegean_slot;

struct aegean_active_cb {
	struct list_head      node;		/* Linked in slot->entries (under slot_mutex) */
	struct percpu_ref     ref;
	struct completion     drained;
	bool                  killed;
	bool                  superseded;
	char                  entry_name[AEGEAN_NAME_MAX];
	s32                   priority;
	u64                   seq;		/* Tie-breaker: registration order */
	struct aegean_scope   scope;
	void                 *priv;

	/* Managed async items bound to this callback handle */
	spinlock_t            async_lock;
	bool                  async_closing;
	struct list_head      timers;
	struct list_head      works;

	union {
		struct {
			aegean_dgram_rx_fn on_rx;
			aegean_dgram_tx_fn on_tx;
		} dgram;
		struct {
			aegean_stream_rx_fn on_rx;
			aegean_stream_tx_fn on_tx;
		} stream;
	};
};

/* Immutable RCU snapshot of sorted active callbacks for lockless hot-path walk */
struct aegean_cb_chain {
	struct rcu_head          rcu;
	u32                      count;
	struct aegean_active_cb *entries[];
};

struct aegean_backend_ops {
	enum aegean_hook_type type;
	const char           *name;
	int  (*validate)(const struct aegean_hook_desc *desc);
	int  (*init_cb)(struct aegean_active_cb *cb,
			const struct aegean_hook_desc *desc);
	int  (*init_slot)(struct aegean_slot *slot,
			  const struct aegean_hook_desc *desc);
	bool (*target_matches)(const struct aegean_slot *slot,
			       const struct aegean_hook_desc *desc);
	int  (*attach)(struct aegean_slot *slot);
	void (*detach)(struct aegean_slot *slot);
	void (*format_target)(const struct aegean_slot *slot,
			      struct seq_file *m);
	void (*dump)(struct seq_file *m);
};

struct aegean_slot {
	struct list_head              list;
	struct rcu_head               rcu;
	refcount_t                    refcnt;
	char                          name[AEGEAN_NAME_MAX];
	enum aegean_hook_type         type;
	const struct aegean_backend_ops *ops;
	u16                           port;		/* Target port for socket hooks */
	struct list_head              entries;		/* Sorted active entries (slot_mutex) */
	u32                           entry_count;
	struct aegean_cb_chain __rcu *chain;		/* RCU hot-path snapshot */
	void                         *backend_priv;
	bool                          backend_attached;
	u64 __percpu                 *invocations;
	atomic64_t                    replacements;
};

static inline void aegean_slot_inc_calls(struct aegean_slot *slot)
{
	if (likely(slot->invocations))
		this_cpu_inc(*slot->invocations);
}

static inline u64 aegean_slot_sum_calls(const struct aegean_slot *slot)
{
	u64 total = 0;
	int cpu;

	if (!slot->invocations)
		return 0;
	for_each_possible_cpu(cpu)
		total += READ_ONCE(*per_cpu_ptr(slot->invocations, cpu));
	return total;
}

struct aegean_handle {
	struct aegean_slot      *slot;
	struct aegean_active_cb *cb;
};

/* Hot-path RCU chain helpers: caller must hold rcu_read_lock(). */
static inline struct aegean_cb_chain *
aegean_slot_get_chain_rcu(struct aegean_slot *slot)
{
	return rcu_dereference(slot->chain);
}

static inline bool aegean_cb_tryget(struct aegean_active_cb *cb)
{
	return likely(cb && percpu_ref_tryget_live(&cb->ref));
}

static inline void aegean_cb_put(struct aegean_active_cb *cb)
{
	percpu_ref_put(&cb->ref);
}

static inline bool aegean_scope_matches_sock(const struct aegean_scope *scope,
					     struct sock *sk)
{
	if (likely(!scope->flags))
		return true;

	if (scope->flags & AEGEAN_SCOPE_F_NETNS) {
		if (!sk || sock_net(sk)->ns.inum != scope->netns_inum)
			return false;
	}

	if (scope->flags & AEGEAN_SCOPE_F_CGROUP) {
#ifdef CONFIG_SOCK_CGROUP_DATA
		struct cgroup *cgrp;

		if (!sk)
			return false;
		cgrp = sock_cgroup_ptr(&sk->sk_cgrp_data);
		if (!cgrp || cgroup_id(cgrp) != scope->cgroup_id)
			return false;
#else
		return false;
#endif
	}

	return true;
}

/* Backend registry & slot core */
int  aegean_backend_register(const struct aegean_backend_ops *ops);
void aegean_backend_unregister(enum aegean_hook_type type);
void aegean_backend_dump_all(struct seq_file *m);

int  aegean_slot_init(void);
void aegean_slot_exit(void);
void aegean_slot_dump(struct seq_file *m);
void aegean_slot_put(struct aegean_slot *slot);
u32  aegean_slot_count(void);
u32  aegean_slot_snapshot(struct aegean_ctl_slot_info *out, u32 max_slots);
int  aegean_slot_detach_by_name(const char *slot_name, const char *entry_name);
int  aegean_slot_verify_entry(const char *slot_name, const char *entry_name);

/* Persistent memory (state/mem.c) */
int  aegean_mem_init(void);
void aegean_mem_exit(void);
void aegean_mem_dump(struct seq_file *m);
u32  aegean_mem_count(void);
int  aegean_mem_open_fd(const char *name, struct aegean_ctl_open_mem *out);

/* Per-CPU slab (state/slab.c) */
int  aegean_slab_init(void);
void aegean_slab_exit(void);
void aegean_slab_dump(struct seq_file *m);
u32  aegean_slab_count(void);

/* Zero-copy ringbuf (state/ringbuf.c) */
int  aegean_rb_init(void);
void aegean_rb_exit(void);
void aegean_rb_dump(struct seq_file *m);
u32  aegean_rb_count(void);
int  aegean_rb_open_fd(const char *name, struct aegean_ctl_open_rb *out);

/* Object local storage (state/obj_storage.c) */
int  aegean_obj_storage_init(void);
void aegean_obj_storage_exit(void);
void aegean_obj_storage_dump(struct seq_file *m);
u32  aegean_obj_storage_count(void);

/* Managed async timers & workqueue (async.c) */
int  aegean_async_init(void);
void aegean_async_exit(void);
void aegean_async_drain_cb(struct aegean_active_cb *cb);
void aegean_async_dump(struct seq_file *m);

/* Control plane /dev/aegean_ctl (ctl.c) */
int  aegean_ctl_init(void);
void aegean_ctl_exit(void);
void aegean_ctl_dump(struct seq_file *m);

/* Object iterators /proc/aegean/iter (iter.c) */
int  aegean_iter_init(void);
void aegean_iter_exit(void);
void aegean_iter_dump(struct seq_file *m);
u32  aegean_iter_count(void);

/* Built-in hook backends */
int  aegean_dgram_init(void);
void aegean_dgram_exit(void);

int  aegean_stream_init(void);
void aegean_stream_exit(void);

#endif /* _AEGEAN_INTERNAL_H_ */
