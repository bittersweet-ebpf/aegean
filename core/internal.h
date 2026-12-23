/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AEGEAN_INTERNAL_H_
#define _AEGEAN_INTERNAL_H_

#include <linux/atomic.h>
#include <linux/cgroup.h>
#include <linux/completion.h>
#include <linux/if.h>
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
			aegean_stream_rx_fn    on_rx;
			aegean_stream_tx_fn    on_tx;
			aegean_stream_close_fn on_close;
		} stream;
		struct {
			aegean_sock_ops_fn on_state;
		} sock_ops;
		struct {
			aegean_sock_filter_fn on_pkt;
		} sock_filter;
		struct {
			aegean_reuseport_fn on_select;
		} reuseport;
		struct {
			aegean_pkt_fn on_pkt;
		} pkt;
		struct {
			aegean_lwt_input_fn  on_input;
			aegean_lwt_output_fn on_output;
			aegean_lwt_xmit_fn   on_xmit;
		} lwt;
		struct {
			aegean_rx_handler_fn on_rx;
		} rx_handler;
		struct {
			aegean_tp_fn on_event;
		} tracepoint;
		struct {
			aegean_ftrace_fn on_entry;
		} ftrace;
		struct {
			aegean_kprobe_fn on_entry;
			aegean_kprobe_fn on_ret;
		} kprobe;
		struct {
			aegean_perf_fn on_sample;
		} perf;
		struct {
			aegean_uprobe_fn on_entry;
			aegean_uprobe_fn on_ret;
		} uprobe;
		struct {
			aegean_fmod_fn on_call;
		} fmod_ret;
		struct {
			aegean_cgrp_skb_fn on_skb;
		} cgrp_skb;
		struct {
			aegean_cgrp_sock_fn on_op;
		} cgrp_sock;
		struct {
			aegean_sec_fs_fn on_perm;
		} sec_fs;
	};
};

/* Immutable RCU snapshot of sorted active callbacks for lockless hot-path walk */
struct aegean_cb_chain {
	struct rcu_head          rcu;
	u32                      count;
	struct aegean_active_cb *entries[];
};

struct aegean_backend_ops {
	struct module        *owner;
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
	/* Target descriptors used by backends */
	u16                           port;
	u8                            l4_proto;
	u8                            pkt_pf;
	enum aegean_pkt_hook          pkt_hook;
	u16                           lwt_encap_type;
	u32                           target_netns;
	char                          ifname[IFNAMSIZ];
	char                          target_sym[128];
	u64                           target_off;
	u32                           perf_type;
	u64                           perf_config;
	u64                           perf_period;
	int                           perf_cpu;
	u64                           target_cgrp_id;
	u32                           target_flags;
	u32                           target_mask;
	bool                          target_watch_sb;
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

static inline bool aegean_scope_matches_net(const struct aegean_scope *scope,
					    u32 netns_inum, struct sock *sk)
{
	if (likely(!scope->flags))
		return true;

	if (scope->flags & AEGEAN_SCOPE_F_NETNS) {
		if (netns_inum != scope->netns_inum)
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

static inline bool aegean_scope_matches_sock(const struct aegean_scope *scope,
					     struct sock *sk)
{
	if (likely(!scope->flags))
		return true;
	if (!sk)
		return false;
	return aegean_scope_matches_net(scope, sock_net(sk)->ns.inum, sk);
}

static inline bool aegean_scope_matches_current(const struct aegean_scope *scope)
{
	if (likely(!scope->flags))
		return true;

	if (scope->flags & AEGEAN_SCOPE_F_NETNS) {
		if (aegean_current_netns_inum() != scope->netns_inum)
			return false;
	}
	if (scope->flags & AEGEAN_SCOPE_F_CGROUP) {
		if (aegean_current_cgroup_id() != scope->cgroup_id)
			return false;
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
struct aegean_slot *aegean_slot_get_by_name(const char *name,
					    enum aegean_hook_type type);
u32  aegean_slot_count(void);
u32  aegean_slot_snapshot(struct aegean_ctl_slot_info *out, u32 max_slots);
int  aegean_slot_detach_by_name(const char *slot_name, const char *entry_name);
int  aegean_slot_verify_entry(const char *slot_name, const char *entry_name);

/* Net namespace lookup helper (returns net with get_net() ref or NULL) */
struct net *aegean_get_net_by_inum(u32 netns_inum);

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

int  aegean_sock_ext_init(void);
void aegean_sock_ext_exit(void);

int  aegean_net_pkt_init(void);
void aegean_net_pkt_exit(void);

int  aegean_trace_init(void);
void aegean_trace_exit(void);

int  aegean_klp_init(void);
void aegean_klp_exit(void);

int  aegean_sec_init(void);
void aegean_sec_exit(void);

#endif /* _AEGEAN_INTERNAL_H_ */
