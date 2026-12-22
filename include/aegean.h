/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean - stock-kernel LKM mechanism layer for kernel offloading plugins.
 *
 * Public narrow contract exported by aegean.ko. The header is application
 * neutral and 100% independent of eBPF: hook slots with RCU multi-policy
 * priority chains, hot-replace, scope filtering, managed async timer/wq,
 * zero-copy mmap persistent memory, per-CPU slab, lockless bidirectional
 * ringbuf, generic object local storage, stack trace helpers, /dev/aegean_ctl
 * control handlers, and seq_file iterators.
 */
#ifndef _AEGEAN_H_
#define _AEGEAN_H_

#include <linux/types.h>
#include "aegean_uapi.h"

struct seq_file;

/* ==================== 1. UDP datagram hook ==================== */

enum aegean_dgram_act {
	AEGEAN_DGRAM_PASS = 0,		/* Pass to next policy or userspace socket */
	AEGEAN_DGRAM_REPLY,		/* Consume datagram and send reply_buf */
	AEGEAN_DGRAM_DROP,		/* Consume and drop datagram */
};

struct aegean_dgram_verdict {
	const void *reply_buf;		/* Reply payload; per-CPU scratch is OK */
	size_t      reply_len;
};

struct aegean_dgram_ctx {
	__be32 saddr;			/* Peer IPv4 (on_rx) / local IPv4 (on_tx) */
	__be16 sport;			/* Peer port (on_rx) / local port (on_tx) */
	__be32 daddr;			/* Local IPv4 (on_rx) / peer IPv4 (on_tx) */
	__be16 dport;			/* Local port (on_rx) / peer port (on_tx) */
	void  *raw_ctx;			/* Opaque mechanism-layer context (on_rx only) */
};

/*
 * Emit one extra UDP datagram to the peer of the current on_rx() packet.
 * Used for 1-to-N fan-out (for example a Multi-GET that exceeds one MTU).
 * Call zero or more times from on_rx() before returning AEGEAN_DGRAM_REPLY
 * (final datagram) or AEGEAN_DGRAM_DROP.
 */
int aegean_dgram_emit(struct aegean_dgram_ctx *dctx, const void *buf, size_t len);
int aegean_dgram_emit_parts(struct aegean_dgram_ctx *dctx,
			    const void *hdr, size_t hdr_len,
			    const void *body, size_t body_len);

/*
 * Softirq RX callback, invoked from udp_sk->encap_rcv() before the skb is
 * queued to userspace. On AEGEAN_DGRAM_REPLY, aegean.ko copies reply_buf
 * before leaving softirq, so plugins may use per-CPU scratch (never stack).
 * Returning AEGEAN_DGRAM_PASS advances to the next policy in the slot chain.
 */
typedef enum aegean_dgram_act (*aegean_dgram_rx_fn)(
	struct aegean_dgram_ctx *dctx,
	const u8 *buf, size_t len,
	struct aegean_dgram_verdict *verdict,
	void *priv);

/* Optional observer of userspace sendmsg() on a tracked UDP socket. */
typedef void (*aegean_dgram_tx_fn)(
	struct aegean_dgram_ctx *dctx,
	const u8 *buf, size_t len,
	void *priv);

/* ==================== 2. TCP stream hook ==================== */

enum aegean_stream_act {
	AEGEAN_STREAM_NEED_MORE = 0,	/* Partial frame; wait for more bytes */
	AEGEAN_STREAM_PASSTHROUGH,	/* Pass to next policy, or wake userspace */
	AEGEAN_STREAM_CONSUME_REPLY,	/* Consume consume_len bytes and reply */
	AEGEAN_STREAM_CONSUME_SILENT,	/* Consume consume_len bytes, no reply */
};

struct aegean_stream_verdict {
	size_t      consume_len;
	const void *reply_buf;		/* Copied by aegean.ko under BH; per-CPU OK */
	size_t      reply_len;
};

struct aegean_stream_ctx {
	u64   conn_id;
	void *conn_priv;
};

/*
 * Lossless peek of ordered unread TCP bytes. Returning CONSUME_* may cover
 * several pipelined requests in one verdict; aegean.ko then drains any
 * remaining unread bytes so a single segment can carry a request batch.
 * PASSTHROUGH advances to the next policy in the slot chain; if all policies
 * pass, userspace is woken and later bytes are held until sendmsg completes.
 * Unregistering a live slot restores native callbacks so rmmod never stalls.
 */
typedef enum aegean_stream_act (*aegean_stream_rx_fn)(
	struct aegean_stream_ctx *sctx,
	const u8 *buf, size_t len,
	struct aegean_stream_verdict *verdict,
	void *priv);

/* Optional observer of userspace sendmsg() on a tracked TCP connection. */
typedef void (*aegean_stream_tx_fn)(
	struct aegean_stream_ctx *sctx,
	const u8 *buf, size_t len,
	void *priv);

/* ==================== 3. Scope, registration & chains ==================== */

/* Scope filter flags (zero = global, no filtering) */
#define AEGEAN_SCOPE_F_NETNS	0x01U	/* Match target netns inode (net->ns.inum) */
#define AEGEAN_SCOPE_F_CGROUP	0x02U	/* Match target cgroup v2 ID */

struct aegean_scope {
	u32 flags;			/* Bitmask of AEGEAN_SCOPE_F_* */
	u32 netns_inum;			/* Non-zero when AEGEAN_SCOPE_F_NETNS set */
	u64 cgroup_id;			/* Non-zero when AEGEAN_SCOPE_F_CGROUP set */
};

/* Helper queries for current task's netns / cgroup v2 ID (safe in process/RCU) */
u32 aegean_current_netns_inum(void);
u64 aegean_current_cgroup_id(void);

/* Registration flags (desc->flags) */
#define AEGEAN_HOOK_F_REPLACE	0x00U	/* Default: hot-replace same entry_name */
#define AEGEAN_HOOK_F_EXCL	0x01U	/* Return -EEXIST if entry_name exists */

#define AEGEAN_PRIO_DEFAULT	0
#define AEGEAN_SLOT_MAX_CHAIN	16

enum aegean_hook_type {
	AEGEAN_HOOK_SOCK_DGRAM = 1,
	AEGEAN_HOOK_SOCK_STREAM,
	AEGEAN_HOOK_TYPE_MAX,
};

struct aegean_hook_desc {
	const char           *slot_name;
	enum aegean_hook_type type;
	void                 *priv;
	/*
	 * Multi-policy chain & scope controls (zero-initialized defaults preserve
	 * legacy single-entry hot-replace behavior):
	 *   entry_name == NULL -> defaults to slot_name
	 *   priority           -> lower runs first; ties follow registration order
	 *   flags              -> AEGEAN_HOOK_F_REPLACE (0) or AEGEAN_HOOK_F_EXCL
	 *   scope              -> optional netns/cgroup filter (flags == 0: global)
	 */
	const char           *entry_name;
	s32                   priority;
	u32                   flags;
	struct aegean_scope   scope;
	union {
		struct {
			u16                port;	/* Host byte order */
			aegean_dgram_rx_fn on_rx;
			aegean_dgram_tx_fn on_tx;	/* May be NULL */
		} dgram;
		struct {
			u16                 port;	/* Host byte order */
			aegean_stream_rx_fn on_rx;
			aegean_stream_tx_fn on_tx;	/* May be NULL */
		} stream;
	};
};

struct aegean_handle;

/*
 * Register a policy entry into a slot.
 * Returns ERR_PTR(-errno) on failure (check with IS_ERR()).
 */
struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc);

/*
 * Remove this handle's entry from its slot, drain in-flight callbacks via
 * percpu_ref, stop/drain any async timers/works bound to this handle, and
 * detach the backend if the slot chain becomes empty.
 */
void aegean_hook_unregister(struct aegean_handle *h);

/* ==================== 4. Named persistent memory (mmap-able) ==================== */

/*
 * Acquire a named zero-initialized vmalloc_user region owned by aegean.ko.
 * Matching name, size, and layout_ver reconnects to existing contents after
 * plugin reload. Userspace may zero-copy mmap this region via /dev/aegean_ctl
 * (AEGEAN_CTL_OPEN_MEM). Returns NULL on failure (not ERR_PTR). Process ctx.
 */
void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);

/* ==================== 5. Softirq-safe per-CPU slab ==================== */

struct aegean_slab;

/*
 * Create a bounded softirq-safe object pool with per-CPU lockless fast-path
 * freelists. pcpu_cache == 0 uses a sensible default (32). Process ctx only.
 * Returns ERR_PTR(-errno) on failure.
 */
struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
				       u32 max_objs, u32 pcpu_cache);
/* Safe in softirq / hardirq / process context; never sleeps; NULL when full. */
void *aegean_slab_alloc(struct aegean_slab *slab);
void  aegean_slab_free(struct aegean_slab *slab, void *obj);
/* Process context only. */
void  aegean_slab_destroy(struct aegean_slab *slab);

/* ==================== 6. Bidirectional zero-copy RingBuf ==================== */

/* Submit flags (aegean_rb_submit) */
#define AEGEAN_RB_F_AUTO_WAKEUP		0x00U	/* Wake poll/epoll if ring was empty */
#define AEGEAN_RB_F_FORCE_WAKEUP	0x01U	/* Always wake poll/epoll waiters */
#define AEGEAN_RB_F_NO_WAKEUP		0x02U	/* Suppress wakeup (batching) */

struct aegean_ringbuf;

/*
 * Create a named zero-copy ring buffer (direction: AEGEAN_RB_K2U or AEGEAN_RB_U2K).
 * data_size must be a power of 2 in [PAGE_SIZE, 64MB]. Userspace opens it via
 * /dev/aegean_ctl (AEGEAN_CTL_OPEN_RINGBUF) for mmap + poll/epoll.
 * Returns ERR_PTR(-errno) on failure. Process ctx only.
 */
struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
					u32 direction);

/* Kernel producer -> User consumer (AEGEAN_RB_K2U). Safe in softirq/process. */
int  aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
		      u32 flags);

/* User producer -> Kernel consumer (AEGEAN_RB_U2K). Safe in softirq/process. */
typedef void (*aegean_rb_consume_fn)(const void *data, u32 len, void *ctx);
int  aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
		       void *ctx, u32 max_records);

/* Detach name and drop plugin reference (memory frees after last user FD closes). */
void aegean_rb_destroy(struct aegean_ringbuf *rb);

/* ==================== 7. Generic object local storage ==================== */

enum aegean_obj_type {
	AEGEAN_OBJ_TASK = 1,	/* key: struct task_struct * (cleaned on task free) */
	AEGEAN_OBJ_SK,		/* key: struct sock *        (cleaned on __sk_destruct) */
	AEGEAN_OBJ_INODE,	/* key: struct inode *       (cleaned on destroy_inode) */
	AEGEAN_OBJ_CGRP,	/* key: struct cgroup *      (cleaned on cgroup destroy) */
	AEGEAN_OBJ_TYPE_MAX,
};

struct aegean_obj_storage;

/* Optional destructor called before freeing a value (may run in atomic/RCU ctx!) */
typedef void (*aegean_obj_dtor_fn)(void *val, void *priv);

/*
 * Create a per-object local storage table backed by rhashtable with automatic
 * kernel object destruction cleanup. max_entries == 0 means unbounded.
 * Returns ERR_PTR(-errno) on failure. Process ctx only.
 */
struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
			  size_t value_size, u32 max_entries,
			  aegean_obj_dtor_fn dtor, void *dtor_priv);

/*
 * Lookup (or atomically allocate zero-initialized value if create == true).
 * Safe in softirq and process ctx. Caller MUST hold rcu_read_lock() while
 * dereferencing the returned pointer! Returns NULL if not found / OOM / full.
 */
void *aegean_obj_storage_get(struct aegean_obj_storage *st,
			     const void *obj_ptr, bool create);

/* Remove entry for obj_ptr (0 on success, -ENOENT if absent). Softirq/process safe. */
int   aegean_obj_storage_del(struct aegean_obj_storage *st,
			     const void *obj_ptr);

/* Destroy storage, purge all remaining entries, and unhook destructor. Process ctx. */
void  aegean_obj_storage_destroy(struct aegean_obj_storage *st);

/* ==================== 8. Stack trace helpers ==================== */

/* Capture kernel stack trace (wraps stack_trace_save). Softirq/process safe. */
u32 aegean_stack_trace_kernel(unsigned long *entries, u32 max_entries, u32 skip);

/* Capture current task's user FP stack trace via nofault copy. Softirq/process safe. */
u32 aegean_stack_trace_user(unsigned long *entries, u32 max_entries);

/* ==================== 9. Managed async timers & workqueue ==================== */

enum aegean_timer_act {
	AEGEAN_TIMER_NORESTART = 0,	/* One-shot: stop after this callback */
	AEGEAN_TIMER_RESTART,		/* Periodic: re-arm after interval_ns */
};

#define AEGEAN_TIMER_F_SOFTIRQ		0x00U	/* Default: run in hrtimer softirq */
#define AEGEAN_TIMER_F_SLEEPABLE	0x01U	/* Dispatch to sleepable workqueue */

struct aegean_timer;

typedef enum aegean_timer_act (*aegean_timer_fn)(struct aegean_timer *timer,
						 void *priv);

struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
					 aegean_timer_fn fn,
					 void *priv, u32 flags);
int  aegean_timer_start(struct aegean_timer *timer, u64 delay_ns,
			u64 interval_ns);
void aegean_timer_stop(struct aegean_timer *timer);
void aegean_timer_destroy(struct aegean_timer *timer);

#define AEGEAN_WQ_F_NORMAL		0x00U	/* Standard sleepable workqueue */
#define AEGEAN_WQ_F_HIGHPRI		0x01U	/* High-priority sleepable workqueue */

struct aegean_work;

typedef void (*aegean_work_fn)(struct aegean_work *work, void *priv);

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags);
int  aegean_work_schedule(struct aegean_work *work);
int  aegean_work_schedule_on(struct aegean_work *work, int cpu);
void aegean_work_flush(struct aegean_work *work);
void aegean_work_destroy(struct aegean_work *work);

/* ==================== 10. Control handlers (/dev/aegean_ctl) ==================== */

struct aegean_ctl_handle;

/*
 * Sleepable process-context callback invoked by userspace ioctl(AEGEAN_CTL_CALL)
 * (equivalent to BPF_PROG_TYPE_SYSCALL). *out_len holds capacity on entry and
 * should be set to bytes written on return.
 */
typedef int (*aegean_ctl_fn)(const void *in_buf, size_t in_len,
			     void *out_buf, size_t *out_len,
			     void *priv);

struct aegean_ctl_handle *aegean_ctl_register(const char *name,
					      aegean_ctl_fn fn,
					      void *priv);
void aegean_ctl_unregister(struct aegean_ctl_handle *h);

/* ==================== 11. Kernel object iterators (/proc/aegean/iter) ==================== */

struct aegean_iter_handle;

struct aegean_iter_ops {
	void *(*start)(struct seq_file *m, loff_t *pos, void *priv);
	void *(*next)(struct seq_file *m, void *v, loff_t *pos, void *priv);
	void  (*stop)(struct seq_file *m, void *v, void *priv);
	int   (*show)(struct seq_file *m, void *v, void *priv);
};

/* Register a seq_file iterator at /proc/aegean/iter/<name>. Process ctx only. */
struct aegean_iter_handle *
aegean_iter_register(const char *name, const struct aegean_iter_ops *ops,
		     void *priv);

/* Register a single-shot iterator at /proc/aegean/iter/<name>. Process ctx only. */
struct aegean_iter_handle *
aegean_iter_register_single(const char *name,
			    int (*show)(struct seq_file *m, void *priv),
			    void *priv);

void aegean_iter_unregister(struct aegean_iter_handle *h);

#endif /* _AEGEAN_H_ */
