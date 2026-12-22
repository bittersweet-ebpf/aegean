/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean - stock-kernel LKM mechanism layer for kernel offloading plugins.
 *
 * Public narrow contract exported by aegean.ko. The header is application
 * neutral and 100% independent of eBPF: hook slots with RCU multi-policy
 * priority chains, hot-replace, scope filtering, managed async timer/wq,
 * and named persistent memory.
 */
#ifndef _AEGEAN_H_
#define _AEGEAN_H_

#include <linux/types.h>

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
 * - If slot_name does not exist: creates slot and attaches its backend.
 * - If slot_name exists with matching type/target:
 *     * same entry_name (default slot_name) + !EXCL: atomic RCU hot-replace.
 *     * new entry_name: inserts into the slot's priority chain (up to 16).
 * Returns ERR_PTR(-errno) on failure (check with IS_ERR()).
 */
struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc);

/*
 * Remove this handle's entry from its slot, drain in-flight callbacks via
 * percpu_ref, stop/drain any async timers/works bound to this handle, and
 * detach the backend if the slot chain becomes empty.
 */
void aegean_hook_unregister(struct aegean_handle *h);

/* ==================== 4. Named persistent memory ==================== */

/*
 * Acquire a named zero-initialized region owned by aegean.ko. Matching name,
 * size, and layout_ver reconnects to existing contents after plugin reload.
 * Returns NULL on failure (not ERR_PTR). Sleepable process context only.
 */
void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);

/* ==================== 5. Managed async timers & workqueue ==================== */

enum aegean_timer_act {
	AEGEAN_TIMER_NORESTART = 0,	/* One-shot: stop after this callback */
	AEGEAN_TIMER_RESTART,		/* Periodic: re-arm after interval_ns */
};

/* Timer flags */
#define AEGEAN_TIMER_F_SOFTIRQ		0x00U	/* Default: run in hrtimer softirq */
#define AEGEAN_TIMER_F_SLEEPABLE	0x01U	/* Dispatch to sleepable workqueue */

struct aegean_timer;

typedef enum aegean_timer_act (*aegean_timer_fn)(struct aegean_timer *timer,
						 void *priv);

/*
 * Create a managed timer. If owner != NULL, aegean_hook_unregister(owner)
 * automatically stops and drains this timer before returning. Caller must
 * still call aegean_timer_destroy() to free the handle (before or after
 * unregistering owner). Returns ERR_PTR(-errno) on failure. Process context.
 */
struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
					 aegean_timer_fn fn,
					 void *priv, u32 flags);

/*
 * Arm or re-arm timer to fire after delay_ns; if fn returns
 * AEGEAN_TIMER_RESTART, subsequent firings use interval_ns (must be > 0 if
 * restarting). Safe to call from softirq or process context.
 */
int  aegean_timer_start(struct aegean_timer *timer, u64 delay_ns,
			u64 interval_ns);

/* Stop and wait for any running callback; timer may be restarted later. Process ctx. */
void aegean_timer_stop(struct aegean_timer *timer);

/* Permanently stop, drain, detach from owner, and free timer. Process ctx. */
void aegean_timer_destroy(struct aegean_timer *timer);

/* Workqueue flags */
#define AEGEAN_WQ_F_NORMAL		0x00U	/* Standard sleepable workqueue */
#define AEGEAN_WQ_F_HIGHPRI		0x01U	/* High-priority sleepable workqueue */

struct aegean_work;

typedef void (*aegean_work_fn)(struct aegean_work *work, void *priv);

/*
 * Create a managed sleepable work item (optionally bound to owner handle).
 * Returns ERR_PTR(-errno) on failure. Process context only.
 */
struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags);

/*
 * Schedule work item. Safe from softirq or process context.
 * Returns: 0 if newly queued, 1 if already pending, -ESHUTDOWN if stopping.
 */
int  aegean_work_schedule(struct aegean_work *work);
int  aegean_work_schedule_on(struct aegean_work *work, int cpu);

/* Wait for any pending/running invocation to finish. Process context only. */
void aegean_work_flush(struct aegean_work *work);

/* Permanently stop, drain, detach from owner, and free work item. Process ctx. */
void aegean_work_destroy(struct aegean_work *work);

#endif /* _AEGEAN_H_ */
