/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean - stock-kernel LKM mechanism layer for kernel offloading plugins.
 *
 * Public narrow contract exported by aegean.ko. Application neutral and 100%
 * independent of eBPF:
 *  - Socket hooks: SOCK_DGRAM, SOCK_STREAM (with cross-conn send & connect),
 *    SOCK_OPS, SOCK_FILTER, REUSEPORT
 *  - Packet hooks: L2/L3 Netfilter PKT, LWTunnel, L2 RX_HANDLER, DEVMAP/CPUMAP
 *    forwarding, flow dissection & csum helpers
 *  - Core orchestration: RCU multi-policy priority chains, hot-replace, scope,
 *    managed async timer/wq, mmap mem, per-CPU slab, lockless ringbuf,
 *    generic object local storage, stack trace, /dev/aegean_ctl, /proc iter.
 */
#ifndef _AEGEAN_H_
#define _AEGEAN_H_

#include <linux/types.h>
#include "aegean_uapi.h"

struct klp_patch;
struct net;
struct pt_regs;
struct seq_file;
struct sk_buff;
struct sock;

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
	u32    netns_inum;		/* Socket network namespace inode */
};

int aegean_dgram_emit(struct aegean_dgram_ctx *dctx, const void *buf, size_t len);
int aegean_dgram_emit_parts(struct aegean_dgram_ctx *dctx,
			    const void *hdr, size_t hdr_len,
			    const void *body, size_t body_len);

typedef enum aegean_dgram_act (*aegean_dgram_rx_fn)(
	struct aegean_dgram_ctx *dctx,
	const u8 *buf, size_t len,
	struct aegean_dgram_verdict *verdict,
	void *priv);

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
	u32   netns_inum;		/* Socket network namespace inode */
};

typedef enum aegean_stream_act (*aegean_stream_rx_fn)(
	struct aegean_stream_ctx *sctx,
	const u8 *buf, size_t len,
	struct aegean_stream_verdict *verdict,
	void *priv);

typedef void (*aegean_stream_tx_fn)(
	struct aegean_stream_ctx *sctx,
	const u8 *buf, size_t len,
	void *priv);

/* Optional callback invoked when a tracked TCP connection closes or detaches. */
typedef void (*aegean_stream_close_fn)(
	struct aegean_stream_ctx *sctx,
	void *priv);

/*
 * Send bytes to ANY tracked TCP connection by conn_id (cross-connection forward
 * & 1-to-N mirror, equivalent to and surpassing SOCKMAP/SK_MSG).
 * Safe in BOTH softirq (on_rx, dispatches async send work) and process context
 * (sends synchronously under lock_sock).
 */
int aegean_stream_send(u64 conn_id, const void *buf, size_t len);

/*
 * Open an active outbound IPv4 TCP connection and attach it to an existing
 * AEGEAN_HOOK_SOCK_STREAM slot so inbound replies trigger on_rx().
 * netns_inum == 0 uses init_net. Returns conn_id (> 0) or -errno. Process ctx.
 */
s64 aegean_stream_connect_v4(const char *slot_name, __be32 daddr, __be16 dport,
			     u32 netns_inum);

/* Close an outbound connection created by aegean_stream_connect_v4(). Process ctx. */
int aegean_stream_close_conn(u64 conn_id);

/* ==================== 3. Extended socket hooks (SOCK_OPS / FILTER / REUSEPORT) ==================== */

struct aegean_sock_ops_ctx {
	struct sock *sk;		/* Direct access to tcp_sock / sock fields */
	int          old_state;		/* Previous TCP state (TCP_*) */
	int          new_state;		/* New TCP state (TCP_*) */
	u16          family;		/* AF_INET or AF_INET6 */
	__be32       saddr;		/* IPv4 local address (AF_INET) */
	__be32       daddr;		/* IPv4 peer address (AF_INET) */
	__be16       sport;		/* Local port (network byte order) */
	__be16       dport;		/* Peer port (network byte order) */
	u32          srtt_us;		/* Smoothed RTT in microseconds */
	u32          snd_cwnd;		/* Current congestion window */
	u32          netns_inum;
};

/* Invoked on TCP state transitions (kprobe on tcp_set_state). Atomic ctx; no sleep. */
typedef void (*aegean_sock_ops_fn)(struct aegean_sock_ops_ctx *ctx, void *priv);

/* Packet verdict shared by PKT, SOCK_FILTER, RX_HANDLER */
enum aegean_pkt_act {
	AEGEAN_PKT_PASS = 0,		/* Continue chain; default accept if chain ends */
	AEGEAN_PKT_ACCEPT,		/* Short-circuit accept */
	AEGEAN_PKT_DROP,		/* Short-circuit drop */
	AEGEAN_PKT_STOLEN,		/* Plugin took ownership of skb (redirected/queued) */
};

struct aegean_sock_filter_ctx {
	struct sk_buff *skb;
	u8              pf;		/* NFPROTO_IPV4 or NFPROTO_IPV6 */
	u8              l4_proto;	/* IPPROTO_TCP / UDP / ICMP ... */
	__be32          saddr;		/* IPv4 src (network byte order) */
	__be32          daddr;		/* IPv4 dst (network byte order) */
	__be16          sport;		/* L4 src port (network byte order) */
	__be16          dport;		/* L4 dst port (network byte order) */
	u32             netns_inum;
};

typedef enum aegean_pkt_act (*aegean_sock_filter_fn)(
	struct aegean_sock_filter_ctx *ctx, void *priv);

struct aegean_reuseport_ctx {
	struct sk_buff *skb;
	__be32          saddr;
	__be16          sport;
	__be32          daddr;
	__be16          dport;
	u32             netns_inum;
	u32             sock_count;	/* Number of SO_REUSEPORT sockets in group */
};

/* Return index in [0, ctx->sock_count - 1] to steer packet, or < 0 to pass/default. */
typedef int (*aegean_reuseport_fn)(struct aegean_reuseport_ctx *ctx, void *priv);

/* ==================== 4. L2/L3 Packet, LWTunnel & RX Handler hooks ==================== */

enum aegean_pkt_hook {
	AEGEAN_PKT_L2_INGRESS = 1,	/* NFPROTO_NETDEV NF_NETDEV_INGRESS (requires ifname) */
	AEGEAN_PKT_L2_EGRESS,		/* NFPROTO_NETDEV NF_NETDEV_EGRESS (requires ifname) */
	AEGEAN_PKT_L3_PRE_ROUTING,	/* NF_INET_PRE_ROUTING (all netns via pernet) */
	AEGEAN_PKT_L3_LOCAL_IN,		/* NF_INET_LOCAL_IN */
	AEGEAN_PKT_L3_FORWARD,		/* NF_INET_FORWARD */
	AEGEAN_PKT_L3_LOCAL_OUT,	/* NF_INET_LOCAL_OUT */
	AEGEAN_PKT_L3_POST_ROUTING,	/* NF_INET_POST_ROUTING */
};

/* Protocol family selector for L3 packet hooks (0 -> NFPROTO_IPV4) */
#define AEGEAN_PKT_PF_IPV4		2U	/* NFPROTO_IPV4 */
#define AEGEAN_PKT_PF_IPV6		10U	/* NFPROTO_IPV6 */
#define AEGEAN_PKT_PF_INET		1U	/* NFPROTO_INET (IPv4 + IPv6) */

struct aegean_pkt_ctx {
	struct sk_buff *skb;
	int             ifindex;	/* Ingress/egress net_device ifindex */
	u32             netns_inum;
	u16             protocol;	/* skb->protocol (network byte order) */
	u8              hook_point;	/* enum aegean_pkt_hook */
	u8              pf;		/* NFPROTO_* */
	u32             ct_info;	/* nf_conntrack ctinfo (0 if untracked) */
	u32             ct_mark;	/* nf_conntrack mark (0 if untracked) */
};

typedef enum aegean_pkt_act (*aegean_pkt_fn)(struct aegean_pkt_ctx *pctx,
					     void *priv);

/* Lightweight tunnel callbacks (lwtunnel_encap_add_ops, non-BPF encap type) */
typedef int (*aegean_lwt_input_fn)(struct sk_buff *skb, void *priv);
typedef int (*aegean_lwt_output_fn)(struct net *net, struct sock *sk,
				    struct sk_buff *skb, void *priv);
typedef int (*aegean_lwt_xmit_fn)(struct sk_buff *skb, void *priv);

/* L2 netdev_rx_handler callback (custom protocol / flow dissector) */
struct aegean_rx_handler_ctx {
	struct sk_buff *skb;
	int             ifindex;
	u32             netns_inum;
	u16             protocol;
};

typedef enum aegean_pkt_act (*aegean_rx_handler_fn)(
	struct aegean_rx_handler_ctx *ctx, void *priv);

/* Flow dissector output (populated by aegean_pkt_flow_dissect) */
struct aegean_flow_keys {
	u16    n_proto;			/* Network protocol (ETH_P_IP / ETH_P_IPV6) */
	u8     ip_proto;		/* IPPROTO_TCP / UDP / ICMP ... */
	u8     addr_type;		/* 4 = IPv4, 6 = IPv6, 0 = other */
	__be32 src_ip4;
	__be32 dst_ip4;
	__be16 sport;
	__be16 dport;
	u32    flow_hash;
};

/* Packet cloning, DEVMAP/CPUMAP redirect, flow dissection, csum & tunnel helpers */
int aegean_pkt_clone_xmit(struct sk_buff *skb, int target_ifindex);
int aegean_pkt_redirect_dev(struct sk_buff *skb, int target_ifindex);
int aegean_pkt_redirect_cpu(struct sk_buff *skb, int target_cpu);
int aegean_pkt_flow_dissect(const struct sk_buff *skb,
			    struct aegean_flow_keys *out);
int aegean_pkt_l4_csum_update(struct sk_buff *skb);
int aegean_lwt_encap_ip4(struct sk_buff *skb, __be32 saddr, __be32 daddr,
			 u8 proto);

/* ==================== 4b. Tracing, Profiling & Function Override hooks ==================== */

/* 1. Static / raw writable tracepoint (up to 5 register args, zero stack read) */
struct aegean_tp_ctx {
	const char   *tp_name;
	unsigned long args[5];
	u32           cpu;
	u32           pid;
};

typedef void (*aegean_tp_fn)(struct aegean_tp_ctx *ctx, void *priv);

/* 2. Ftrace fentry / multi-function tracing */
struct aegean_ftrace_ctx {
	unsigned long   ip;
	unsigned long   parent_ip;
	struct pt_regs *regs;
	unsigned long   args[6];
	u32             cpu;
	u32             pid;
};

typedef void (*aegean_ftrace_fn)(struct aegean_ftrace_ctx *ctx, void *priv);

/* 3. Kernel kprobe / kretprobe */
struct aegean_kprobe_ctx {
	unsigned long   ip;
	struct pt_regs *regs;
	unsigned long   args[6];	/* Valid on entry (is_ret == false) */
	long            retval;		/* Valid on return (is_ret == true) */
	bool            is_ret;
	u32             cpu;
	u32             pid;
};

typedef void (*aegean_kprobe_fn)(struct aegean_kprobe_ctx *ctx, void *priv);

/* 4. Perf event PMU / software counter profiling */
struct aegean_perf_ctx {
	struct pt_regs *regs;
	u64             ip;
	u64             sample_period;
	u32             cpu;
	u32             pid;
	u32             tgid;
};

typedef void (*aegean_perf_fn)(struct aegean_perf_ctx *ctx, void *priv);

/* 5. Userspace uprobe / uretprobe */
struct aegean_uprobe_ctx {
	struct pt_regs *regs;
	unsigned long   ip;
	unsigned long   offset;
	long            retval;		/* Valid on return (is_ret == true) */
	bool            is_ret;
	u32             pid;
	u32             tgid;
};

typedef void (*aegean_uprobe_fn)(struct aegean_uprobe_ctx *ctx, void *priv);

/* 6. High-risk isolated fmod_ret function short-circuit / return override */
struct aegean_fmod_ctx {
	unsigned long   ip;
	struct pt_regs *regs;
	unsigned long   args[6];
	long            override_ret;	/* Return value when do_override == true */
	bool            do_override;	/* Set true to short-circuit target function */
};

typedef void (*aegean_fmod_fn)(struct aegean_fmod_ctx *ctx, void *priv);

/* Safe wrapper around klp_enable_patch() with denylist verification (process ctx) */
int aegean_klp_enable(struct klp_patch *patch);

/* ==================== 4c. Container Cgroup & Security hooks ==================== */

/* Cgroup SKB direction */
#define AEGEAN_CGRP_SKB_INGRESS		1U	/* NF_INET_LOCAL_IN */
#define AEGEAN_CGRP_SKB_EGRESS		2U	/* NF_INET_LOCAL_OUT */

/* Match target cgroup_id AND all descendant cgroups when set */
#define AEGEAN_CGRP_F_SUBTREE		0x01U

struct aegean_cgrp_skb_ctx {
	struct sk_buff *skb;
	u64             cgroup_id;
	u32             netns_inum;
	u8              pf;		/* NFPROTO_IPV4 or NFPROTO_IPV6 */
	u8              direction;	/* AEGEAN_CGRP_SKB_INGRESS / EGRESS */
	u8              l4_proto;
	__be32          saddr;		/* IPv4 src (network byte order) */
	__be32          daddr;		/* IPv4 dst (network byte order) */
	__be16          sport;		/* L4 src port (network byte order) */
	__be16          dport;		/* L4 dst port (network byte order) */
};

typedef enum aegean_pkt_act (*aegean_cgrp_skb_fn)(
	struct aegean_cgrp_skb_ctx *ctx, void *priv);

/* Cgroup socket / sock_addr / sockopt operations */
enum aegean_cgrp_sock_op {
	AEGEAN_CGRP_SOCK_CREATE = 1,	/* tcp/udp init (return -errno to block) */
	AEGEAN_CGRP_SOCK_RELEASE,	/* tcp/udp destroy (observer) */
	AEGEAN_CGRP_SOCK_CONNECT,	/* connect(): rewrite daddr/dport or return -errno */
	AEGEAN_CGRP_SOCK_SETSOCKOPT,	/* setsockopt(): inspect/modify/handle or -errno */
	AEGEAN_CGRP_SOCK_GETSOCKOPT,	/* getsockopt(): inspect or return -errno */
};

/* Bitmask selecting which operations a CGRP_SOCK slot intercepts (0 = all) */
#define AEGEAN_CGRP_SOCK_M_CREATE	(1U << AEGEAN_CGRP_SOCK_CREATE)
#define AEGEAN_CGRP_SOCK_M_RELEASE	(1U << AEGEAN_CGRP_SOCK_RELEASE)
#define AEGEAN_CGRP_SOCK_M_CONNECT	(1U << AEGEAN_CGRP_SOCK_CONNECT)
#define AEGEAN_CGRP_SOCK_M_SETSOCKOPT	(1U << AEGEAN_CGRP_SOCK_SETSOCKOPT)
#define AEGEAN_CGRP_SOCK_M_GETSOCKOPT	(1U << AEGEAN_CGRP_SOCK_GETSOCKOPT)

struct aegean_cgrp_sock_ctx {
	struct sock              *sk;
	enum aegean_cgrp_sock_op  op;
	u8                        protocol;	/* IPPROTO_TCP or IPPROTO_UDP */
	u64                       cgroup_id;
	u32                       netns_inum;
	/* CONNECT: mutable IPv4 destination (network byte order) */
	__be32                    daddr;
	__be16                    dport;
	bool                      addr_modified;
	/* SETSOCKOPT / GETSOCKOPT */
	int                       level;
	int                       optname;
	void                     *optval;	/* Kernel copy (<= 512B) for setsockopt */
	unsigned int              optlen;
	bool                      opt_modified;	/* Set true if optval was rewritten */
	bool                      handled;	/* Set true to skip kernel setsockopt */
};

/* Return 0 to allow, or negative -errno (e.g. -EPERM) to block. */
typedef int (*aegean_cgrp_sock_fn)(struct aegean_cgrp_sock_ctx *ctx, void *priv);

/* fsnotify-backed synchronous VFS / device / sysctl / exec permission hook */
#define AEGEAN_FS_OPEN_PERM		0x01U	/* FS_OPEN_PERM (open file/dev/sysctl) */
#define AEGEAN_FS_ACCESS_PERM		0x02U	/* FS_ACCESS_PERM (read file/sysctl) */
#define AEGEAN_FS_EXEC_PERM		0x04U	/* FS_OPEN_EXEC_PERM (execve binary) */

struct aegean_sec_fs_ctx {
	const char *path;		/* Resolved full path (may be "" if unavailable) */
	u32         event_mask;		/* AEGEAN_FS_* bit that triggered */
	u32         i_mode;		/* inode->i_mode (S_ISCHR/S_ISBLK/S_ISREG...) */
	u32         dev_major;		/* MAJOR(inode->i_rdev) for char/block devs */
	u32         dev_minor;		/* MINOR(inode->i_rdev) for char/block devs */
	u32         uid;
	u32         pid;
	u64         cgroup_id;
	u32         netns_inum;
};

/* Return 0 to allow, or -EPERM / -errno to synchronously deny VFS operation. */
typedef int (*aegean_sec_fs_fn)(struct aegean_sec_fs_ctx *ctx, void *priv);

/* Emit a structured kernel audit record via audit_log_start/format/end. */
__printf(2, 3)
void aegean_audit_log(const char *tag, const char *fmt, ...);

/* ==================== 5. Scope, registration & chains ==================== */

#define AEGEAN_SCOPE_F_NETNS	0x01U	/* Match target netns inode (net->ns.inum) */
#define AEGEAN_SCOPE_F_CGROUP	0x02U	/* Match target cgroup v2 ID */

struct aegean_scope {
	u32 flags;			/* Bitmask of AEGEAN_SCOPE_F_* */
	u32 netns_inum;			/* Non-zero when AEGEAN_SCOPE_F_NETNS set */
	u64 cgroup_id;			/* Non-zero when AEGEAN_SCOPE_F_CGROUP set */
};

u32 aegean_current_netns_inum(void);
u64 aegean_current_cgroup_id(void);

#define AEGEAN_HOOK_F_REPLACE	0x00U	/* Default: hot-replace same entry_name */
#define AEGEAN_HOOK_F_EXCL	0x01U	/* Return -EEXIST if entry_name exists */

#define AEGEAN_PRIO_DEFAULT	0
#define AEGEAN_SLOT_MAX_CHAIN	16

enum aegean_hook_type {
	AEGEAN_HOOK_SOCK_DGRAM = 1,
	AEGEAN_HOOK_SOCK_STREAM,
	AEGEAN_HOOK_SOCK_OPS,
	AEGEAN_HOOK_SOCK_FILTER,
	AEGEAN_HOOK_REUSEPORT,
	AEGEAN_HOOK_PKT,
	AEGEAN_HOOK_LWT,
	AEGEAN_HOOK_RX_HANDLER,
	AEGEAN_HOOK_TRACEPOINT,
	AEGEAN_HOOK_FTRACE,
	AEGEAN_HOOK_KPROBE,
	AEGEAN_HOOK_PERF,
	AEGEAN_HOOK_UPROBE,
	AEGEAN_HOOK_FMOD_RET,
	AEGEAN_HOOK_CGRP_SKB,
	AEGEAN_HOOK_CGRP_SOCK,
	AEGEAN_HOOK_SEC_FS,
	AEGEAN_HOOK_TYPE_MAX,
};

struct aegean_hook_desc {
	const char           *slot_name;
	enum aegean_hook_type type;
	void                 *priv;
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
			u16                    port;	/* Host byte order */
			aegean_stream_rx_fn    on_rx;
			aegean_stream_tx_fn    on_tx;	/* May be NULL */
			aegean_stream_close_fn on_close;/* May be NULL */
		} stream;
		struct {
			u16                port;	/* 0 = all ports; host byte order */
			aegean_sock_ops_fn on_state;
		} sock_ops;
		struct {
			u16                   port;	/* 0 = all ports; host byte order */
			u8                    l4_proto;	/* 0 = all, or IPPROTO_TCP/UDP */
			aegean_sock_filter_fn on_pkt;
		} sock_filter;
		struct {
			u16                 port;	/* Host byte order, non-zero */
			aegean_reuseport_fn on_select;
		} reuseport;
		struct {
			enum aegean_pkt_hook hook_point;
			u8                   pf;	/* L3: AEGEAN_PKT_PF_* (0->IPV4) */
			const char          *ifname;	/* L2: netdev name (e.g. "lo", "eth0") */
			u32                  netns_inum;/* L2: 0 -> init_net */
			aegean_pkt_fn        on_pkt;
		} pkt;
		struct {
			u16                  encap_type;/* 0 -> default non-BPF slot (RPL) */
			aegean_lwt_input_fn  on_input;	/* May be NULL */
			aegean_lwt_output_fn on_output;	/* May be NULL */
			aegean_lwt_xmit_fn   on_xmit;	/* May be NULL */
		} lwt;
		struct {
			const char          *ifname;	/* Target netdev name */
			u32                  netns_inum;/* 0 -> init_net */
			aegean_rx_handler_fn on_rx;
		} rx_handler;
		struct {
			const char  *tp_name;		/* e.g. "sched_switch" */
			aegean_tp_fn on_event;
		} tracepoint;
		struct {
			/* Single symbol, glob ("vfs_*"), or comma-separated list */
			const char      *filter;
			aegean_ftrace_fn on_entry;
		} ftrace;
		struct {
			const char      *symbol;
			u32              offset;
			aegean_kprobe_fn on_entry;	/* May be NULL if on_ret set */
			aegean_kprobe_fn on_ret;	/* May be NULL if on_entry set */
		} kprobe;
		struct {
			u32            attr_type;	/* PERF_TYPE_SOFTWARE / HARDWARE */
			u64            config;		/* PERF_COUNT_* */
			u64            sample_period;	/* Non-zero sample period */
			int            cpu;		/* -1 = all online CPUs */
			aegean_perf_fn on_sample;
		} perf;
		struct {
			const char      *path;		/* Target binary/lib path */
			u64              offset;	/* File offset in ELF */
			aegean_uprobe_fn on_entry;	/* May be NULL if on_ret set */
			aegean_uprobe_fn on_ret;	/* May be NULL if on_entry set */
		} uprobe;
		struct {
			const char    *symbol;		/* Target ftrace-able kernel symbol */
			aegean_fmod_fn on_call;
		} fmod_ret;
		struct {
			u64                cgroup_id;	/* 0 = all cgroups */
			u8                 direction;	/* AEGEAN_CGRP_SKB_INGRESS / EGRESS */
			u32                cgrp_flags;	/* AEGEAN_CGRP_F_SUBTREE */
			aegean_cgrp_skb_fn on_skb;
		} cgrp_skb;
		struct {
			u64                 cgroup_id;	/* 0 = all cgroups */
			u32                 op_mask;	/* AEGEAN_CGRP_SOCK_M_* (0 = all) */
			u32                 cgrp_flags;	/* AEGEAN_CGRP_F_SUBTREE */
			aegean_cgrp_sock_fn on_op;
		} cgrp_sock;
		struct {
			const char      *path;		/* Target file/dev/dir mount path */
			u32              mask;		/* AEGEAN_FS_*_PERM bitmask */
			bool             watch_sb;	/* false=inode, true=whole superblock */
			u64              cgroup_id;	/* 0 = all cgroups */
			u32              cgrp_flags;	/* AEGEAN_CGRP_F_SUBTREE */
			aegean_sec_fs_fn on_perm;
		} sec_fs;
	};
};

struct aegean_handle;

struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc);
void aegean_hook_unregister(struct aegean_handle *h);

/* ==================== 6. Named persistent memory (mmap-able) ==================== */

void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);

/* ==================== 7. Softirq-safe per-CPU slab ==================== */

struct aegean_slab;

struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
				       u32 max_objs, u32 pcpu_cache);
void *aegean_slab_alloc(struct aegean_slab *slab);
void  aegean_slab_free(struct aegean_slab *slab, void *obj);
void  aegean_slab_destroy(struct aegean_slab *slab);

/* ==================== 8. Bidirectional zero-copy RingBuf ==================== */

#define AEGEAN_RB_F_AUTO_WAKEUP		0x00U
#define AEGEAN_RB_F_FORCE_WAKEUP	0x01U
#define AEGEAN_RB_F_NO_WAKEUP		0x02U

struct aegean_ringbuf;

struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
					u32 direction);
int  aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
		      u32 flags);
typedef void (*aegean_rb_consume_fn)(const void *data, u32 len, void *ctx);
int  aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
		       void *ctx, u32 max_records);
void aegean_rb_destroy(struct aegean_ringbuf *rb);

/* ==================== 9. Generic object local storage ==================== */

enum aegean_obj_type {
	AEGEAN_OBJ_TASK = 1,
	AEGEAN_OBJ_SK,
	AEGEAN_OBJ_INODE,
	AEGEAN_OBJ_CGRP,
	AEGEAN_OBJ_TYPE_MAX,
};

struct aegean_obj_storage;
typedef void (*aegean_obj_dtor_fn)(void *val, void *priv);

struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
			  size_t value_size, u32 max_entries,
			  aegean_obj_dtor_fn dtor, void *dtor_priv);
void *aegean_obj_storage_get(struct aegean_obj_storage *st,
			     const void *obj_ptr, bool create);
int   aegean_obj_storage_del(struct aegean_obj_storage *st,
			     const void *obj_ptr);
void  aegean_obj_storage_destroy(struct aegean_obj_storage *st);

/* ==================== 10. Stack trace helpers ==================== */

u32 aegean_stack_trace_kernel(unsigned long *entries, u32 max_entries, u32 skip);
u32 aegean_stack_trace_user(unsigned long *entries, u32 max_entries);

/* ==================== 11. Managed async timers & workqueue ==================== */

enum aegean_timer_act {
	AEGEAN_TIMER_NORESTART = 0,
	AEGEAN_TIMER_RESTART,
};

#define AEGEAN_TIMER_F_SOFTIRQ		0x00U
#define AEGEAN_TIMER_F_SLEEPABLE	0x01U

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

#define AEGEAN_WQ_F_NORMAL		0x00U
#define AEGEAN_WQ_F_HIGHPRI		0x01U

struct aegean_work;
typedef void (*aegean_work_fn)(struct aegean_work *work, void *priv);

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags);
int  aegean_work_schedule(struct aegean_work *work);
int  aegean_work_schedule_on(struct aegean_work *work, int cpu);
void aegean_work_flush(struct aegean_work *work);
void aegean_work_destroy(struct aegean_work *work);

/* ==================== 12. Control handlers (/dev/aegean_ctl) ==================== */

struct aegean_ctl_handle;
typedef int (*aegean_ctl_fn)(const void *in_buf, size_t in_len,
			     void *out_buf, size_t *out_len,
			     void *priv);

struct aegean_ctl_handle *aegean_ctl_register(const char *name,
					      aegean_ctl_fn fn,
					      void *priv);
void aegean_ctl_unregister(struct aegean_ctl_handle *h);

/* ==================== 13. Kernel object iterators (/proc/aegean/iter) ==================== */

struct aegean_iter_handle;

struct aegean_iter_ops {
	void *(*start)(struct seq_file *m, loff_t *pos, void *priv);
	void *(*next)(struct seq_file *m, void *v, loff_t *pos, void *priv);
	void  (*stop)(struct seq_file *m, void *v, void *priv);
	int   (*show)(struct seq_file *m, void *v, void *priv);
};

struct aegean_iter_handle *
aegean_iter_register(const char *name, const struct aegean_iter_ops *ops,
		     void *priv);
struct aegean_iter_handle *
aegean_iter_register_single(const char *name,
			    int (*show)(struct seq_file *m, void *priv),
			    void *priv);
void aegean_iter_unregister(struct aegean_iter_handle *h);

#endif /* _AEGEAN_H_ */
