/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean network domain contract (provided by aegean_net.ko).
 */
#ifndef _AEGEAN_NET_H_
#define _AEGEAN_NET_H_

#include "abi.h"

struct net;
struct sk_buff;
struct sock;

/* ==================== 1. UDP datagram hook ==================== */

enum aegean_dgram_act {
	AEGEAN_DGRAM_PASS = 0,		/* Pass to next policy or userspace socket */
	AEGEAN_DGRAM_REPLY = 1,		/* Consume datagram and send reply_buf */
	AEGEAN_DGRAM_DROP = 2,		/* Consume and drop datagram */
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
	AEGEAN_STREAM_PASSTHROUGH = 1,	/* Pass to next policy, or wake userspace */
	AEGEAN_STREAM_CONSUME_REPLY = 2,/* Consume consume_len bytes and reply */
	AEGEAN_STREAM_CONSUME_SILENT = 3,/* Consume consume_len bytes, no reply */
};

struct aegean_stream_verdict {
	size_t      consume_len;
	const void *reply_buf;		/* Copied by aegean_net under BH; per-CPU OK */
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

typedef void (*aegean_stream_close_fn)(
	struct aegean_stream_ctx *sctx,
	void *priv);

int aegean_stream_send(u64 conn_id, const void *buf, size_t len);
s64 aegean_stream_connect_v4(const char *slot_name, __be32 daddr, __be16 dport,
			     u32 netns_inum);
int aegean_stream_close_conn(u64 conn_id);

/* ==================== 3. Extended socket hooks ==================== */

struct aegean_sock_ops_ctx {
	struct sock *sk;
	int          old_state;
	int          new_state;
	u16          family;
	__be32       saddr;
	__be32       daddr;
	__be16       sport;
	__be16       dport;
	u32          srtt_us;
	u32          snd_cwnd;
	u32          netns_inum;
};

typedef void (*aegean_sock_ops_fn)(struct aegean_sock_ops_ctx *ctx, void *priv);

struct aegean_sock_filter_ctx {
	struct sk_buff *skb;
	u8              pf;
	u8              l4_proto;
	__be32          saddr;
	__be32          daddr;
	__be16          sport;
	__be16          dport;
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
	u32             sock_count;
};

typedef int (*aegean_reuseport_fn)(struct aegean_reuseport_ctx *ctx, void *priv);

/* ==================== 4. L2/L3 Packet, LWTunnel & RX Handler ==================== */

enum aegean_pkt_hook {
	AEGEAN_PKT_L2_INGRESS = 1,
	AEGEAN_PKT_L2_EGRESS = 2,
	AEGEAN_PKT_L3_PRE_ROUTING = 3,
	AEGEAN_PKT_L3_LOCAL_IN = 4,
	AEGEAN_PKT_L3_FORWARD = 5,
	AEGEAN_PKT_L3_LOCAL_OUT = 6,
	AEGEAN_PKT_L3_POST_ROUTING = 7,
};

#define AEGEAN_PKT_PF_IPV4		2U	/* NFPROTO_IPV4 */
#define AEGEAN_PKT_PF_IPV6		10U	/* NFPROTO_IPV6 */
#define AEGEAN_PKT_PF_INET		1U	/* NFPROTO_INET */

struct aegean_pkt_ctx {
	struct sk_buff *skb;
	int             ifindex;
	u32             netns_inum;
	u16             protocol;
	u8              hook_point;
	u8              pf;
	u32             ct_info;
	u32             ct_mark;
};

typedef enum aegean_pkt_act (*aegean_pkt_fn)(struct aegean_pkt_ctx *pctx,
					     void *priv);

typedef int (*aegean_lwt_input_fn)(struct sk_buff *skb, void *priv);
typedef int (*aegean_lwt_output_fn)(struct net *net, struct sock *sk,
				    struct sk_buff *skb, void *priv);
typedef int (*aegean_lwt_xmit_fn)(struct sk_buff *skb, void *priv);

struct aegean_rx_handler_ctx {
	struct sk_buff *skb;
	int             ifindex;
	u32             netns_inum;
	u16             protocol;
};

typedef enum aegean_pkt_act (*aegean_rx_handler_fn)(
	struct aegean_rx_handler_ctx *ctx, void *priv);

struct aegean_flow_keys {
	u16    n_proto;
	u8     ip_proto;
	u8     addr_type;
	__be32 src_ip4;
	__be32 dst_ip4;
	__be16 sport;
	__be16 dport;
	u32    flow_hash;
};

int aegean_pkt_clone_xmit(struct sk_buff *skb, int target_ifindex);
int aegean_pkt_redirect_dev(struct sk_buff *skb, int target_ifindex);
int aegean_pkt_redirect_cpu(struct sk_buff *skb, int target_cpu);
int aegean_pkt_flow_dissect(const struct sk_buff *skb,
			    struct aegean_flow_keys *out);
int aegean_pkt_l4_csum_update(struct sk_buff *skb);
int aegean_lwt_encap_ip4(struct sk_buff *skb, __be32 saddr, __be32 daddr,
			 u8 proto);

#endif /* _AEGEAN_NET_H_ */
