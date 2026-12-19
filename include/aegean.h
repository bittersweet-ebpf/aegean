/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean - stock-kernel LKM mechanism layer for socket policy plugins.
 *
 * Public narrow contract exported by aegean.ko. The header is application
 * neutral: UDP datagram hooks, TCP stream hooks, RCU hot-replace, and named
 * persistent memory. No packet/XDP, io_uring, fault, trace, or slab APIs.
 */
#ifndef _AEGEAN_H_
#define _AEGEAN_H_

#include <linux/types.h>

/* ==================== 1. UDP datagram hook ==================== */

enum aegean_dgram_act {
	AEGEAN_DGRAM_PASS = 0,		/* Deliver to the userspace UDP socket */
	AEGEAN_DGRAM_REPLY,		/* Consume the datagram and send reply_buf */
	AEGEAN_DGRAM_DROP,		/* Consume and drop the datagram */
};

struct aegean_dgram_verdict {
	const void *reply_buf;		/* Reply payload; per-CPU scratch is OK */
	size_t      reply_len;
};

struct aegean_dgram_ctx {
	__be32 saddr;			/* Peer IPv4 address */
	__be16 sport;			/* Peer UDP port */
	__be32 daddr;			/* Local IPv4 address */
	__be16 dport;			/* Local UDP port */
	void  *raw_ctx;			/* Opaque mechanism-layer context */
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
 * before returning, so plugins may use per-CPU scratch.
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
	AEGEAN_STREAM_PASSTHROUGH,	/* Wake userspace with the unread queue */
	AEGEAN_STREAM_CONSUME_REPLY,	/* Consume consume_len bytes and reply */
	AEGEAN_STREAM_CONSUME_SILENT,	/* Consume consume_len bytes, no reply */
};

struct aegean_stream_verdict {
	size_t      consume_len;
	const void *reply_buf;		/* Copied by aegean.ko before return */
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
 * PASSTHROUGH holds later bytes until userspace sendmsg completes, which
 * preserves TCP pipelining order. Unregistering a live slot restores the
 * native socket callbacks so rmmod does not stall established connections.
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

/* ==================== 3. Registration and hot-replace ==================== */

enum aegean_hook_type {
	AEGEAN_HOOK_SOCK_DGRAM = 1,
	AEGEAN_HOOK_SOCK_STREAM,
};

struct aegean_hook_desc {
	const char           *slot_name;
	enum aegean_hook_type type;
	void                 *priv;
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
 * Register a slot, or atomically hot-replace the callback of an existing
 * slot with the same slot_name and matching type/port.
 */
struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc);

/* Drain in-flight callbacks via percpu_ref, then release the handle. */
void aegean_hook_unregister(struct aegean_handle *h);

/* ==================== 4. Named persistent memory ==================== */

/*
 * Acquire a named zero-initialized region owned by aegean.ko. Matching name,
 * size, and layout_ver reconnects to existing contents after plugin reload.
 */
void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);

#endif /* _AEGEAN_H_ */
