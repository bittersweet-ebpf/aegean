// SPDX-License-Identifier: GPL-2.0
/*
 * Network domain test (requires aegean.ko + aegean_net.ko).
 * Covers: dgram (PASS/REPLY/DROP/1-to-N/multi-netns), stream (peek/pipelining/
 * cross-conn mirror/on_close/active connect), RCU multi-policy chains + EXCL +
 * scope + hot-replace + owner-bound timer/wq drain, SOCK_OPS, SOCK_FILTER,
 * REUSEPORT, L2/L3 PKT rewrite+csum+dissect, LWT.
 */
#define pr_fmt(fmt) "test_net: " fmt

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/in.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/skbuff.h>
#include <linux/string.h>
#include <linux/udp.h>
#include <net/lwtunnel.h>

#include "aegean/core.h"
#include "aegean/net.h"

static int dgram_port = 19998;
module_param(dgram_port, int, 0444);

static int stream_port = 19999;
module_param(stream_port, int, 0444);

static struct aegean_handle *h_dgram_low;
static struct aegean_handle *h_dgram_high;
static struct aegean_handle *h_dgram_initns;
static struct aegean_handle *h_dgram_wrongns;
static struct aegean_handle *h_stream_low;
static struct aegean_handle *h_stream_high;
static struct aegean_handle *h_sock_ops;
static struct aegean_handle *h_sock_filter;
static struct aegean_handle *h_reuseport;
static struct aegean_handle *h_pkt_l3;
static struct aegean_handle *h_pkt_l2;
static struct aegean_handle *h_lwt;
static struct aegean_ctl_handle *g_ctl;

static DEFINE_PER_CPU(char[64], dgram_scratch);
static DEFINE_PER_CPU(char[64], stream_scratch);

static u32 init_netns_inum;
static atomic64_t dst_conn_id      = ATOMIC64_INIT(0);
static atomic64_t stream_closes    = ATOMIC64_INIT(0);
static atomic64_t sock_ops_events  = ATOMIC64_INIT(0);
static atomic64_t l3_rewrites      = ATOMIC64_INIT(0);
static atomic64_t l2_hits          = ATOMIC64_INIT(0);
static atomic64_t dgram_initns_hit = ATOMIC64_INIT(0);
static atomic64_t dgram_other_ns   = ATOMIC64_INIT(0);
static atomic64_t dgram_tx_seen    = ATOMIC64_INIT(0);
static atomic64_t stream_tx_seen   = ATOMIC64_INIT(0);
static atomic64_t owner_t_fires    = ATOMIC64_INIT(0);

static enum aegean_dgram_act
dgram_low_cb(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
	     struct aegean_dgram_verdict *v, void *priv)
{
	char *out = this_cpu_ptr(dgram_scratch);

	if (len == 4 && memcmp(buf, "PING", 4) == 0) {
		memcpy(out, "PONG", 4);
		v->reply_buf = out;
		v->reply_len = 4;
		return AEGEAN_DGRAM_REPLY;
	}
	if (len == 6 && memcmp(buf, "DROPME", 6) == 0)
		return AEGEAN_DGRAM_DROP;
	if (len == 5 && memcmp(buf, "MULTI", 5) == 0) {
		if (aegean_dgram_emit(dctx, "PART1", 5) != 0)
			return AEGEAN_DGRAM_PASS;
		if (aegean_dgram_emit_parts(dctx, "PART", 4, "2", 1) != 0)
			return AEGEAN_DGRAM_DROP;
		memcpy(out, "PART3", 5);
		v->reply_buf = out;
		v->reply_len = 5;
		return AEGEAN_DGRAM_REPLY;
	}
	if (len == 7 && memcmp(buf, "NSCHECK", 7) == 0) {
		if (dctx->netns_inum != init_netns_inum)
			atomic64_inc(&dgram_other_ns);
		memcpy(out, "OTHER_NS", 8);
		v->reply_buf = out;
		v->reply_len = 8;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static enum aegean_dgram_act
dgram_high_cb(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
	      struct aegean_dgram_verdict *v, void *priv)
{
	const char *reply = priv ? (const char *)priv : "HI_V1";

	if (len == 2 && memcmp(buf, "HI", 2) == 0) {
		char *out = this_cpu_ptr(dgram_scratch);
		size_t mlen = strlen(reply);

		memcpy(out, reply, mlen);
		v->reply_buf = out;
		v->reply_len = mlen;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static enum aegean_dgram_act
dgram_initns_cb(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		struct aegean_dgram_verdict *v, void *priv)
{
	if (len == 7 && memcmp(buf, "NSCHECK", 7) == 0) {
		char *out = this_cpu_ptr(dgram_scratch);

		atomic64_inc(&dgram_initns_hit);
		memcpy(out, "INIT_NS", 7);
		v->reply_buf = out;
		v->reply_len = 7;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static enum aegean_dgram_act
dgram_wrongns_cb(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		 struct aegean_dgram_verdict *v, void *priv)
{
	char *out = this_cpu_ptr(dgram_scratch);

	memcpy(out, "WRONG_NS", 8);
	v->reply_buf = out;
	v->reply_len = 8;
	return AEGEAN_DGRAM_REPLY;
}

static void dgram_tx_cb(struct aegean_dgram_ctx *dctx,
			const u8 *buf, size_t len, void *priv)
{
	atomic64_inc(&dgram_tx_seen);
}

static enum aegean_stream_act
stream_high_cb(struct aegean_stream_ctx *sctx, const u8 *buf, size_t len,
	       struct aegean_stream_verdict *v, void *priv)
{
	const u8 *nl = memchr(buf, '\n', len);
	size_t line_len;

	if (!nl)
		return AEGEAN_STREAM_NEED_MORE;
	line_len = (size_t)(nl - buf) + 1;
	if (line_len == 6 && memcmp(buf, "CHAIN\n", 6) == 0) {
		char *out = this_cpu_ptr(stream_scratch);

		memcpy(out, "CHAIN_OK\n", 9);
		v->consume_len = line_len;
		v->reply_buf   = out;
		v->reply_len   = 9;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}
	return AEGEAN_STREAM_PASSTHROUGH;
}

static enum aegean_stream_act
stream_low_cb(struct aegean_stream_ctx *sctx, const u8 *buf, size_t len,
	      struct aegean_stream_verdict *v, void *priv)
{
	const u8 *nl = memchr(buf, '\n', len);
	char *out = this_cpu_ptr(stream_scratch);
	size_t line_len;

	if (!nl)
		return AEGEAN_STREAM_NEED_MORE;
	line_len = (size_t)(nl - buf) + 1;

	if (line_len == 5 && memcmp(buf, "FAST\n", 5) == 0) {
		memcpy(out, "FAST_OK\n", 8);
		v->consume_len = line_len;
		v->reply_buf   = out;
		v->reply_len   = 8;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}
	if (line_len == 7 && memcmp(buf, "SILENT\n", 7) == 0) {
		v->consume_len = line_len;
		return AEGEAN_STREAM_CONSUME_SILENT;
	}
	if (line_len == 8 && memcmp(buf, "REG_DST\n", 8) == 0) {
		atomic64_set(&dst_conn_id, (s64)sctx->conn_id);
		memcpy(out, "DST_OK\n", 7);
		v->consume_len = line_len;
		v->reply_buf   = out;
		v->reply_len   = 7;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}
	if (line_len == 13 && memcmp(buf, "MIRROR:HELLO\n", 13) == 0) {
		u64 id = (u64)atomic64_read(&dst_conn_id);

		if (id)
			aegean_stream_send(id, "MIRRORED:HELLO\n", 15);
		memcpy(out, "SRC_OK\n", 7);
		v->consume_len = line_len;
		v->reply_buf   = out;
		v->reply_len   = 7;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}
	return AEGEAN_STREAM_PASSTHROUGH;
}

static void stream_tx_cb(struct aegean_stream_ctx *sctx,
			 const u8 *buf, size_t len, void *priv)
{
	atomic64_inc(&stream_tx_seen);
}

static void stream_close_cb(struct aegean_stream_ctx *sctx, void *priv)
{
	atomic64_inc(&stream_closes);
}

static void sock_ops_cb(struct aegean_sock_ops_ctx *ctx, void *priv)
{
	atomic64_inc(&sock_ops_events);
}

static enum aegean_pkt_act
sock_filter_cb(struct aegean_sock_filter_ctx *ctx, void *priv)
{
	const struct iphdr *iph = ip_hdr(ctx->skb);
	char head[5];

	if (ctx->l4_proto == IPPROTO_UDP && iph &&
	    skb_copy_bits(ctx->skb, iph->ihl * 4 + sizeof(struct udphdr),
			  head, sizeof(head)) == 0 &&
	    memcmp(head, "BLOCK", 5) == 0)
		return AEGEAN_PKT_DROP;
	return AEGEAN_PKT_PASS;
}

static int reuseport_cb(struct aegean_reuseport_ctx *ctx, void *priv)
{
	const struct iphdr *iph = ip_hdr(ctx->skb);
	char tag[3];

	if (!iph || ctx->sock_count < 2)
		return -1;
	if (skb_copy_bits(ctx->skb, iph->ihl * 4 + sizeof(struct udphdr),
			  tag, sizeof(tag)) != 0)
		return -1;
	if (memcmp(tag, "TO0", 3) == 0)
		return 0;
	if (memcmp(tag, "TO1", 3) == 0)
		return 1;
	return -1;
}

static enum aegean_pkt_act
pkt_l3_cb(struct aegean_pkt_ctx *pctx, void *priv)
{
	struct aegean_flow_keys fk;
	struct iphdr *iph;
	u8 *payload;
	u32 ip_hdr_len;

	if (aegean_pkt_flow_dissect(pctx->skb, &fk) != 0)
		return AEGEAN_PKT_PASS;
	if (fk.addr_type != 4 || fk.ip_proto != IPPROTO_UDP ||
	    ntohs(fk.dport) != (u16)(dgram_port + 7))
		return AEGEAN_PKT_PASS;
	if (skb_linearize(pctx->skb) != 0)
		return AEGEAN_PKT_PASS;

	iph = ip_hdr(pctx->skb);
	ip_hdr_len = iph->ihl * 4;
	if (pctx->skb->len < ip_hdr_len + sizeof(struct udphdr) + 10)
		return AEGEAN_PKT_PASS;

	payload = pctx->skb->data + ip_hdr_len + sizeof(struct udphdr);
	if (memcmp(payload, "REWRITE_ME", 10) == 0) {
		memcpy(payload, "REWRITTEN!", 10);
		aegean_pkt_l4_csum_update(pctx->skb);
		atomic64_inc(&l3_rewrites);
	}
	return AEGEAN_PKT_PASS;
}

static enum aegean_pkt_act pkt_l2_cb(struct aegean_pkt_ctx *pctx, void *priv)
{
	atomic64_inc(&l2_hits);
	return AEGEAN_PKT_PASS;
}

static int lwt_xmit_cb(struct sk_buff *skb, void *priv)
{
	return LWTUNNEL_XMIT_CONTINUE;
}

static enum aegean_timer_act owner_timer_cb(struct aegean_timer *t, void *priv)
{
	atomic64_inc(&owner_t_fires);
	return AEGEAN_TIMER_RESTART;
}

static int run_excl_and_owner_drain_check(void)
{
	struct aegean_hook_desc d = {
		.slot_name  = "test_net_owner_tmp",
		.entry_name = "owner",
		.type       = AEGEAN_HOOK_SOCK_DGRAM,
		.dgram      = { .port = (u16)(dgram_port + 20), .on_rx = dgram_low_cb },
	};
	struct aegean_hook_desc dup = d;
	struct aegean_handle *oh, *dh;
	struct aegean_timer *t;
	s64 before, after;

	atomic64_set(&owner_t_fires, 0);
	oh = aegean_hook_register(&d);
	if (IS_ERR(oh))
		return PTR_ERR(oh);

	dup.flags = AEGEAN_HOOK_F_EXCL;
	dh = aegean_hook_register(&dup);
	if (!IS_ERR(dh) || PTR_ERR(dh) != -EEXIST) {
		if (!IS_ERR(dh))
			aegean_hook_unregister(dh);
		aegean_hook_unregister(oh);
		return -EINVAL;
	}

	t = aegean_timer_create(oh, owner_timer_cb, NULL, AEGEAN_TIMER_F_SOFTIRQ);
	if (IS_ERR(t)) {
		aegean_hook_unregister(oh);
		return PTR_ERR(t);
	}
	aegean_timer_start(t, 1000000ULL, 1000000ULL);
	msleep(15);

	aegean_hook_unregister(oh);
	if (aegean_timer_start(t, 1000000ULL, 0) != -ESHUTDOWN) {
		aegean_timer_destroy(t);
		return -EINVAL;
	}
	before = atomic64_read(&owner_t_fires);
	msleep(10);
	after = atomic64_read(&owner_t_fires);
	aegean_timer_destroy(t);

	if (before < 2 || after != before)
		return -EIO;
	return 0;
}

static int net_ctl_fn(const void *in, size_t in_len,
		      void *out, size_t *out_len, void *priv)
{
	char cmd[64];
	char resp[256];
	int n = 0;

	if (!in || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strcmp(cmd, "CONNECT") == 0) {
		s64 cid = aegean_stream_connect_v4("test_net_stream",
						   htonl(INADDR_LOOPBACK),
						   htons((u16)stream_port), 0);
		int err;

		if (cid < 0)
			return (int)cid;
		err = aegean_stream_send((u64)cid, "BACKEND_PING\n", 13);
		msleep(30);
		aegean_stream_close_conn((u64)cid);
		if (err)
			return err;
		n = scnprintf(resp, sizeof(resp), "connected=%lld", cid);
	} else if (strcmp(cmd, "ENCAP") == 0) {
		struct sk_buff *skb = alloc_skb(128, GFP_KERNEL);
		int err;

		if (!skb)
			return -ENOMEM;
		skb_reserve(skb, 64);
		skb_put_zero(skb, 20);
		err = aegean_lwt_encap_ip4(skb, htonl(INADDR_LOOPBACK),
					   htonl(INADDR_LOOPBACK), IPPROTO_IPIP);
		if (!err && (skb->len != 40 || ip_hdr(skb)->protocol != IPPROTO_IPIP))
			err = -EIO;
		kfree_skb(skb);
		if (err)
			return err;
		n = scnprintf(resp, sizeof(resp), "encap_ok");
	} else if (strcmp(cmd, "STATS") == 0) {
		n = scnprintf(resp, sizeof(resp),
			      "closes=%lld sock_ops=%lld l3_rw=%lld l2=%lld initns=%lld otherns=%lld dtx=%lld stx=%lld",
			      atomic64_read(&stream_closes),
			      atomic64_read(&sock_ops_events),
			      atomic64_read(&l3_rewrites),
			      atomic64_read(&l2_hits),
			      atomic64_read(&dgram_initns_hit),
			      atomic64_read(&dgram_other_ns),
			      atomic64_read(&dgram_tx_seen),
			      atomic64_read(&stream_tx_seen));
	} else {
		return -EINVAL;
	}

	if (out && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out, resp, cp);
		*out_len = cp;
	}
	return 0;
}

static void net_cleanup(void)
{
	aegean_ctl_unregister(g_ctl);
	aegean_hook_unregister(h_lwt);
	aegean_hook_unregister(h_pkt_l2);
	aegean_hook_unregister(h_pkt_l3);
	aegean_hook_unregister(h_reuseport);
	aegean_hook_unregister(h_sock_filter);
	aegean_hook_unregister(h_sock_ops);
	aegean_hook_unregister(h_stream_high);
	aegean_hook_unregister(h_stream_low);
	aegean_hook_unregister(h_dgram_wrongns);
	aegean_hook_unregister(h_dgram_initns);
	aegean_hook_unregister(h_dgram_high);
	aegean_hook_unregister(h_dgram_low);
}

static int __init test_net_init(void)
{
	struct aegean_hook_desc d;
	struct aegean_handle *old_hi, *bad_lwt;
	int err;

	init_netns_inum = aegean_current_netns_inum();

	err = run_excl_and_owner_drain_check();
	if (err)
		return err;

	/* Verify LWT strictly rejects LWTUNNEL_ENCAP_BPF */
	memset(&d, 0, sizeof(d));
	d.slot_name      = "bad_lwt";
	d.type           = AEGEAN_HOOK_LWT;
	d.lwt.encap_type = LWTUNNEL_ENCAP_BPF;
	d.lwt.on_xmit    = lwt_xmit_cb;
	bad_lwt = aegean_hook_register(&d);
	if (!IS_ERR(bad_lwt) || PTR_ERR(bad_lwt) != -EINVAL) {
		if (!IS_ERR(bad_lwt))
			aegean_hook_unregister(bad_lwt);
		return -EINVAL;
	}

	/* Dgram multi-policy chain + hot-replace + netns scope */
	memset(&d, 0, sizeof(d));
	d.slot_name   = "test_net_dgram";
	d.entry_name  = "low";
	d.priority    = 20;
	d.type        = AEGEAN_HOOK_SOCK_DGRAM;
	d.dgram.port  = (u16)dgram_port;
	d.dgram.on_rx = dgram_low_cb;
	d.dgram.on_tx = dgram_tx_cb;
	h_dgram_low = aegean_hook_register(&d);
	if (IS_ERR(h_dgram_low)) {
		err = PTR_ERR(h_dgram_low);
		h_dgram_low = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name   = "test_net_dgram";
	d.entry_name  = "high";
	d.priority    = 10;
	d.priv        = "HI_V1";
	d.type        = AEGEAN_HOOK_SOCK_DGRAM;
	d.dgram.port  = (u16)dgram_port;
	d.dgram.on_rx = dgram_high_cb;
	h_dgram_high = aegean_hook_register(&d);
	if (IS_ERR(h_dgram_high)) {
		err = PTR_ERR(h_dgram_high);
		h_dgram_high = NULL;
		goto err_out;
	}
	/* Hot-replace ONLY the 'high' entry */
	old_hi = h_dgram_high;
	d.priv = "HI_V2";
	h_dgram_high = aegean_hook_register(&d);
	if (IS_ERR(h_dgram_high)) {
		err = PTR_ERR(h_dgram_high);
		h_dgram_high = old_hi;
		goto err_out;
	}
	aegean_hook_unregister(old_hi);

	memset(&d, 0, sizeof(d));
	d.slot_name        = "test_net_dgram";
	d.entry_name       = "initns";
	d.priority         = 8;
	d.scope.flags      = AEGEAN_SCOPE_F_NETNS;
	d.scope.netns_inum = init_netns_inum;
	d.type             = AEGEAN_HOOK_SOCK_DGRAM;
	d.dgram.port       = (u16)dgram_port;
	d.dgram.on_rx      = dgram_initns_cb;
	h_dgram_initns = aegean_hook_register(&d);
	if (IS_ERR(h_dgram_initns)) {
		err = PTR_ERR(h_dgram_initns);
		h_dgram_initns = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name        = "test_net_dgram";
	d.entry_name       = "wrongns";
	d.priority         = 5;
	d.scope.flags      = AEGEAN_SCOPE_F_NETNS;
	d.scope.netns_inum = 0x7fffffffU;
	d.type             = AEGEAN_HOOK_SOCK_DGRAM;
	d.dgram.port       = (u16)dgram_port;
	d.dgram.on_rx      = dgram_wrongns_cb;
	h_dgram_wrongns = aegean_hook_register(&d);
	if (IS_ERR(h_dgram_wrongns)) {
		err = PTR_ERR(h_dgram_wrongns);
		h_dgram_wrongns = NULL;
		goto err_out;
	}

	/* Stream multi-policy chain */
	memset(&d, 0, sizeof(d));
	d.slot_name       = "test_net_stream";
	d.entry_name      = "low";
	d.priority        = 20;
	d.type            = AEGEAN_HOOK_SOCK_STREAM;
	d.stream.port     = (u16)stream_port;
	d.stream.on_rx    = stream_low_cb;
	d.stream.on_tx    = stream_tx_cb;
	d.stream.on_close = stream_close_cb;
	h_stream_low = aegean_hook_register(&d);
	if (IS_ERR(h_stream_low)) {
		err = PTR_ERR(h_stream_low);
		h_stream_low = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name    = "test_net_stream";
	d.entry_name   = "high";
	d.priority     = 10;
	d.type         = AEGEAN_HOOK_SOCK_STREAM;
	d.stream.port  = (u16)stream_port;
	d.stream.on_rx = stream_high_cb;
	h_stream_high = aegean_hook_register(&d);
	if (IS_ERR(h_stream_high)) {
		err = PTR_ERR(h_stream_high);
		h_stream_high = NULL;
		goto err_out;
	}

	/* Extended socket & packet hooks */
	memset(&d, 0, sizeof(d));
	d.slot_name         = "test_net_sock_ops";
	d.type              = AEGEAN_HOOK_SOCK_OPS;
	d.sock_ops.port     = (u16)stream_port;
	d.sock_ops.on_state = sock_ops_cb;
	h_sock_ops = aegean_hook_register(&d);
	if (IS_ERR(h_sock_ops)) {
		err = PTR_ERR(h_sock_ops);
		h_sock_ops = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name            = "test_net_filter";
	d.type                 = AEGEAN_HOOK_SOCK_FILTER;
	d.sock_filter.port     = (u16)(dgram_port + 5);
	d.sock_filter.l4_proto = IPPROTO_UDP;
	d.sock_filter.on_pkt   = sock_filter_cb;
	h_sock_filter = aegean_hook_register(&d);
	if (IS_ERR(h_sock_filter)) {
		err = PTR_ERR(h_sock_filter);
		h_sock_filter = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name           = "test_net_reuseport";
	d.type                = AEGEAN_HOOK_REUSEPORT;
	d.reuseport.port      = (u16)(dgram_port + 6);
	d.reuseport.on_select = reuseport_cb;
	h_reuseport = aegean_hook_register(&d);
	if (IS_ERR(h_reuseport)) {
		err = PTR_ERR(h_reuseport);
		h_reuseport = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name      = "test_net_pkt_l3";
	d.type           = AEGEAN_HOOK_PKT;
	d.pkt.hook_point = AEGEAN_PKT_L3_LOCAL_IN;
	d.pkt.pf         = AEGEAN_PKT_PF_IPV4;
	d.pkt.on_pkt     = pkt_l3_cb;
	h_pkt_l3 = aegean_hook_register(&d);
	if (IS_ERR(h_pkt_l3)) {
		err = PTR_ERR(h_pkt_l3);
		h_pkt_l3 = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name      = "test_net_pkt_l2";
	d.type           = AEGEAN_HOOK_PKT;
	d.pkt.hook_point = AEGEAN_PKT_L2_INGRESS;
	d.pkt.ifname     = "lo";
	d.pkt.on_pkt     = pkt_l2_cb;
	h_pkt_l2 = aegean_hook_register(&d);
	if (IS_ERR(h_pkt_l2)) {
		err = PTR_ERR(h_pkt_l2);
		h_pkt_l2 = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name   = "test_net_lwt";
	d.type        = AEGEAN_HOOK_LWT;
	d.lwt.on_xmit = lwt_xmit_cb;
	h_lwt = aegean_hook_register(&d);
	if (IS_ERR(h_lwt)) {
		err = PTR_ERR(h_lwt);
		h_lwt = NULL;
		goto err_out;
	}

	g_ctl = aegean_ctl_register("test_net_ctl", net_ctl_fn, NULL);
	if (IS_ERR(g_ctl)) {
		err = PTR_ERR(g_ctl);
		g_ctl = NULL;
		goto err_out;
	}

	pr_info("loaded\n");
	return 0;

err_out:
	net_cleanup();
	return err;
}

static void __exit test_net_exit(void)
{
	net_cleanup();
	pr_info("unloaded\n");
}

module_init(test_net_init);
module_exit(test_net_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean network domain selftest");
