// SPDX-License-Identifier: GPL-2.0
/*
 * Mechanism-layer selftest plugin:
 * - SOCK_DGRAM (PASS / REPLY / DROP / 1-to-N emit / on_tx)
 * - SOCK_STREAM (NEED_MORE / CONSUME_REPLY / CONSUME_SILENT / PASSTHROUGH / on_tx)
 * - Persistent memory reuse + hot-replace + stress
 * - Phase 0: multi-policy RCU priority chains, EXCL, scope filter, managed timer/wq drain
 */
#define pr_fmt(fmt) "selftest: " fmt

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/in.h>
#include <linux/init.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/perf_event.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/lwtunnel.h>

#include "aegean.h"

static int dgram_port = 19998;
module_param(dgram_port, int, 0444);
MODULE_PARM_DESC(dgram_port, "UDP port for SOCK_DGRAM selftest hook");

static int stream_port = 19999;
module_param(stream_port, int, 0444);
MODULE_PARM_DESC(stream_port, "TCP port for SOCK_STREAM selftest hook");

static int test_hotswap;
module_param(test_hotswap, int, 0444);
MODULE_PARM_DESC(test_hotswap, "If non-zero, hot-replace dgram and stream callbacks");

static int stress_iters;
module_param(stress_iters, int, 0444);
MODULE_PARM_DESC(stress_iters, "register/swap/unregister stress iterations");

static bool destroy_mem_on_exit;
module_param(destroy_mem_on_exit, bool, 0444);
MODULE_PARM_DESC(destroy_mem_on_exit, "Destroy persistent selftest memory on exit");

static int test_phase0;
module_param(test_phase0, int, 0444);
MODULE_PARM_DESC(test_phase0, "If non-zero, enable Phase 0 chain, scope, and async tests");

static int test_phase1;
module_param(test_phase1, int, 0444);
MODULE_PARM_DESC(test_phase1, "If non-zero, enable Phase 1 state & ctl plane tests");

static int test_phase2;
module_param(test_phase2, int, 0444);
MODULE_PARM_DESC(test_phase2, "If non-zero, enable Phase 2 net_sock & net_pkt tests");

static int test_phase3;
module_param(test_phase3, int, 0444);
MODULE_PARM_DESC(test_phase3, "If non-zero, enable Phase 3 trace/perf/uprobe/fmod_ret tests");

static int test_phase4;
module_param(test_phase4, int, 0444);
MODULE_PARM_DESC(test_phase4, "If non-zero, enable Phase 4 container cgroup & sec_fs tests");

struct selftest_state {
	u64 magic;
	u64 load_count;
	u64 mmap_sentinel;
	atomic64_t dgram_rx_reply;
	atomic64_t dgram_rx_drop;
	atomic64_t dgram_rx_pass;
	atomic64_t dgram_rx_multi;
	atomic64_t dgram_tx_seen;
	atomic64_t dgram_v2_hits;
	atomic64_t stream_rx_fast;
	atomic64_t stream_rx_silent;
	atomic64_t stream_rx_pass;
	atomic64_t stream_tx_seen;
	atomic64_t stream_v2_hits;
};

#define SELFTEST_MAGIC		0xAE6EA400CAFEBABEULL
#define SELFTEST_MEM_NAME	"selftest_state"

static struct selftest_state *g_state;
static struct aegean_handle *h_dgram;
static struct aegean_handle *h_stream;

/* Phase 0 chain handles */
static struct aegean_handle *h_dgram_high;
static struct aegean_handle *h_dgram_wrong_ns;
static struct aegean_handle *h_dgram_match_ns;
static struct aegean_handle *h_stream_high;

/* Phase 0 async test state */
static DEFINE_MUTEX(async_test_mutex);
static atomic64_t p0_timer_soft_fires  = ATOMIC64_INIT(0);
static atomic64_t p0_timer_sleep_fires = ATOMIC64_INIT(0);
static atomic64_t p0_work_norm_runs    = ATOMIC64_INIT(0);
static atomic64_t p0_work_hi_runs      = ATOMIC64_INIT(0);

/* Phase 1 state & control plane test handles */
static struct aegean_slab        *g_p1_slab;
static struct aegean_ringbuf     *g_p1_rb_k2u;
static struct aegean_ringbuf     *g_p1_rb_u2k;
static struct aegean_obj_storage *g_p1_task_store;
static struct aegean_obj_storage *g_p1_sk_store;
static struct aegean_ctl_handle  *g_p1_ctl_echo;
static struct aegean_ctl_handle  *g_p1_ctl_rb;
static struct aegean_iter_handle *g_p1_iter;
static atomic64_t p1_task_dtor_calls = ATOMIC64_INIT(0);
static atomic64_t p1_u2k_consumed    = ATOMIC64_INIT(0);
static atomic64_t p1_u2k_sum         = ATOMIC64_INIT(0);

/* Phase 2 network test handles & counters */
static struct aegean_handle     *h_p2_sock_ops;
static struct aegean_handle     *h_p2_sock_filter;
static struct aegean_handle     *h_p2_reuseport;
static struct aegean_handle     *h_p2_pkt_l3;
static struct aegean_handle     *h_p2_pkt_l2;
static struct aegean_handle     *h_p2_lwt;
static struct aegean_handle     *h_p2_dgram_initns;
static struct aegean_ctl_handle *g_p2_ctl;

static atomic64_t p2_dst_conn_id      = ATOMIC64_INIT(0);
static atomic64_t p2_stream_closes    = ATOMIC64_INIT(0);
static atomic64_t p2_sock_ops_events  = ATOMIC64_INIT(0);
static atomic64_t p2_l3_rewrites      = ATOMIC64_INIT(0);
static atomic64_t p2_l2_hits          = ATOMIC64_INIT(0);
static atomic64_t p2_dgram_other_ns   = ATOMIC64_INIT(0);
static atomic64_t p2_dgram_initns_hit = ATOMIC64_INIT(0);
static u32        p2_init_netns_inum;

/* Phase 3 tracing/profiling/fmod_ret test handles & counters */
static struct aegean_handle     *h_p3_tp;
static struct aegean_handle     *h_p3_ftrace;
static struct aegean_handle     *h_p3_kprobe;
static struct aegean_handle     *h_p3_perf;
static struct aegean_handle     *h_p3_uprobe;
static struct aegean_ringbuf    *g_p3_perf_rb;
static struct aegean_ringbuf    *g_p3_utrace_rb;
static struct aegean_ctl_handle *g_p3_ctl;

static atomic64_t p3_tp_hits        = ATOMIC64_INIT(0);
static atomic64_t p3_ftrace_hits    = ATOMIC64_INIT(0);
static atomic64_t p3_kp_entry       = ATOMIC64_INIT(0);
static atomic64_t p3_kp_ret         = ATOMIC64_INIT(0);
static atomic64_t p3_perf_samples   = ATOMIC64_INIT(0);
static atomic64_t p3_uprobe_entries = ATOMIC64_INIT(0);
static atomic64_t p3_uprobe_rets    = ATOMIC64_INIT(0);
static atomic64_t p3_uprobe_lastret = ATOMIC64_INIT(0);
static atomic64_t p3_utrace_events  = ATOMIC64_INIT(0);

/* Phase 4 container cgroup & security test handles */
static struct aegean_handle     *h_p4_cgrp_skb;
static struct aegean_handle     *h_p4_cgrp_sock;
static struct aegean_handle     *h_p4_sec_dev;
static struct aegean_handle     *h_p4_sec_file;
static struct aegean_handle     *h_p4_sec_sysctl;
static struct aegean_ctl_handle *g_p4_ctl;

static atomic64_t p4_skb_drops     = ATOMIC64_INIT(0);
static atomic64_t p4_conn_rewrites = ATOMIC64_INIT(0);
static atomic64_t p4_opt_denies    = ATOMIC64_INIT(0);
static atomic64_t p4_fs_denies     = ATOMIC64_INIT(0);

static DEFINE_PER_CPU(char[64], st_dgram_reply);
static DEFINE_PER_CPU(char[64], st_stream_reply);

static enum aegean_dgram_act
selftest_dgram_rx_common(struct aegean_dgram_ctx *dctx,
			 const u8 *buf, size_t len,
			 struct aegean_dgram_verdict *verdict,
			 void *priv, bool is_v2)
{
	char *out = this_cpu_ptr(st_dgram_reply);

	if (len == 4 && memcmp(buf, "PING", 4) == 0) {
		const char *msg = is_v2 ? "PONG_V2" : "PONG";
		size_t mlen = strlen(msg);

		memcpy(out, msg, mlen);
		verdict->reply_buf = out;
		verdict->reply_len = mlen;
		atomic64_inc(&g_state->dgram_rx_reply);
		if (is_v2)
			atomic64_inc(&g_state->dgram_v2_hits);
		return AEGEAN_DGRAM_REPLY;
	}

	if (len == 6 && memcmp(buf, "DROPME", 6) == 0) {
		atomic64_inc(&g_state->dgram_rx_drop);
		return AEGEAN_DGRAM_DROP;
	}

	if (len == 5 && memcmp(buf, "MULTI", 5) == 0) {
		if (aegean_dgram_emit(dctx, "PART1", 5) != 0)
			return AEGEAN_DGRAM_PASS;
		if (aegean_dgram_emit_parts(dctx, "PART", 4, "2", 1) != 0)
			return AEGEAN_DGRAM_DROP;
		memcpy(out, "PART3", 5);
		verdict->reply_buf = out;
		verdict->reply_len = 5;
		atomic64_inc(&g_state->dgram_rx_multi);
		return AEGEAN_DGRAM_REPLY;
	}

	atomic64_inc(&g_state->dgram_rx_pass);
	return AEGEAN_DGRAM_PASS;
}

static enum aegean_dgram_act
selftest_dgram_rx_v1(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		     struct aegean_dgram_verdict *verdict, void *priv)
{
	return selftest_dgram_rx_common(dctx, buf, len, verdict, priv, false);
}

static enum aegean_dgram_act
selftest_dgram_rx_v2(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		     struct aegean_dgram_verdict *verdict, void *priv)
{
	return selftest_dgram_rx_common(dctx, buf, len, verdict, priv, true);
}

static enum aegean_dgram_act
selftest_dgram_rx_high(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		       struct aegean_dgram_verdict *verdict, void *priv)
{
	const char *reply = priv ? (const char *)priv : "HI_HIGH";

	if (len == 2 && memcmp(buf, "HI", 2) == 0) {
		char *out = this_cpu_ptr(st_dgram_reply);
		size_t mlen = strlen(reply);

		memcpy(out, reply, mlen);
		verdict->reply_buf = out;
		verdict->reply_len = mlen;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static enum aegean_dgram_act
selftest_dgram_rx_wrong_ns(struct aegean_dgram_ctx *dctx,
			   const u8 *buf, size_t len,
			   struct aegean_dgram_verdict *verdict, void *priv)
{
	/* Must never be invoked when scoped to a non-matching netns */
	char *out = this_cpu_ptr(st_dgram_reply);

	memcpy(out, "WRONG_NS", 8);
	verdict->reply_buf = out;
	verdict->reply_len = 8;
	return AEGEAN_DGRAM_REPLY;
}

static enum aegean_dgram_act
selftest_dgram_rx_match_ns(struct aegean_dgram_ctx *dctx,
			   const u8 *buf, size_t len,
			   struct aegean_dgram_verdict *verdict, void *priv)
{
	if (len == 6 && memcmp(buf, "SCOPED", 6) == 0) {
		char *out = this_cpu_ptr(st_dgram_reply);

		memcpy(out, "SCOPED_OK", 9);
		verdict->reply_buf = out;
		verdict->reply_len = 9;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static void selftest_dgram_tx(struct aegean_dgram_ctx *dctx,
			      const u8 *buf, size_t len, void *priv)
{
	atomic64_inc(&g_state->dgram_tx_seen);
}

static enum aegean_stream_act
selftest_stream_rx_common(struct aegean_stream_ctx *sctx,
			  const u8 *buf, size_t len,
			  struct aegean_stream_verdict *verdict,
			  void *priv, bool is_v2)
{
	const u8 *nl = memchr(buf, '\n', len);
	size_t line_len;

	if (!nl)
		return AEGEAN_STREAM_NEED_MORE;

	line_len = (size_t)(nl - buf) + 1;

	if (line_len == 5 && memcmp(buf, "FAST\n", 5) == 0) {
		char *out = this_cpu_ptr(st_stream_reply);
		const char *msg = is_v2 ? "FAST_V2\n" : "FAST_OK\n";
		size_t mlen = strlen(msg);

		memcpy(out, msg, mlen);
		verdict->consume_len = line_len;
		verdict->reply_buf = out;
		verdict->reply_len = mlen;
		atomic64_inc(&g_state->stream_rx_fast);
		if (is_v2)
			atomic64_inc(&g_state->stream_v2_hits);
		return AEGEAN_STREAM_CONSUME_REPLY;
	}

	if (line_len == 7 && memcmp(buf, "SILENT\n", 7) == 0) {
		verdict->consume_len = line_len;
		atomic64_inc(&g_state->stream_rx_silent);
		return AEGEAN_STREAM_CONSUME_SILENT;
	}

	if (test_phase2 && line_len == 8 && memcmp(buf, "REG_DST\n", 8) == 0) {
		char *out = this_cpu_ptr(st_stream_reply);

		atomic64_set(&p2_dst_conn_id, (s64)sctx->conn_id);
		memcpy(out, "DST_OK\n", 7);
		verdict->consume_len = line_len;
		verdict->reply_buf = out;
		verdict->reply_len = 7;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}

	if (test_phase2 && line_len == 13 &&
	    memcmp(buf, "MIRROR:HELLO\n", 13) == 0) {
		u64 dst_id = (u64)atomic64_read(&p2_dst_conn_id);
		char *out = this_cpu_ptr(st_stream_reply);

		if (dst_id)
			aegean_stream_send(dst_id, "MIRRORED:HELLO\n", 15);
		memcpy(out, "SRC_OK\n", 7);
		verdict->consume_len = line_len;
		verdict->reply_buf = out;
		verdict->reply_len = 7;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}

	atomic64_inc(&g_state->stream_rx_pass);
	return AEGEAN_STREAM_PASSTHROUGH;
}

static enum aegean_stream_act
selftest_stream_rx_v1(struct aegean_stream_ctx *sctx, const u8 *buf, size_t len,
		      struct aegean_stream_verdict *verdict, void *priv)
{
	return selftest_stream_rx_common(sctx, buf, len, verdict, priv, false);
}

static enum aegean_stream_act
selftest_stream_rx_v2(struct aegean_stream_ctx *sctx, const u8 *buf, size_t len,
		      struct aegean_stream_verdict *verdict, void *priv)
{
	return selftest_stream_rx_common(sctx, buf, len, verdict, priv, true);
}

static enum aegean_stream_act
selftest_stream_rx_high(struct aegean_stream_ctx *sctx,
			const u8 *buf, size_t len,
			struct aegean_stream_verdict *verdict, void *priv)
{
	const u8 *nl = memchr(buf, '\n', len);
	size_t line_len;

	if (!nl)
		return AEGEAN_STREAM_NEED_MORE;

	line_len = (size_t)(nl - buf) + 1;
	if (line_len == 6 && memcmp(buf, "CHAIN\n", 6) == 0) {
		char *out = this_cpu_ptr(st_stream_reply);

		memcpy(out, "CHAIN_HIGH\n", 11);
		verdict->consume_len = line_len;
		verdict->reply_buf = out;
		verdict->reply_len = 11;
		return AEGEAN_STREAM_CONSUME_REPLY;
	}
	return AEGEAN_STREAM_PASSTHROUGH;
}

static void selftest_stream_tx(struct aegean_stream_ctx *sctx,
			       const u8 *buf, size_t len, void *priv)
{
	atomic64_inc(&g_state->stream_tx_seen);
}

static void selftest_stream_close(struct aegean_stream_ctx *sctx, void *priv)
{
	atomic64_inc(&p2_stream_closes);
}

/* ==================== Phase 2 network test callbacks ==================== */

static void p2_sock_ops_cb(struct aegean_sock_ops_ctx *ctx, void *priv)
{
	atomic64_inc(&p2_sock_ops_events);
}

static enum aegean_pkt_act
p2_sock_filter_cb(struct aegean_sock_filter_ctx *ctx, void *priv)
{
	const struct iphdr *iph;
	char head[5];

	if (ctx->l4_proto != IPPROTO_UDP)
		return AEGEAN_PKT_PASS;
	iph = ip_hdr(ctx->skb);
	if (!iph)
		return AEGEAN_PKT_PASS;
	if (skb_copy_bits(ctx->skb, iph->ihl * 4 + sizeof(struct udphdr),
			  head, sizeof(head)) == 0 &&
	    memcmp(head, "BLOCK", 5) == 0)
		return AEGEAN_PKT_DROP;
	return AEGEAN_PKT_PASS;
}

static int p2_reuseport_cb(struct aegean_reuseport_ctx *ctx, void *priv)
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
p2_pkt_l3_cb(struct aegean_pkt_ctx *pctx, void *priv)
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
		atomic64_inc(&p2_l3_rewrites);
	}
	return AEGEAN_PKT_PASS;
}

static enum aegean_pkt_act
p2_pkt_l2_cb(struct aegean_pkt_ctx *pctx, void *priv)
{
	atomic64_inc(&p2_l2_hits);
	return AEGEAN_PKT_PASS;
}

static int p2_lwt_xmit_cb(struct sk_buff *skb, void *priv)
{
	return LWTUNNEL_XMIT_CONTINUE;
}

static enum aegean_dgram_act
p2_dgram_initns_cb(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		   struct aegean_dgram_verdict *verdict, void *priv)
{
	if (len == 7 && memcmp(buf, "NSCHECK", 7) == 0) {
		char *out = this_cpu_ptr(st_dgram_reply);

		atomic64_inc(&p2_dgram_initns_hit);
		memcpy(out, "INIT_NS", 7);
		verdict->reply_buf = out;
		verdict->reply_len = 7;
		return AEGEAN_DGRAM_REPLY;
	}
	return AEGEAN_DGRAM_PASS;
}

static enum aegean_dgram_act
p2_dgram_anyns_cb(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
		  struct aegean_dgram_verdict *verdict, void *priv)
{
	if (len == 7 && memcmp(buf, "NSCHECK", 7) == 0) {
		char *out = this_cpu_ptr(st_dgram_reply);

		if (dctx->netns_inum != p2_init_netns_inum)
			atomic64_inc(&p2_dgram_other_ns);
		memcpy(out, "OTHER_NS", 8);
		verdict->reply_buf = out;
		verdict->reply_len = 8;
		return AEGEAN_DGRAM_REPLY;
	}
	return selftest_dgram_rx_v1(dctx, buf, len, verdict, priv);
}

static int p2_ctl_fn(const void *in_buf, size_t in_len,
		     void *out_buf, size_t *out_len, void *priv)
{
	char cmd[64];
	char resp[192];
	int n = 0;

	if (!in_buf || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in_buf, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strcmp(cmd, "CONNECT") == 0) {
		s64 cid = aegean_stream_connect_v4("selftest_stream",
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
	} else if (strcmp(cmd, "ENCAP_TEST") == 0) {
		struct sk_buff *skb = alloc_skb(128, GFP_KERNEL);
		int err;

		if (!skb)
			return -ENOMEM;
		skb_reserve(skb, 64);
		skb_put_zero(skb, 20);
		err = aegean_lwt_encap_ip4(skb, htonl(INADDR_LOOPBACK),
					   htonl(INADDR_LOOPBACK),
					   IPPROTO_IPIP);
		if (!err && (skb->len != 40 || ip_hdr(skb)->version != 4 ||
			     ip_hdr(skb)->protocol != IPPROTO_IPIP))
			err = -EIO;
		kfree_skb(skb);
		if (err)
			return err;
		n = scnprintf(resp, sizeof(resp), "encap_ok");
	} else if (strcmp(cmd, "STATS") == 0) {
		n = scnprintf(resp, sizeof(resp),
			      "closes=%lld sock_ops=%lld l3_rw=%lld l2=%lld initns=%lld otherns=%lld",
			      atomic64_read(&p2_stream_closes),
			      atomic64_read(&p2_sock_ops_events),
			      atomic64_read(&p2_l3_rewrites),
			      atomic64_read(&p2_l2_hits),
			      atomic64_read(&p2_dgram_initns_hit),
			      atomic64_read(&p2_dgram_other_ns));
	} else {
		return -EINVAL;
	}

	if (out_buf && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out_buf, resp, cp);
		*out_len = cp;
	} else {
		*out_len = 0;
	}
	return 0;
}

static void phase2_cleanup(void)
{
	aegean_ctl_unregister(g_p2_ctl);
	g_p2_ctl = NULL;
	aegean_hook_unregister(h_p2_dgram_initns);
	h_p2_dgram_initns = NULL;
	aegean_hook_unregister(h_p2_lwt);
	h_p2_lwt = NULL;
	aegean_hook_unregister(h_p2_pkt_l2);
	h_p2_pkt_l2 = NULL;
	aegean_hook_unregister(h_p2_pkt_l3);
	h_p2_pkt_l3 = NULL;
	aegean_hook_unregister(h_p2_reuseport);
	h_p2_reuseport = NULL;
	aegean_hook_unregister(h_p2_sock_filter);
	h_p2_sock_filter = NULL;
	aegean_hook_unregister(h_p2_sock_ops);
	h_p2_sock_ops = NULL;
}

static int run_phase2_init(void)
{
	struct aegean_hook_desc d;
	struct aegean_handle *bad_lwt;
	int err;

	p2_init_netns_inum = aegean_current_netns_inum();
	atomic64_set(&p2_dst_conn_id, 0);
	atomic64_set(&p2_stream_closes, 0);
	atomic64_set(&p2_sock_ops_events, 0);
	atomic64_set(&p2_l3_rewrites, 0);
	atomic64_set(&p2_l2_hits, 0);
	atomic64_set(&p2_dgram_other_ns, 0);
	atomic64_set(&p2_dgram_initns_hit, 0);

	/* Verify LWT strictly rejects LWTUNNEL_ENCAP_BPF (zero eBPF rule) */
	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_bad_lwt";
	d.type = AEGEAN_HOOK_LWT;
	d.lwt.encap_type = LWTUNNEL_ENCAP_BPF;
	d.lwt.on_xmit = p2_lwt_xmit_cb;
	bad_lwt = aegean_hook_register(&d);
	if (!IS_ERR(bad_lwt) || PTR_ERR(bad_lwt) != -EINVAL) {
		if (!IS_ERR(bad_lwt))
			aegean_hook_unregister(bad_lwt);
		return -EINVAL;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_p2_sock_ops";
	d.type = AEGEAN_HOOK_SOCK_OPS;
	d.sock_ops.port = (u16)stream_port;
	d.sock_ops.on_state = p2_sock_ops_cb;
	h_p2_sock_ops = aegean_hook_register(&d);
	if (IS_ERR(h_p2_sock_ops)) {
		err = PTR_ERR(h_p2_sock_ops);
		h_p2_sock_ops = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_p2_filter";
	d.type = AEGEAN_HOOK_SOCK_FILTER;
	d.sock_filter.port = (u16)(dgram_port + 5);
	d.sock_filter.l4_proto = IPPROTO_UDP;
	d.sock_filter.on_pkt = p2_sock_filter_cb;
	h_p2_sock_filter = aegean_hook_register(&d);
	if (IS_ERR(h_p2_sock_filter)) {
		err = PTR_ERR(h_p2_sock_filter);
		h_p2_sock_filter = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_p2_reuseport";
	d.type = AEGEAN_HOOK_REUSEPORT;
	d.reuseport.port = (u16)(dgram_port + 6);
	d.reuseport.on_select = p2_reuseport_cb;
	h_p2_reuseport = aegean_hook_register(&d);
	if (IS_ERR(h_p2_reuseport)) {
		err = PTR_ERR(h_p2_reuseport);
		h_p2_reuseport = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_p2_pkt_l3";
	d.type = AEGEAN_HOOK_PKT;
	d.pkt.hook_point = AEGEAN_PKT_L3_LOCAL_IN;
	d.pkt.pf = AEGEAN_PKT_PF_IPV4;
	d.pkt.on_pkt = p2_pkt_l3_cb;
	h_p2_pkt_l3 = aegean_hook_register(&d);
	if (IS_ERR(h_p2_pkt_l3)) {
		err = PTR_ERR(h_p2_pkt_l3);
		h_p2_pkt_l3 = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_p2_pkt_l2";
	d.type = AEGEAN_HOOK_PKT;
	d.pkt.hook_point = AEGEAN_PKT_L2_INGRESS;
	d.pkt.ifname = "lo";
	d.pkt.on_pkt = p2_pkt_l2_cb;
	h_p2_pkt_l2 = aegean_hook_register(&d);
	if (IS_ERR(h_p2_pkt_l2)) {
		err = PTR_ERR(h_p2_pkt_l2);
		h_p2_pkt_l2 = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_p2_lwt";
	d.type = AEGEAN_HOOK_LWT;
	d.lwt.on_xmit = p2_lwt_xmit_cb;
	h_p2_lwt = aegean_hook_register(&d);
	if (IS_ERR(h_p2_lwt)) {
		err = PTR_ERR(h_p2_lwt);
		h_p2_lwt = NULL;
		goto err_out;
	}

	/* Add init_net-scoped high-priority entry on selftest_dgram */
	memset(&d, 0, sizeof(d));
	d.slot_name = "selftest_dgram";
	d.entry_name = "initns_only";
	d.priority = 5;
	d.scope.flags = AEGEAN_SCOPE_F_NETNS;
	d.scope.netns_inum = p2_init_netns_inum;
	d.type = AEGEAN_HOOK_SOCK_DGRAM;
	d.dgram.port = (u16)dgram_port;
	d.dgram.on_rx = p2_dgram_initns_cb;
	h_p2_dgram_initns = aegean_hook_register(&d);
	if (IS_ERR(h_p2_dgram_initns)) {
		err = PTR_ERR(h_p2_dgram_initns);
		h_p2_dgram_initns = NULL;
		goto err_out;
	}

	g_p2_ctl = aegean_ctl_register("selftest_p2_ctl", p2_ctl_fn, NULL);
	if (IS_ERR(g_p2_ctl)) {
		err = PTR_ERR(g_p2_ctl);
		g_p2_ctl = NULL;
		goto err_out;
	}

	return 0;

err_out:
	phase2_cleanup();
	return err;
}

/* ==================== Phase 3 trace / perf / uprobe / fmod_ret ==================== */

noinline long selftest_fmod_target(long x);
noinline long selftest_fmod_target(long x)
{
	asm volatile("" : "+r"(x));
	return x + 1;
}

static void p3_tp_cb(struct aegean_tp_ctx *ctx, void *priv)
{
	atomic64_inc(&p3_tp_hits);
}

static void p3_ftrace_cb(struct aegean_ftrace_ctx *ctx, void *priv)
{
	atomic64_inc(&p3_ftrace_hits);
}

static void p3_kprobe_cb(struct aegean_kprobe_ctx *ctx, void *priv)
{
	if (ctx->is_ret)
		atomic64_inc(&p3_kp_ret);
	else
		atomic64_inc(&p3_kp_entry);
}

struct p3_perf_rec {
	u64 ip;
	u32 cpu;
	u32 pid;
};

static void p3_perf_cb(struct aegean_perf_ctx *ctx, void *priv)
{
	struct p3_perf_rec rec = {
		.ip  = ctx->ip,
		.cpu = ctx->cpu,
		.pid = ctx->pid,
	};

	atomic64_inc(&p3_perf_samples);
	if (g_p3_perf_rb)
		aegean_rb_submit(g_p3_perf_rb, &rec, sizeof(rec),
				 AEGEAN_RB_F_AUTO_WAKEUP);
}

static void p3_uprobe_cb(struct aegean_uprobe_ctx *ctx, void *priv)
{
	if (ctx->is_ret) {
		atomic64_inc(&p3_uprobe_rets);
		atomic64_set(&p3_uprobe_lastret, ctx->retval);
	} else {
		atomic64_inc(&p3_uprobe_entries);
	}
}

static void p3_fmod_cb(struct aegean_fmod_ctx *ctx, void *priv)
{
	if (ctx->args[0] == 42) {
		ctx->override_ret = -13;
		ctx->do_override  = true;
	}
}

static void p3_utrace_consume_cb(const void *data, u32 len, void *ctx)
{
	atomic64_inc(&p3_utrace_events);
}

static int run_phase3_fmod_and_klp_check(void)
{
	struct aegean_hook_desc d;
	struct aegean_handle *h;
	long r1, r2, r3, r4;

	/* 1. Verify safety denylist rejects critical kernel & wildcards */
	memset(&d, 0, sizeof(d));
	d.slot_name       = "selftest_fmod_deny";
	d.type            = AEGEAN_HOOK_FMOD_RET;
	d.fmod_ret.symbol = "schedule";
	d.fmod_ret.on_call = p3_fmod_cb;
	h = aegean_hook_register(&d);
	if (!IS_ERR(h) || PTR_ERR(h) != -EPERM) {
		if (!IS_ERR(h))
			aegean_hook_unregister(h);
		pr_err("phase3: fmod denylist failed for 'schedule'\n");
		return -EINVAL;
	}

	d.fmod_ret.symbol = "vfs_*";
	h = aegean_hook_register(&d);
	if (!IS_ERR(h) || PTR_ERR(h) != -EPERM) {
		if (!IS_ERR(h))
			aegean_hook_unregister(h);
		pr_err("phase3: fmod wildcard denylist failed\n");
		return -EINVAL;
	}

	/* 2. Verify klp wrapper rejects denied symbol */
	{
		struct klp_func funcs[] = {
			{ .old_name = "schedule", .new_func = (void *)selftest_fmod_target },
			{ }
		};
		struct klp_object objs[] = {
			{ .funcs = funcs },
			{ }
		};
		struct klp_patch patch = {
			.mod  = THIS_MODULE,
			.objs = objs,
		};
		if (aegean_klp_enable(&patch) != -EPERM) {
			pr_err("phase3: klp denylist check failed\n");
			return -EINVAL;
		}
	}

	/* 3. Live short-circuit + pass-through + clean revert */
	r1 = selftest_fmod_target(42);
	if (r1 != 43)
		return -EIO;

	memset(&d, 0, sizeof(d));
	d.slot_name        = "selftest_fmod_live";
	d.type             = AEGEAN_HOOK_FMOD_RET;
	d.fmod_ret.symbol  = "selftest_fmod_target";
	d.fmod_ret.on_call = p3_fmod_cb;
	h = aegean_hook_register(&d);
	if (IS_ERR(h)) {
		pr_err("phase3: fmod attach failed: %ld\n", PTR_ERR(h));
		return PTR_ERR(h);
	}

	r2 = selftest_fmod_target(42); /* overridden -> -13 */
	r3 = selftest_fmod_target(10); /* pass-through -> 11 */
	aegean_hook_unregister(h);
	r4 = selftest_fmod_target(42); /* cleanly reverted -> 43 */

	if (r2 != -13 || r3 != 11 || r4 != 43) {
		pr_err("phase3: fmod mismatch r1=%ld r2=%ld r3=%ld r4=%ld\n",
		       r1, r2, r3, r4);
		return -EIO;
	}
	pr_info("phase3 fmod_ret+klp check passed (pre=%ld override=%ld pass=%ld revert=%ld)\n",
		r1, r2, r3, r4);
	return 0;
}

static int p3_ctl_fn(const void *in_buf, size_t in_len,
		     void *out_buf, size_t *out_len, void *priv)
{
	char cmd[192];
	char resp[192];
	int n = 0;

	if (!in_buf || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in_buf, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strncmp(cmd, "UPROBE_ATTACH:", 14) == 0) {
		char path[128];
		unsigned long long off = 0;
		struct aegean_hook_desc d;

		if (sscanf(cmd + 14, "%127[^:]:%llx", path, &off) != 2)
			return -EINVAL;
		if (h_p3_uprobe) {
			aegean_hook_unregister(h_p3_uprobe);
			h_p3_uprobe = NULL;
		}
		atomic64_set(&p3_uprobe_entries, 0);
		atomic64_set(&p3_uprobe_rets, 0);
		atomic64_set(&p3_uprobe_lastret, 0);

		memset(&d, 0, sizeof(d));
		d.slot_name       = "selftest_p3_uprobe";
		d.type            = AEGEAN_HOOK_UPROBE;
		d.uprobe.path     = path;
		d.uprobe.offset   = (u64)off;
		d.uprobe.on_entry = p3_uprobe_cb;
		d.uprobe.on_ret   = p3_uprobe_cb;
		h_p3_uprobe = aegean_hook_register(&d);
		if (IS_ERR(h_p3_uprobe)) {
			int err = PTR_ERR(h_p3_uprobe);

			h_p3_uprobe = NULL;
			return err;
		}
		n = scnprintf(resp, sizeof(resp), "uprobe_ok");
	} else if (strcmp(cmd, "UPROBE_DETACH") == 0) {
		aegean_hook_unregister(h_p3_uprobe);
		h_p3_uprobe = NULL;
		n = scnprintf(resp, sizeof(resp), "uprobe_detached");
	} else if (strcmp(cmd, "DRAIN_UTRACE") == 0) {
		int c = aegean_rb_consume(g_p3_utrace_rb, p3_utrace_consume_cb,
					  NULL, 0);
		if (c < 0)
			return c;
		n = scnprintf(resp, sizeof(resp), "utrace=%lld",
			      atomic64_read(&p3_utrace_events));
	} else if (strcmp(cmd, "STATS") == 0) {
		n = scnprintf(resp, sizeof(resp),
			      "tp=%lld ft=%lld kpe=%lld kpr=%lld perf=%lld upe=%lld upr=%lld upl=%lld ut=%lld",
			      atomic64_read(&p3_tp_hits),
			      atomic64_read(&p3_ftrace_hits),
			      atomic64_read(&p3_kp_entry),
			      atomic64_read(&p3_kp_ret),
			      atomic64_read(&p3_perf_samples),
			      atomic64_read(&p3_uprobe_entries),
			      atomic64_read(&p3_uprobe_rets),
			      atomic64_read(&p3_uprobe_lastret),
			      atomic64_read(&p3_utrace_events));
	} else {
		return -EINVAL;
	}

	if (out_buf && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out_buf, resp, cp);
		*out_len = cp;
	} else {
		*out_len = 0;
	}
	return 0;
}

static void phase3_cleanup(void)
{
	aegean_ctl_unregister(g_p3_ctl);
	g_p3_ctl = NULL;
	aegean_hook_unregister(h_p3_uprobe);
	h_p3_uprobe = NULL;
	aegean_hook_unregister(h_p3_perf);
	h_p3_perf = NULL;
	aegean_hook_unregister(h_p3_kprobe);
	h_p3_kprobe = NULL;
	aegean_hook_unregister(h_p3_ftrace);
	h_p3_ftrace = NULL;
	aegean_hook_unregister(h_p3_tp);
	h_p3_tp = NULL;
	aegean_rb_destroy(g_p3_utrace_rb);
	g_p3_utrace_rb = NULL;
	aegean_rb_destroy(g_p3_perf_rb);
	g_p3_perf_rb = NULL;
}

static int run_phase3_init(void)
{
	struct aegean_hook_desc d;
	int err;

	atomic64_set(&p3_tp_hits, 0);
	atomic64_set(&p3_ftrace_hits, 0);
	atomic64_set(&p3_kp_entry, 0);
	atomic64_set(&p3_kp_ret, 0);
	atomic64_set(&p3_perf_samples, 0);
	atomic64_set(&p3_uprobe_entries, 0);
	atomic64_set(&p3_uprobe_rets, 0);
	atomic64_set(&p3_uprobe_lastret, 0);
	atomic64_set(&p3_utrace_events, 0);

	err = run_phase3_fmod_and_klp_check();
	if (err)
		return err;

	g_p3_perf_rb = aegean_rb_create("selftest_p3_perf_rb", 65536,
					AEGEAN_RB_K2U);
	if (IS_ERR(g_p3_perf_rb)) {
		err = PTR_ERR(g_p3_perf_rb);
		g_p3_perf_rb = NULL;
		goto err_out;
	}

	g_p3_utrace_rb = aegean_rb_create("selftest_p3_utrace_rb", 65536,
					  AEGEAN_RB_U2K);
	if (IS_ERR(g_p3_utrace_rb)) {
		err = PTR_ERR(g_p3_utrace_rb);
		g_p3_utrace_rb = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name           = "selftest_p3_tp";
	d.type                = AEGEAN_HOOK_TRACEPOINT;
	d.tracepoint.tp_name  = "sched_switch";
	d.tracepoint.on_event = p3_tp_cb;
	h_p3_tp = aegean_hook_register(&d);
	if (IS_ERR(h_p3_tp)) {
		err = PTR_ERR(h_p3_tp);
		h_p3_tp = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name       = "selftest_p3_ftrace";
	d.type            = AEGEAN_HOOK_FTRACE;
	d.ftrace.filter   = "vfs_read,vfs_write";
	d.ftrace.on_entry = p3_ftrace_cb;
	h_p3_ftrace = aegean_hook_register(&d);
	if (IS_ERR(h_p3_ftrace)) {
		err = PTR_ERR(h_p3_ftrace);
		h_p3_ftrace = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name       = "selftest_p3_kprobe";
	d.type            = AEGEAN_HOOK_KPROBE;
	d.kprobe.symbol   = "do_sys_openat2";
	d.kprobe.on_entry = p3_kprobe_cb;
	d.kprobe.on_ret   = p3_kprobe_cb;
	h_p3_kprobe = aegean_hook_register(&d);
	if (IS_ERR(h_p3_kprobe)) {
		err = PTR_ERR(h_p3_kprobe);
		h_p3_kprobe = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name          = "selftest_p3_perf";
	d.type               = AEGEAN_HOOK_PERF;
	d.perf.attr_type     = PERF_TYPE_SOFTWARE;
	d.perf.config        = PERF_COUNT_SW_CPU_CLOCK;
	d.perf.sample_period = 1000000ULL;
	d.perf.cpu           = -1;
	d.perf.on_sample     = p3_perf_cb;
	h_p3_perf = aegean_hook_register(&d);
	if (IS_ERR(h_p3_perf)) {
		err = PTR_ERR(h_p3_perf);
		h_p3_perf = NULL;
		goto err_out;
	}

	g_p3_ctl = aegean_ctl_register("selftest_p3_ctl", p3_ctl_fn, NULL);
	if (IS_ERR(g_p3_ctl)) {
		err = PTR_ERR(g_p3_ctl);
		g_p3_ctl = NULL;
		goto err_out;
	}

	return 0;

err_out:
	phase3_cleanup();
	return err;
}

/* ==================== Phase 4 container cgroup & sec_fs ==================== */

static enum aegean_pkt_act
p4_cgrp_skb_cb(struct aegean_cgrp_skb_ctx *ctx, void *priv)
{
	if (ctx->l4_proto == IPPROTO_UDP &&
	    ntohs(ctx->dport) == (u16)(dgram_port + 11)) {
		atomic64_inc(&p4_skb_drops);
		return AEGEAN_PKT_DROP;
	}
	return AEGEAN_PKT_PASS;
}

static int p4_cgrp_sock_cb(struct aegean_cgrp_sock_ctx *ctx, void *priv)
{
	if (ctx->op == AEGEAN_CGRP_SOCK_CONNECT &&
	    ctx->protocol == IPPROTO_TCP &&
	    ntohs(ctx->dport) == (u16)(dgram_port + 12)) {
		ctx->dport         = htons((u16)(dgram_port + 13));
		ctx->addr_modified = true;
		atomic64_inc(&p4_conn_rewrites);
		return 0;
	}

	if (ctx->op == AEGEAN_CGRP_SOCK_SETSOCKOPT &&
	    ctx->level == IPPROTO_TCP && ctx->optname == TCP_QUICKACK) {
		atomic64_inc(&p4_opt_denies);
		return -EPERM;
	}
	return 0;
}

static int p4_sec_fs_cb(struct aegean_sec_fs_ctx *ctx, void *priv)
{
	atomic64_inc(&p4_fs_denies);
	aegean_audit_log("p4_sec_deny", "path=%s cgrp=%llu",
			 ctx->path ?: "", ctx->cgroup_id);
	return -EPERM;
}

static void phase4_hooks_detach(void)
{
	aegean_hook_unregister(h_p4_sec_sysctl);
	h_p4_sec_sysctl = NULL;
	aegean_hook_unregister(h_p4_sec_file);
	h_p4_sec_file = NULL;
	aegean_hook_unregister(h_p4_sec_dev);
	h_p4_sec_dev = NULL;
	aegean_hook_unregister(h_p4_cgrp_sock);
	h_p4_cgrp_sock = NULL;
	aegean_hook_unregister(h_p4_cgrp_skb);
	h_p4_cgrp_skb = NULL;
}

static int p4_ctl_fn(const void *in_buf, size_t in_len,
		     void *out_buf, size_t *out_len, void *priv)
{
	char cmd[192];
	char resp[192];
	int n = 0;

	if (!in_buf || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in_buf, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strncmp(cmd, "ATTACH:", 7) == 0) {
		unsigned long long cgrp_id = 0;
		char secret_path[128];
		struct aegean_hook_desc d;
		int err;

		if (sscanf(cmd + 7, "%llu:%127s", &cgrp_id, secret_path) != 2)
			return -EINVAL;

		phase4_hooks_detach();
		atomic64_set(&p4_skb_drops, 0);
		atomic64_set(&p4_conn_rewrites, 0);
		atomic64_set(&p4_opt_denies, 0);
		atomic64_set(&p4_fs_denies, 0);

		memset(&d, 0, sizeof(d));
		d.slot_name           = "selftest_p4_cgrp_skb";
		d.type                = AEGEAN_HOOK_CGRP_SKB;
		d.cgrp_skb.cgroup_id  = (u64)cgrp_id;
		d.cgrp_skb.direction  = AEGEAN_CGRP_SKB_EGRESS;
		d.cgrp_skb.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.cgrp_skb.on_skb     = p4_cgrp_skb_cb;
		h_p4_cgrp_skb = aegean_hook_register(&d);
		if (IS_ERR(h_p4_cgrp_skb)) {
			err = PTR_ERR(h_p4_cgrp_skb);
			h_p4_cgrp_skb = NULL;
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name            = "selftest_p4_cgrp_sock";
		d.type                 = AEGEAN_HOOK_CGRP_SOCK;
		d.cgrp_sock.cgroup_id  = (u64)cgrp_id;
		d.cgrp_sock.op_mask    = AEGEAN_CGRP_SOCK_M_CONNECT |
					 AEGEAN_CGRP_SOCK_M_SETSOCKOPT;
		d.cgrp_sock.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.cgrp_sock.on_op      = p4_cgrp_sock_cb;
		h_p4_cgrp_sock = aegean_hook_register(&d);
		if (IS_ERR(h_p4_cgrp_sock)) {
			err = PTR_ERR(h_p4_cgrp_sock);
			h_p4_cgrp_sock = NULL;
			phase4_hooks_detach();
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name         = "selftest_p4_sec_dev";
		d.type              = AEGEAN_HOOK_SEC_FS;
		d.sec_fs.path       = "/dev/null";
		d.sec_fs.mask       = AEGEAN_FS_OPEN_PERM;
		d.sec_fs.watch_sb   = false;
		d.sec_fs.cgroup_id  = (u64)cgrp_id;
		d.sec_fs.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.sec_fs.on_perm    = p4_sec_fs_cb;
		h_p4_sec_dev = aegean_hook_register(&d);
		if (IS_ERR(h_p4_sec_dev)) {
			err = PTR_ERR(h_p4_sec_dev);
			h_p4_sec_dev = NULL;
			phase4_hooks_detach();
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name         = "selftest_p4_sec_file";
		d.type              = AEGEAN_HOOK_SEC_FS;
		d.sec_fs.path       = secret_path;
		d.sec_fs.mask       = AEGEAN_FS_OPEN_PERM;
		d.sec_fs.watch_sb   = false;
		d.sec_fs.cgroup_id  = (u64)cgrp_id;
		d.sec_fs.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.sec_fs.on_perm    = p4_sec_fs_cb;
		h_p4_sec_file = aegean_hook_register(&d);
		if (IS_ERR(h_p4_sec_file)) {
			err = PTR_ERR(h_p4_sec_file);
			h_p4_sec_file = NULL;
			phase4_hooks_detach();
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name         = "selftest_p4_sec_sysctl";
		d.type              = AEGEAN_HOOK_SEC_FS;
		d.sec_fs.path       = "/proc/sys/kernel/hostname";
		d.sec_fs.mask       = AEGEAN_FS_OPEN_PERM;
		d.sec_fs.watch_sb   = false;
		d.sec_fs.cgroup_id  = (u64)cgrp_id;
		d.sec_fs.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.sec_fs.on_perm    = p4_sec_fs_cb;
		h_p4_sec_sysctl = aegean_hook_register(&d);
		if (IS_ERR(h_p4_sec_sysctl)) {
			err = PTR_ERR(h_p4_sec_sysctl);
			h_p4_sec_sysctl = NULL;
			phase4_hooks_detach();
			return err;
		}

		n = scnprintf(resp, sizeof(resp), "p4_attached");
	} else if (strcmp(cmd, "STATS") == 0) {
		n = scnprintf(resp, sizeof(resp),
			      "skb_drops=%lld conn_rw=%lld opt_denies=%lld fs_denies=%lld",
			      atomic64_read(&p4_skb_drops),
			      atomic64_read(&p4_conn_rewrites),
			      atomic64_read(&p4_opt_denies),
			      atomic64_read(&p4_fs_denies));
	} else {
		return -EINVAL;
	}

	if (out_buf && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out_buf, resp, cp);
		*out_len = cp;
	} else {
		*out_len = 0;
	}
	return 0;
}

static void phase4_cleanup(void)
{
	aegean_ctl_unregister(g_p4_ctl);
	g_p4_ctl = NULL;
	phase4_hooks_detach();
}

static int run_phase4_init(void)
{
	g_p4_ctl = aegean_ctl_register("selftest_p4_ctl", p4_ctl_fn, NULL);
	if (IS_ERR(g_p4_ctl)) {
		int err = PTR_ERR(g_p4_ctl);

		g_p4_ctl = NULL;
		return err;
	}
	return 0;
}

/* ==================== Phase 0 async callbacks & self-check ==================== */

static enum aegean_timer_act
p0_timer_soft_cb(struct aegean_timer *timer, void *priv)
{
	atomic64_inc(&p0_timer_soft_fires);
	return AEGEAN_TIMER_RESTART;
}

static enum aegean_timer_act
p0_timer_sleep_cb(struct aegean_timer *timer, void *priv)
{
	/* Prove sleepable context works safely (mutex + msleep) */
	mutex_lock(&async_test_mutex);
	atomic64_inc(&p0_timer_sleep_fires);
	mutex_unlock(&async_test_mutex);
	usleep_range(200, 400);
	return AEGEAN_TIMER_RESTART;
}

static void p0_work_norm_cb(struct aegean_work *work, void *priv)
{
	mutex_lock(&async_test_mutex);
	atomic64_inc(&p0_work_norm_runs);
	mutex_unlock(&async_test_mutex);
}

static void p0_work_hi_cb(struct aegean_work *work, void *priv)
{
	mutex_lock(&async_test_mutex);
	atomic64_inc(&p0_work_hi_runs);
	mutex_unlock(&async_test_mutex);
}

static int run_phase0_async_and_excl_checks(void)
{
	struct aegean_hook_desc tmp_desc = {
		.slot_name  = "selftest_p0_async",
		.entry_name = "owner",
		.type       = AEGEAN_HOOK_SOCK_DGRAM,
		.dgram = {
			.port  = (u16)(dgram_port + 20),
			.on_rx = selftest_dgram_rx_v1,
		},
	};
	struct aegean_hook_desc excl_desc = tmp_desc;
	struct aegean_handle *owner_h, *dup_h;
	struct aegean_timer *t_soft = NULL, *t_sleep = NULL;
	struct aegean_work *w_norm = NULL, *w_hi = NULL;
	s64 sf_before, sl_before, sf_after, sl_after;
	int err = 0;

	atomic64_set(&p0_timer_soft_fires, 0);
	atomic64_set(&p0_timer_sleep_fires, 0);
	atomic64_set(&p0_work_norm_runs, 0);
	atomic64_set(&p0_work_hi_runs, 0);

	owner_h = aegean_hook_register(&tmp_desc);
	if (IS_ERR(owner_h))
		return PTR_ERR(owner_h);

	/* Verify AEGEAN_HOOK_F_EXCL rejects duplicate entry_name */
	excl_desc.flags = AEGEAN_HOOK_F_EXCL;
	dup_h = aegean_hook_register(&excl_desc);
	if (!IS_ERR(dup_h) || PTR_ERR(dup_h) != -EEXIST) {
		pr_err("phase0: EXCL check failed (err=%ld)\n",
		       IS_ERR(dup_h) ? PTR_ERR(dup_h) : 0);
		if (!IS_ERR(dup_h))
			aegean_hook_unregister(dup_h);
		aegean_hook_unregister(owner_h);
		return -EINVAL;
	}

	t_soft = aegean_timer_create(owner_h, p0_timer_soft_cb, NULL,
				     AEGEAN_TIMER_F_SOFTIRQ);
	if (IS_ERR(t_soft)) {
		err = PTR_ERR(t_soft);
		t_soft = NULL;
		goto out;
	}

	t_sleep = aegean_timer_create(owner_h, p0_timer_sleep_cb, NULL,
				      AEGEAN_TIMER_F_SLEEPABLE);
	if (IS_ERR(t_sleep)) {
		err = PTR_ERR(t_sleep);
		t_sleep = NULL;
		goto out;
	}

	w_norm = aegean_work_create(owner_h, p0_work_norm_cb, NULL,
				    AEGEAN_WQ_F_NORMAL);
	if (IS_ERR(w_norm)) {
		err = PTR_ERR(w_norm);
		w_norm = NULL;
		goto out;
	}

	w_hi = aegean_work_create(NULL, p0_work_hi_cb, NULL,
				  AEGEAN_WQ_F_HIGHPRI);
	if (IS_ERR(w_hi)) {
		err = PTR_ERR(w_hi);
		w_hi = NULL;
		goto out;
	}

	err = aegean_timer_start(t_soft, 1000000ULL, 1000000ULL); /* 1ms */
	if (err)
		goto out;
	err = aegean_timer_start(t_sleep, 2000000ULL, 2000000ULL); /* 2ms */
	if (err)
		goto out;

	if (aegean_work_schedule(w_norm) < 0 ||
	    aegean_work_schedule(w_hi) < 0) {
		err = -EIO;
		goto out;
	}

	msleep(30);
	aegean_work_flush(w_norm);
	aegean_work_flush(w_hi);

	/*
	 * Unregister owner hook WHILE periodic timers are still armed:
	 * aegean_hook_unregister() must automatically stop & drain t_soft,
	 * t_sleep, and w_norm before returning.
	 */
	aegean_hook_unregister(owner_h);
	owner_h = NULL;

	/* Post-drain scheduling must be rejected with -ESHUTDOWN */
	if (aegean_timer_start(t_soft, 1000000ULL, 0) != -ESHUTDOWN ||
	    aegean_work_schedule(w_norm) != -ESHUTDOWN) {
		pr_err("phase0: expected -ESHUTDOWN after owner unregister\n");
		err = -EINVAL;
		goto out;
	}

	sf_before = atomic64_read(&p0_timer_soft_fires);
	sl_before = atomic64_read(&p0_timer_sleep_fires);
	msleep(15);
	sf_after = atomic64_read(&p0_timer_soft_fires);
	sl_after = atomic64_read(&p0_timer_sleep_fires);

	if (sf_before < 3 || sl_before < 3 ||
	    atomic64_read(&p0_work_norm_runs) < 1 ||
	    atomic64_read(&p0_work_hi_runs) < 1) {
		pr_err("phase0: insufficient async fires (soft=%lld sleep=%lld wnorm=%lld whi=%lld)\n",
		       sf_before, sl_before,
		       atomic64_read(&p0_work_norm_runs),
		       atomic64_read(&p0_work_hi_runs));
		err = -EIO;
		goto out;
	}

	if (sf_after != sf_before || sl_after != sl_before) {
		pr_err("phase0: timer fired after owner unregister! (%lld->%lld, %lld->%lld)\n",
		       sf_before, sf_after, sl_before, sl_after);
		err = -EIO;
		goto out;
	}

	pr_info("phase0 async+excl passed (soft=%lld sleep=%lld wnorm=%lld whi=%lld)\n",
		sf_after, sl_after,
		atomic64_read(&p0_work_norm_runs),
		atomic64_read(&p0_work_hi_runs));

out:
	aegean_hook_unregister(owner_h);
	/* Safe to destroy even after owner already drained them */
	aegean_timer_destroy(t_soft);
	aegean_timer_destroy(t_sleep);
	aegean_work_destroy(w_norm);
	aegean_work_destroy(w_hi);
	return err;
}

/* ==================== Phase 1 state & ctl test callbacks ==================== */

static void p1_task_dtor(void *val, void *priv)
{
	atomic64_inc(&p1_task_dtor_calls);
}

static void p1_u2k_consumer(const void *data, u32 len, void *ctx)
{
	if (len >= sizeof(u32)) {
		u32 v = *(const u32 *)data;

		atomic64_inc(&p1_u2k_consumed);
		atomic64_add(v, &p1_u2k_sum);
	}
}

static int p1_ctl_echo_fn(const void *in_buf, size_t in_len,
			  void *out_buf, size_t *out_len, void *priv)
{
	char tmp[256];
	int n;

	n = scnprintf(tmp, sizeof(tmp), "ECHO:%.*s",
		      (int)min_t(size_t, in_len, 128),
		      in_buf ? (const char *)in_buf : "");
	if (out_buf && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out_buf, tmp, cp);
		*out_len = cp;
	} else {
		*out_len = 0;
	}
	return 0;
}

static int p1_ctl_rb_fn(const void *in_buf, size_t in_len,
			void *out_buf, size_t *out_len, void *priv)
{
	char cmd[128];
	char resp[192];
	int n = 0;

	if (!in_buf || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in_buf, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strncmp(cmd, "BURST:", 6) == 0) {
		u32 start = 0, count = 0, i, ok = 0;

		if (sscanf(cmd + 6, "%u:%u", &start, &count) != 2)
			return -EINVAL;

		for (i = 0; i < count; i++) {
			struct {
				u32 seq;
				u32 pad;
				char tag[16];
			} rec = {
				.seq = start + i,
				.pad = 0x5A5A5A5A,
				.tag = "AEGEAN_RB_EVENT",
			};
			u32 fl = (i + 1 == count) ? AEGEAN_RB_F_FORCE_WAKEUP :
						    AEGEAN_RB_F_AUTO_WAKEUP;

			if (aegean_rb_submit(g_p1_rb_k2u, &rec,
					     sizeof(rec), fl) == 0)
				ok++;
		}
		n = scnprintf(resp, sizeof(resp), "sent=%u", ok);
	} else if (strcmp(cmd, "DRAIN_U2K") == 0) {
		int c = aegean_rb_consume(g_p1_rb_u2k, p1_u2k_consumer,
					  NULL, 0);
		if (c < 0)
			return c;
		n = scnprintf(resp, sizeof(resp), "consumed=%lld sum=%lld",
			      atomic64_read(&p1_u2k_consumed),
			      atomic64_read(&p1_u2k_sum));
	} else if (strcmp(cmd, "TAG_TASK") == 0) {
		u64 *slot_val;
		u64 found = 0;

		rcu_read_lock();
		slot_val = aegean_obj_storage_get(g_p1_task_store, current,
						  true);
		if (slot_val) {
			*slot_val = (u64)current->pid;
			slot_val = aegean_obj_storage_get(g_p1_task_store,
							  current, false);
			if (slot_val)
				found = *slot_val;
		}
		rcu_read_unlock();
		if (found != (u64)current->pid)
			return -EIO;
		n = scnprintf(resp, sizeof(resp), "tagged=%llu", found);
	} else if (strcmp(cmd, "CHECK_ALL") == 0) {
		unsigned long ktrace[8], utrace[8];
		u32 knr = aegean_stack_trace_kernel(ktrace, ARRAY_SIZE(ktrace), 0);
		u32 unr = aegean_stack_trace_user(utrace, ARRAY_SIZE(utrace));

		n = scnprintf(resp, sizeof(resp),
			      "sentinel=%llx task_dtors=%lld kstack=%u ustack=%u",
			      READ_ONCE(g_state->mmap_sentinel),
			      atomic64_read(&p1_task_dtor_calls), knr, unr);
	} else {
		return -EINVAL;
	}

	if (out_buf && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out_buf, resp, cp);
		*out_len = cp;
	} else {
		*out_len = 0;
	}
	return 0;
}

static int p1_iter_show(struct seq_file *m, void *priv)
{
	seq_printf(m, "AEGEAN_ITER_OK task_dtors=%lld u2k_consumed=%lld\n",
		   atomic64_read(&p1_task_dtor_calls),
		   atomic64_read(&p1_u2k_consumed));
	return 0;
}

static int run_phase1_slab_check(void)
{
	void **ptrs;
	int i, err = 0;

	ptrs = kcalloc(128, sizeof(*ptrs), GFP_KERNEL);
	if (!ptrs)
		return -ENOMEM;

	for (i = 0; i < 128; i++) {
		ptrs[i] = aegean_slab_alloc(g_p1_slab);
		if (!ptrs[i]) {
			pr_err("phase1: slab alloc failed at %d\n", i);
			err = -ENOMEM;
			break;
		}
		memset(ptrs[i], (u8)(i & 0xff), 64);
	}
	if (!err && aegean_slab_alloc(g_p1_slab) != NULL) {
		pr_err("phase1: slab exceeded max_objs\n");
		err = -EIO;
	}
	for (i = 0; i < 128; i++) {
		if (ptrs[i])
			aegean_slab_free(g_p1_slab, ptrs[i]);
	}
	kfree(ptrs);
	if (!err)
		pr_info("phase1 slab check passed (128/128 bounded)\n");
	return err;
}

static void phase1_cleanup(void)
{
	aegean_iter_unregister(g_p1_iter);
	g_p1_iter = NULL;
	aegean_ctl_unregister(g_p1_ctl_rb);
	g_p1_ctl_rb = NULL;
	aegean_ctl_unregister(g_p1_ctl_echo);
	g_p1_ctl_echo = NULL;
	aegean_obj_storage_destroy(g_p1_sk_store);
	g_p1_sk_store = NULL;
	aegean_obj_storage_destroy(g_p1_task_store);
	g_p1_task_store = NULL;
	aegean_rb_destroy(g_p1_rb_u2k);
	g_p1_rb_u2k = NULL;
	aegean_rb_destroy(g_p1_rb_k2u);
	g_p1_rb_k2u = NULL;
	aegean_slab_destroy(g_p1_slab);
	g_p1_slab = NULL;
}

static int run_phase1_init(void)
{
	int err;

	atomic64_set(&p1_task_dtor_calls, 0);
	atomic64_set(&p1_u2k_consumed, 0);
	atomic64_set(&p1_u2k_sum, 0);

	g_p1_slab = aegean_slab_create("selftest_slab", 64, 128, 16);
	if (IS_ERR(g_p1_slab)) {
		err = PTR_ERR(g_p1_slab);
		g_p1_slab = NULL;
		return err;
	}
	err = run_phase1_slab_check();
	if (err)
		goto err_out;

	g_p1_rb_k2u = aegean_rb_create("selftest_rb_k2u", 65536, AEGEAN_RB_K2U);
	if (IS_ERR(g_p1_rb_k2u)) {
		err = PTR_ERR(g_p1_rb_k2u);
		g_p1_rb_k2u = NULL;
		goto err_out;
	}

	g_p1_rb_u2k = aegean_rb_create("selftest_rb_u2k", 65536, AEGEAN_RB_U2K);
	if (IS_ERR(g_p1_rb_u2k)) {
		err = PTR_ERR(g_p1_rb_u2k);
		g_p1_rb_u2k = NULL;
		goto err_out;
	}

	g_p1_task_store = aegean_obj_storage_create("selftest_task_obj",
						    AEGEAN_OBJ_TASK,
						    sizeof(u64), 1024,
						    p1_task_dtor, NULL);
	if (IS_ERR(g_p1_task_store)) {
		err = PTR_ERR(g_p1_task_store);
		g_p1_task_store = NULL;
		goto err_out;
	}

	g_p1_sk_store = aegean_obj_storage_create("selftest_sk_obj",
						  AEGEAN_OBJ_SK,
						  sizeof(u64), 1024,
						  NULL, NULL);
	if (IS_ERR(g_p1_sk_store)) {
		err = PTR_ERR(g_p1_sk_store);
		g_p1_sk_store = NULL;
		goto err_out;
	}

	g_p1_ctl_echo = aegean_ctl_register("selftest_echo", p1_ctl_echo_fn,
					    NULL);
	if (IS_ERR(g_p1_ctl_echo)) {
		err = PTR_ERR(g_p1_ctl_echo);
		g_p1_ctl_echo = NULL;
		goto err_out;
	}

	g_p1_ctl_rb = aegean_ctl_register("selftest_rb_ctl", p1_ctl_rb_fn,
					  NULL);
	if (IS_ERR(g_p1_ctl_rb)) {
		err = PTR_ERR(g_p1_ctl_rb);
		g_p1_ctl_rb = NULL;
		goto err_out;
	}

	g_p1_iter = aegean_iter_register_single("selftest_custom",
						p1_iter_show, NULL);
	if (IS_ERR(g_p1_iter)) {
		err = PTR_ERR(g_p1_iter);
		g_p1_iter = NULL;
		goto err_out;
	}

	return 0;

err_out:
	phase1_cleanup();
	return err;
}

static int run_stress_loop(int iters)
{
	int i;

	for (i = 0; i < iters; i++) {
		struct aegean_hook_desc d1 = {
			.slot_name = "selftest_stress_stream",
			.type = AEGEAN_HOOK_SOCK_STREAM,
			.stream = {
				.port = (u16)(stream_port + 1),
				.on_rx = selftest_stream_rx_v1,
				.on_tx = selftest_stream_tx,
			},
		};
		struct aegean_hook_desc d2 = d1;
		struct aegean_handle *a, *b;

		d2.stream.on_rx = selftest_stream_rx_v2;

		a = aegean_hook_register(&d1);
		if (IS_ERR(a))
			return PTR_ERR(a);

		b = aegean_hook_register(&d2);
		if (IS_ERR(b)) {
			aegean_hook_unregister(a);
			return PTR_ERR(b);
		}

		aegean_hook_unregister(a);
		aegean_hook_unregister(b);
	}
	return 0;
}

static int __init selftest_init(void)
{
	bool reused = false;
	int err;

	g_state = aegean_mem_acquire(SELFTEST_MEM_NAME, sizeof(*g_state), 1,
				     &reused);
	if (!g_state)
		return -ENOMEM;

	if (!reused) {
		memset(g_state, 0, sizeof(*g_state));
		g_state->magic = SELFTEST_MAGIC;
		g_state->load_count = 1;
	} else {
		if (g_state->magic != SELFTEST_MAGIC) {
			pr_err("persistent mem magic mismatch\n");
			aegean_mem_put(g_state);
			return -EIO;
		}
		g_state->load_count++;
	}

	if (dgram_port > 0) {
		struct aegean_hook_desc d_desc = {
			.slot_name = "selftest_dgram",
			.entry_name = test_phase0 ? "low" : NULL,
			.priority = test_phase0 ? 20 : (test_phase2 ? 20 : 0),
			.type = AEGEAN_HOOK_SOCK_DGRAM,
			.dgram = {
				.port = (u16)dgram_port,
				.on_rx = test_phase2 ? p2_dgram_anyns_cb :
						       selftest_dgram_rx_v1,
				.on_tx = selftest_dgram_tx,
			},
		};

		h_dgram = aegean_hook_register(&d_desc);
		if (IS_ERR(h_dgram)) {
			err = PTR_ERR(h_dgram);
			h_dgram = NULL;
			goto err_cleanup;
		}

		if (test_hotswap) {
			struct aegean_handle *old_h = h_dgram;
			struct aegean_hook_desc d_desc_v2 = d_desc;

			d_desc_v2.dgram.on_rx = selftest_dgram_rx_v2;
			h_dgram = aegean_hook_register(&d_desc_v2);
			if (IS_ERR(h_dgram)) {
				err = PTR_ERR(h_dgram);
				h_dgram = old_h;
				goto err_cleanup;
			}
			aegean_hook_unregister(old_h);
		}

		if (test_phase0) {
			struct aegean_hook_desc hi_desc = {
				.slot_name  = "selftest_dgram",
				.entry_name = "high",
				.priority   = 10,
				.type       = AEGEAN_HOOK_SOCK_DGRAM,
				.priv       = "HI_HIGH",
				.dgram = {
					.port  = (u16)dgram_port,
					.on_rx = selftest_dgram_rx_high,
				},
			};
			struct aegean_hook_desc wrong_ns = {
				.slot_name  = "selftest_dgram",
				.entry_name = "wrong_ns",
				.priority   = 5,
				.type       = AEGEAN_HOOK_SOCK_DGRAM,
				.scope = {
					.flags      = AEGEAN_SCOPE_F_NETNS,
					.netns_inum = 0x7fffffffU,
				},
				.dgram = {
					.port  = (u16)dgram_port,
					.on_rx = selftest_dgram_rx_wrong_ns,
				},
			};
			struct aegean_hook_desc match_ns = {
				.slot_name  = "selftest_dgram",
				.entry_name = "match_ns",
				.priority   = 8,
				.type       = AEGEAN_HOOK_SOCK_DGRAM,
				.scope = {
					.flags      = AEGEAN_SCOPE_F_NETNS,
					.netns_inum = aegean_current_netns_inum(),
				},
				.dgram = {
					.port  = (u16)dgram_port,
					.on_rx = selftest_dgram_rx_match_ns,
				},
			};
			struct aegean_handle *old_hi;

			h_dgram_high = aegean_hook_register(&hi_desc);
			if (IS_ERR(h_dgram_high)) {
				err = PTR_ERR(h_dgram_high);
				h_dgram_high = NULL;
				goto err_cleanup;
			}
			/* Hot-replace ONLY the high entry while low stays intact */
			old_hi = h_dgram_high;
			hi_desc.priv = "HI_HIGH_V2";
			h_dgram_high = aegean_hook_register(&hi_desc);
			if (IS_ERR(h_dgram_high)) {
				err = PTR_ERR(h_dgram_high);
				h_dgram_high = old_hi;
				goto err_cleanup;
			}
			aegean_hook_unregister(old_hi);

			h_dgram_wrong_ns = aegean_hook_register(&wrong_ns);
			if (IS_ERR(h_dgram_wrong_ns)) {
				err = PTR_ERR(h_dgram_wrong_ns);
				h_dgram_wrong_ns = NULL;
				goto err_cleanup;
			}

			h_dgram_match_ns = aegean_hook_register(&match_ns);
			if (IS_ERR(h_dgram_match_ns)) {
				err = PTR_ERR(h_dgram_match_ns);
				h_dgram_match_ns = NULL;
				goto err_cleanup;
			}
		}
	}

	if (stream_port > 0) {
		struct aegean_hook_desc s_desc = {
			.slot_name = "selftest_stream",
			.entry_name = test_phase0 ? "low" : NULL,
			.priority = test_phase0 ? 20 : 0,
			.type = AEGEAN_HOOK_SOCK_STREAM,
			.stream = {
				.port = (u16)stream_port,
				.on_rx = selftest_stream_rx_v1,
				.on_tx = selftest_stream_tx,
				.on_close = test_phase2 ? selftest_stream_close : NULL,
			},
		};

		h_stream = aegean_hook_register(&s_desc);
		if (IS_ERR(h_stream)) {
			err = PTR_ERR(h_stream);
			h_stream = NULL;
			goto err_cleanup;
		}

		if (test_hotswap) {
			struct aegean_handle *old_h = h_stream;
			struct aegean_hook_desc s_desc_v2 = s_desc;

			s_desc_v2.stream.on_rx = selftest_stream_rx_v2;
			h_stream = aegean_hook_register(&s_desc_v2);
			if (IS_ERR(h_stream)) {
				err = PTR_ERR(h_stream);
				h_stream = old_h;
				goto err_cleanup;
			}
			aegean_hook_unregister(old_h);
		}

		if (test_phase0) {
			struct aegean_hook_desc s_hi = {
				.slot_name  = "selftest_stream",
				.entry_name = "high",
				.priority   = 10,
				.type       = AEGEAN_HOOK_SOCK_STREAM,
				.stream = {
					.port  = (u16)stream_port,
					.on_rx = selftest_stream_rx_high,
				},
			};

			h_stream_high = aegean_hook_register(&s_hi);
			if (IS_ERR(h_stream_high)) {
				err = PTR_ERR(h_stream_high);
				h_stream_high = NULL;
				goto err_cleanup;
			}
		}
	}

	if (test_phase0) {
		err = run_phase0_async_and_excl_checks();
		if (err)
			goto err_cleanup;
	}

	if (test_phase1) {
		err = run_phase1_init();
		if (err)
			goto err_cleanup;
	}

	if (test_phase2) {
		err = run_phase2_init();
		if (err)
			goto err_cleanup;
	}

	if (test_phase3) {
		err = run_phase3_init();
		if (err)
			goto err_cleanup;
	}

	if (test_phase4) {
		err = run_phase4_init();
		if (err)
			goto err_cleanup;
	}

	if (stress_iters > 0) {
		err = run_stress_loop(stress_iters);
		if (err)
			goto err_cleanup;
		pr_info("stress loop passed (%d iterations)\n", stress_iters);
	}

	pr_info("loaded: reused=%d load_count=%llu dgram_port=%d stream_port=%d hotswap=%d phase0=%d phase1=%d phase2=%d phase3=%d phase4=%d\n",
		reused, g_state->load_count, dgram_port, stream_port,
		test_hotswap, test_phase0, test_phase1, test_phase2,
		test_phase3, test_phase4);
	return 0;

err_cleanup:
	phase4_cleanup();
	phase3_cleanup();
	phase2_cleanup();
	phase1_cleanup();
	aegean_hook_unregister(h_stream_high);
	aegean_hook_unregister(h_stream);
	aegean_hook_unregister(h_dgram_match_ns);
	aegean_hook_unregister(h_dgram_wrong_ns);
	aegean_hook_unregister(h_dgram_high);
	aegean_hook_unregister(h_dgram);
	aegean_mem_put(g_state);
	return err;
}

static void __exit selftest_exit(void)
{
	pr_info("stats: load_count=%llu dgram_reply=%lld drop=%lld pass=%lld multi=%lld dgram_tx=%lld dgram_v2=%lld "
		"stream_fast=%lld silent=%lld pass=%lld stream_tx=%lld stream_v2=%lld\n",
		g_state->load_count,
		atomic64_read(&g_state->dgram_rx_reply),
		atomic64_read(&g_state->dgram_rx_drop),
		atomic64_read(&g_state->dgram_rx_pass),
		atomic64_read(&g_state->dgram_rx_multi),
		atomic64_read(&g_state->dgram_tx_seen),
		atomic64_read(&g_state->dgram_v2_hits),
		atomic64_read(&g_state->stream_rx_fast),
		atomic64_read(&g_state->stream_rx_silent),
		atomic64_read(&g_state->stream_rx_pass),
		atomic64_read(&g_state->stream_tx_seen),
		atomic64_read(&g_state->stream_v2_hits));

	phase4_cleanup();
	phase3_cleanup();
	phase2_cleanup();
	phase1_cleanup();
	aegean_hook_unregister(h_stream_high);
	aegean_hook_unregister(h_stream);
	aegean_hook_unregister(h_dgram_match_ns);
	aegean_hook_unregister(h_dgram_wrong_ns);
	aegean_hook_unregister(h_dgram_high);
	aegean_hook_unregister(h_dgram);
	aegean_mem_put(g_state);

	if (destroy_mem_on_exit)
		aegean_mem_destroy(SELFTEST_MEM_NAME);

	pr_info("unloaded\n");
}

module_init(selftest_init);
module_exit(selftest_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean mechanism-layer selftest plugin");
