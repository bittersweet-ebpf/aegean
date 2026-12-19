// SPDX-License-Identifier: GPL-2.0
/*
 * Mechanism-layer selftest plugin: dgram, 1-to-N emit, stream, hot-swap, mem.
 */
#define pr_fmt(fmt) "selftest: " fmt

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/string.h>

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

struct selftest_state {
	u64 magic;
	u64 load_count;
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

static void selftest_stream_tx(struct aegean_stream_ctx *sctx,
			       const u8 *buf, size_t len, void *priv)
{
	atomic64_inc(&g_state->stream_tx_seen);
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
			.type = AEGEAN_HOOK_SOCK_DGRAM,
			.dgram = {
				.port = (u16)dgram_port,
				.on_rx = selftest_dgram_rx_v1,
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
	}

	if (stream_port > 0) {
		struct aegean_hook_desc s_desc = {
			.slot_name = "selftest_stream",
			.type = AEGEAN_HOOK_SOCK_STREAM,
			.stream = {
				.port = (u16)stream_port,
				.on_rx = selftest_stream_rx_v1,
				.on_tx = selftest_stream_tx,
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
	}

	if (stress_iters > 0) {
		err = run_stress_loop(stress_iters);
		if (err)
			goto err_cleanup;
		pr_info("stress loop passed (%d iterations)\n", stress_iters);
	}

	pr_info("loaded: reused=%d load_count=%llu dgram_port=%d stream_port=%d hotswap=%d\n",
		reused, g_state->load_count, dgram_port, stream_port, test_hotswap);
	return 0;

err_cleanup:
	aegean_hook_unregister(h_stream);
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

	aegean_hook_unregister(h_stream);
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
