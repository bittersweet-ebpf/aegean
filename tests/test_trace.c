// SPDX-License-Identifier: GPL-2.0
/*
 * Tracing & fmod_ret domain test (requires aegean.ko + aegean_trace.ko).
 */
#define pr_fmt(fmt) "test_trace: " fmt

#include <linux/atomic.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/livepatch.h>
#include <linux/module.h>
#include <linux/perf_event.h>
#include <linux/string.h>

#include "aegean/core.h"
#include "aegean/state.h"
#include "aegean/trace.h"

static struct aegean_handle     *h_tp;
static struct aegean_handle     *h_ft;
static struct aegean_handle     *h_kp;
static struct aegean_handle     *h_perf;
static struct aegean_handle     *h_uprobe;
static struct aegean_ringbuf    *g_perf_rb;
static struct aegean_ringbuf    *g_utrace_rb;
static struct aegean_ctl_handle *g_ctl;

static atomic64_t tp_hits        = ATOMIC64_INIT(0);
static atomic64_t ft_hits        = ATOMIC64_INIT(0);
static atomic64_t kp_entry       = ATOMIC64_INIT(0);
static atomic64_t kp_ret         = ATOMIC64_INIT(0);
static atomic64_t perf_samples   = ATOMIC64_INIT(0);
static atomic64_t uprobe_entries = ATOMIC64_INIT(0);
static atomic64_t uprobe_rets    = ATOMIC64_INIT(0);
static atomic64_t uprobe_lastret = ATOMIC64_INIT(0);
static atomic64_t utrace_events  = ATOMIC64_INIT(0);

noinline long test_trace_fmod_target(long x);
noinline long test_trace_fmod_target(long x)
{
	asm volatile("" : "+r"(x));
	return x + 1;
}

static void tp_cb(struct aegean_tp_ctx *ctx, void *priv)
{
	atomic64_inc(&tp_hits);
}

static void ft_cb(struct aegean_ftrace_ctx *ctx, void *priv)
{
	atomic64_inc(&ft_hits);
}

static void kp_cb(struct aegean_kprobe_ctx *ctx, void *priv)
{
	if (ctx->is_ret)
		atomic64_inc(&kp_ret);
	else
		atomic64_inc(&kp_entry);
}

struct perf_rec {
	u64 ip;
	u32 cpu;
	u32 pid;
};

static void perf_cb(struct aegean_perf_ctx *ctx, void *priv)
{
	struct perf_rec rec = { .ip = ctx->ip, .cpu = ctx->cpu, .pid = ctx->pid };

	atomic64_inc(&perf_samples);
	if (g_perf_rb)
		aegean_rb_submit(g_perf_rb, &rec, sizeof(rec),
				 AEGEAN_RB_F_AUTO_WAKEUP);
}

static void uprobe_cb(struct aegean_uprobe_ctx *ctx, void *priv)
{
	if (ctx->is_ret) {
		atomic64_inc(&uprobe_rets);
		atomic64_set(&uprobe_lastret, ctx->retval);
	} else {
		atomic64_inc(&uprobe_entries);
	}
}

static void fmod_cb(struct aegean_fmod_ctx *ctx, void *priv)
{
	if (ctx->args[0] == 42) {
		ctx->override_ret = -13;
		ctx->do_override  = true;
	}
}

static void utrace_consume_cb(const void *data, u32 len, void *ctx)
{
	atomic64_inc(&utrace_events);
}

static int run_fmod_and_klp_check(void)
{
	struct aegean_hook_desc d;
	struct aegean_handle *h;
	long r1, r2, r3, r4;

	memset(&d, 0, sizeof(d));
	d.slot_name        = "test_fmod_deny";
	d.type             = AEGEAN_HOOK_FMOD_RET;
	d.fmod_ret.symbol  = "schedule";
	d.fmod_ret.on_call = fmod_cb;
	h = aegean_hook_register(&d);
	if (!IS_ERR(h) || PTR_ERR(h) != -EPERM) {
		if (!IS_ERR(h))
			aegean_hook_unregister(h);
		return -EINVAL;
	}

	{
		struct klp_func funcs[] = {
			{ .old_name = "schedule", .new_func = (void *)test_trace_fmod_target },
			{ }
		};
		struct klp_object objs[] = { { .funcs = funcs }, { } };
		struct klp_patch patch = { .mod = THIS_MODULE, .objs = objs };

		if (aegean_klp_enable(&patch) != -EPERM)
			return -EINVAL;
	}

	r1 = test_trace_fmod_target(42);
	memset(&d, 0, sizeof(d));
	d.slot_name        = "test_fmod_live";
	d.type             = AEGEAN_HOOK_FMOD_RET;
	d.fmod_ret.symbol  = "test_trace_fmod_target";
	d.fmod_ret.on_call = fmod_cb;
	h = aegean_hook_register(&d);
	if (IS_ERR(h))
		return PTR_ERR(h);

	r2 = test_trace_fmod_target(42);
	r3 = test_trace_fmod_target(10);
	aegean_hook_unregister(h);
	r4 = test_trace_fmod_target(42);

	if (r1 != 43 || r2 != -13 || r3 != 11 || r4 != 43)
		return -EIO;
	pr_info("fmod_ret+klp check passed (pre=%ld override=%ld pass=%ld revert=%ld)\n",
		r1, r2, r3, r4);
	return 0;
}

static int trace_ctl_fn(const void *in, size_t in_len,
			void *out, size_t *out_len, void *priv)
{
	char cmd[192];
	char resp[192];
	int n = 0;

	if (!in || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strncmp(cmd, "UPROBE_ATTACH:", 14) == 0) {
		char path[128];
		unsigned long long off = 0;
		struct aegean_hook_desc d;

		if (sscanf(cmd + 14, "%127[^:]:%llx", path, &off) != 2)
			return -EINVAL;
		aegean_hook_unregister(h_uprobe);
		h_uprobe = NULL;
		atomic64_set(&uprobe_entries, 0);
		atomic64_set(&uprobe_rets, 0);
		atomic64_set(&uprobe_lastret, 0);

		memset(&d, 0, sizeof(d));
		d.slot_name       = "test_trace_uprobe";
		d.type            = AEGEAN_HOOK_UPROBE;
		d.uprobe.path     = path;
		d.uprobe.offset   = (u64)off;
		d.uprobe.on_entry = uprobe_cb;
		d.uprobe.on_ret   = uprobe_cb;
		h_uprobe = aegean_hook_register(&d);
		if (IS_ERR(h_uprobe)) {
			int err = PTR_ERR(h_uprobe);

			h_uprobe = NULL;
			return err;
		}
		n = scnprintf(resp, sizeof(resp), "uprobe_ok");
	} else if (strcmp(cmd, "UPROBE_DETACH") == 0) {
		aegean_hook_unregister(h_uprobe);
		h_uprobe = NULL;
		n = scnprintf(resp, sizeof(resp), "uprobe_detached");
	} else if (strcmp(cmd, "DRAIN_UTRACE") == 0) {
		int c = aegean_rb_consume(g_utrace_rb, utrace_consume_cb,
					  NULL, 0);
		if (c < 0)
			return c;
		n = scnprintf(resp, sizeof(resp), "utrace=%lld",
			      atomic64_read(&utrace_events));
	} else if (strcmp(cmd, "STATS") == 0) {
		n = scnprintf(resp, sizeof(resp),
			      "tp=%lld ft=%lld kpe=%lld kpr=%lld perf=%lld upe=%lld upr=%lld upl=%lld ut=%lld",
			      atomic64_read(&tp_hits),
			      atomic64_read(&ft_hits),
			      atomic64_read(&kp_entry),
			      atomic64_read(&kp_ret),
			      atomic64_read(&perf_samples),
			      atomic64_read(&uprobe_entries),
			      atomic64_read(&uprobe_rets),
			      atomic64_read(&uprobe_lastret),
			      atomic64_read(&utrace_events));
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

static void trace_cleanup(void)
{
	aegean_ctl_unregister(g_ctl);
	aegean_hook_unregister(h_uprobe);
	aegean_hook_unregister(h_perf);
	aegean_hook_unregister(h_kp);
	aegean_hook_unregister(h_ft);
	aegean_hook_unregister(h_tp);
	aegean_rb_destroy(g_utrace_rb);
	aegean_rb_destroy(g_perf_rb);
}

static int __init test_trace_init(void)
{
	struct aegean_hook_desc d;
	int err;

	err = run_fmod_and_klp_check();
	if (err)
		return err;

	g_perf_rb = aegean_rb_create("test_trace_perf_rb", 65536, AEGEAN_RB_K2U);
	if (IS_ERR(g_perf_rb)) {
		err = PTR_ERR(g_perf_rb);
		g_perf_rb = NULL;
		goto err_out;
	}

	g_utrace_rb = aegean_rb_create("test_trace_utrace_rb", 65536, AEGEAN_RB_U2K);
	if (IS_ERR(g_utrace_rb)) {
		err = PTR_ERR(g_utrace_rb);
		g_utrace_rb = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name           = "test_trace_tp";
	d.type                = AEGEAN_HOOK_TRACEPOINT;
	d.tracepoint.tp_name  = "sched_switch";
	d.tracepoint.on_event = tp_cb;
	h_tp = aegean_hook_register(&d);
	if (IS_ERR(h_tp)) {
		err = PTR_ERR(h_tp);
		h_tp = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name       = "test_trace_ft";
	d.type            = AEGEAN_HOOK_FTRACE;
	d.ftrace.filter   = "vfs_read,vfs_write";
	d.ftrace.on_entry = ft_cb;
	h_ft = aegean_hook_register(&d);
	if (IS_ERR(h_ft)) {
		err = PTR_ERR(h_ft);
		h_ft = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name       = "test_trace_kp";
	d.type            = AEGEAN_HOOK_KPROBE;
	d.kprobe.symbol   = "do_sys_openat2";
	d.kprobe.on_entry = kp_cb;
	d.kprobe.on_ret   = kp_cb;
	h_kp = aegean_hook_register(&d);
	if (IS_ERR(h_kp)) {
		err = PTR_ERR(h_kp);
		h_kp = NULL;
		goto err_out;
	}

	memset(&d, 0, sizeof(d));
	d.slot_name          = "test_trace_perf";
	d.type               = AEGEAN_HOOK_PERF;
	d.perf.attr_type     = PERF_TYPE_SOFTWARE;
	d.perf.config        = PERF_COUNT_SW_CPU_CLOCK;
	d.perf.sample_period = 1000000ULL;
	d.perf.cpu           = -1;
	d.perf.on_sample     = perf_cb;
	h_perf = aegean_hook_register(&d);
	if (IS_ERR(h_perf)) {
		err = PTR_ERR(h_perf);
		h_perf = NULL;
		goto err_out;
	}

	g_ctl = aegean_ctl_register("test_trace_ctl", trace_ctl_fn, NULL);
	if (IS_ERR(g_ctl)) {
		err = PTR_ERR(g_ctl);
		g_ctl = NULL;
		goto err_out;
	}

	pr_info("loaded\n");
	return 0;

err_out:
	trace_cleanup();
	return err;
}

static void __exit test_trace_exit(void)
{
	trace_cleanup();
	pr_info("unloaded\n");
}

module_init(test_trace_init);
module_exit(test_trace_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean tracing & fmod_ret domain selftest");
