// SPDX-License-Identifier: GPL-2.0
/* Minimal example: multi-function ftrace + perf_event -> K2U ringbuf */
#include <linux/module.h>
#include <linux/perf_event.h>

#include "aegean/core.h"
#include "aegean/state.h"
#include "aegean/trace.h"

static struct aegean_ringbuf *g_rb;
static struct aegean_handle  *g_ft;
static struct aegean_handle  *g_perf;

struct ex_sample {
	u64 ip;
	u32 cpu;
	u32 pid;
};

static void ex_ft_cb(struct aegean_ftrace_ctx *ctx, void *priv)
{
	struct ex_sample s = { .ip = ctx->ip, .cpu = ctx->cpu, .pid = ctx->pid };

	aegean_rb_submit(g_rb, &s, sizeof(s), AEGEAN_RB_F_AUTO_WAKEUP);
}

static void ex_perf_cb(struct aegean_perf_ctx *ctx, void *priv)
{
	struct ex_sample s = { .ip = ctx->ip, .cpu = ctx->cpu, .pid = ctx->pid };

	aegean_rb_submit(g_rb, &s, sizeof(s), AEGEAN_RB_F_AUTO_WAKEUP);
}

static int __init ex_trace_init(void)
{
	struct aegean_hook_desc d_ft = {
		.slot_name = "ex_ftrace",
		.type      = AEGEAN_HOOK_FTRACE,
		.ftrace    = { .filter = "vfs_read,vfs_write", .on_entry = ex_ft_cb },
	};
	struct aegean_hook_desc d_perf = {
		.slot_name = "ex_perf",
		.type      = AEGEAN_HOOK_PERF,
		.perf      = {
			.attr_type     = PERF_TYPE_SOFTWARE,
			.config        = PERF_COUNT_SW_CPU_CLOCK,
			.sample_period = 10000000ULL,
			.cpu           = -1,
			.on_sample     = ex_perf_cb,
		},
	};

	g_rb = aegean_rb_create("ex_trace_rb", 65536, AEGEAN_RB_K2U);
	if (IS_ERR(g_rb))
		return PTR_ERR(g_rb);

	g_ft   = aegean_hook_register(&d_ft);
	g_perf = aegean_hook_register(&d_perf);
	return 0;
}

static void __exit ex_trace_exit(void)
{
	aegean_hook_unregister(g_perf);
	aegean_hook_unregister(g_ft);
	aegean_rb_destroy(g_rb);
}

module_init(ex_trace_init);
module_exit(ex_trace_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean example: ftrace and perf sampling to ringbuf");
