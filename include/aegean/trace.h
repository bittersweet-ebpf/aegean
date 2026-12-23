/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean tracing, profiling & function override contract
 * (provided by aegean_trace.ko).
 */
#ifndef _AEGEAN_TRACE_H_
#define _AEGEAN_TRACE_H_

#include "abi.h"

struct klp_patch;
struct pt_regs;

/* 1. Static / raw writable tracepoint */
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
	unsigned long   args[6];
	long            retval;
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
	long            retval;
	bool            is_ret;
	u32             pid;
	u32             tgid;
};

typedef void (*aegean_uprobe_fn)(struct aegean_uprobe_ctx *ctx, void *priv);

/* 6. High-risk isolated fmod_ret & livepatch */
struct aegean_fmod_ctx {
	unsigned long   ip;
	struct pt_regs *regs;
	unsigned long   args[6];
	long            override_ret;
	bool            do_override;
};

typedef void (*aegean_fmod_fn)(struct aegean_fmod_ctx *ctx, void *priv);

int aegean_klp_enable(struct klp_patch *patch);

#endif /* _AEGEAN_TRACE_H_ */
