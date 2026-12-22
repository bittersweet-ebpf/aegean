// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/preempt.h>
#include <linux/ptrace.h>
#include <linux/sched.h>
#include <linux/sched/task_stack.h>
#include <linux/stacktrace.h>
#include <linux/uaccess.h>

#include "internal.h"

u32 aegean_stack_trace_kernel(unsigned long *entries, u32 max_entries, u32 skip)
{
	if (!entries || max_entries == 0)
		return 0;

	/* Skip this wrapper frame (+1) in addition to caller's skip */
	return stack_trace_save(entries, max_entries, skip + 1);
}
EXPORT_SYMBOL_GPL(aegean_stack_trace_kernel);

struct aegean_user_fp_frame {
	unsigned long next_fp;
	unsigned long ret_addr;
};

u32 aegean_stack_trace_user(unsigned long *entries, u32 max_entries)
{
	struct pt_regs *regs;
	unsigned long fp;
	u32 nr = 0;

	if (!entries || max_entries == 0)
		return 0;
	if (!current->mm || in_nmi())
		return 0;

	regs = task_pt_regs(current);
	if (!regs || !user_mode(regs))
		return 0;

	entries[nr++] = instruction_pointer(regs);
	if (nr >= max_entries)
		return nr;

#if defined(CONFIG_X86_64)
	fp = regs->bp;
#elif defined(CONFIG_ARM64)
	fp = regs->regs[29];
#else
	fp = 0;
#endif

	while (nr < max_entries && fp && !(fp & (sizeof(unsigned long) - 1))) {
		struct aegean_user_fp_frame frame;

		if (copy_from_user_nofault(&frame, (const void __user *)fp,
					   sizeof(frame)) != 0)
			break;
		if (!frame.ret_addr)
			break;
		entries[nr++] = frame.ret_addr;
		if (frame.next_fp <= fp)
			break;
		fp = frame.next_fp;
	}

	return nr;
}
EXPORT_SYMBOL_GPL(aegean_stack_trace_user);
