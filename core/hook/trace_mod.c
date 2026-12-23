// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_trace: " fmt

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#include "internal.h"

static int __init aegean_trace_mod_init(void)
{
	int err;

	err = aegean_trace_init();
	if (err)
		return err;

	err = aegean_klp_init();
	if (err) {
		aegean_trace_exit();
		return err;
	}

	pr_info("loaded\n");
	return 0;
}

static void __exit aegean_trace_mod_exit(void)
{
	aegean_klp_exit();
	aegean_trace_exit();
	pr_info("unloaded\n");
}

module_init(aegean_trace_mod_init);
module_exit(aegean_trace_mod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean tracing & fmod_ret domain module");
MODULE_VERSION("1.0");
