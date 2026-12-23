// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean_sec: " fmt

#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>

#include "internal.h"

static int __init aegean_sec_mod_init(void)
{
	int err = aegean_sec_init();

	if (!err)
		pr_info("loaded\n");
	return err;
}

static void __exit aegean_sec_mod_exit(void)
{
	aegean_sec_exit();
	pr_info("unloaded\n");
}

module_init(aegean_sec_mod_init);
module_exit(aegean_sec_mod_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean container cgroup v2 & security domain module");
MODULE_VERSION("1.0");
