// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/debugfs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/seq_file.h>

#include "internal.h"

static struct dentry *aegean_dbg_dir;

static int aegean_status_show(struct seq_file *m, void *v)
{
	seq_puts(m, "=== Aegean mechanism layer (SOCK_DGRAM + SOCK_STREAM) ===\n\n");
	aegean_slot_dump(m);
	seq_puts(m, "\n");
	aegean_backend_dump_all(m);
	aegean_async_dump(m);
	seq_puts(m, "\n");
	aegean_mem_dump(m);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(aegean_status);

static int __init aegean_init(void)
{
	int err;

	err = aegean_mem_init();
	if (err)
		goto err_mem;

	err = aegean_async_init();
	if (err)
		goto err_async;

	err = aegean_slot_init();
	if (err)
		goto err_slot;

	err = aegean_dgram_init();
	if (err)
		goto err_dgram;

	err = aegean_stream_init();
	if (err)
		goto err_stream;

	aegean_dbg_dir = debugfs_create_dir("aegean", NULL);
	if (!IS_ERR_OR_NULL(aegean_dbg_dir))
		debugfs_create_file("status", 0444, aegean_dbg_dir, NULL,
				    &aegean_status_fops);

	pr_info("loaded\n");
	return 0;

err_stream:
	aegean_dgram_exit();
err_dgram:
	aegean_slot_exit();
err_slot:
	aegean_async_exit();
err_async:
	aegean_mem_exit();
err_mem:
	pr_err("failed to initialize (err=%d)\n", err);
	return err;
}

static void __exit aegean_exit(void)
{
	debugfs_remove(aegean_dbg_dir);
	aegean_stream_exit();
	aegean_dgram_exit();
	aegean_slot_exit();
	aegean_async_exit();
	aegean_mem_exit();
	pr_info("unloaded\n");
}

module_init(aegean_init);
module_exit(aegean_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean stock-kernel mechanism layer");
MODULE_VERSION("0.2");
