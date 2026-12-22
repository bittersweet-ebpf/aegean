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
	seq_puts(m, "\n");
	aegean_slab_dump(m);
	seq_puts(m, "\n");
	aegean_rb_dump(m);
	seq_puts(m, "\n");
	aegean_obj_storage_dump(m);
	seq_puts(m, "\n");
	aegean_ctl_dump(m);
	seq_puts(m, "\n");
	aegean_iter_dump(m);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(aegean_status);

static int __init aegean_init(void)
{
	int err;

	err = aegean_mem_init();
	if (err)
		goto err_mem;

	err = aegean_slab_init();
	if (err)
		goto err_slab;

	err = aegean_rb_init();
	if (err)
		goto err_rb;

	err = aegean_obj_storage_init();
	if (err)
		goto err_obj;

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

	err = aegean_sock_ext_init();
	if (err)
		goto err_sock_ext;

	err = aegean_net_pkt_init();
	if (err)
		goto err_net_pkt;

	err = aegean_trace_init();
	if (err)
		goto err_trace;

	err = aegean_klp_init();
	if (err)
		goto err_klp;

	err = aegean_sec_init();
	if (err)
		goto err_sec;

	err = aegean_iter_init();
	if (err)
		goto err_iter;

	err = aegean_ctl_init();
	if (err)
		goto err_ctl;

	aegean_dbg_dir = debugfs_create_dir("aegean", NULL);
	if (!IS_ERR_OR_NULL(aegean_dbg_dir))
		debugfs_create_file("status", 0444, aegean_dbg_dir, NULL,
				    &aegean_status_fops);

	pr_info("loaded\n");
	return 0;

err_ctl:
	aegean_iter_exit();
err_iter:
	aegean_sec_exit();
err_sec:
	aegean_klp_exit();
err_klp:
	aegean_trace_exit();
err_trace:
	aegean_net_pkt_exit();
err_net_pkt:
	aegean_sock_ext_exit();
err_sock_ext:
	aegean_stream_exit();
err_stream:
	aegean_dgram_exit();
err_dgram:
	aegean_slot_exit();
err_slot:
	aegean_async_exit();
err_async:
	aegean_obj_storage_exit();
err_obj:
	aegean_rb_exit();
err_rb:
	aegean_slab_exit();
err_slab:
	aegean_mem_exit();
err_mem:
	pr_err("failed to initialize (err=%d)\n", err);
	return err;
}

static void __exit aegean_exit(void)
{
	debugfs_remove(aegean_dbg_dir);
	aegean_ctl_exit();
	aegean_iter_exit();
	aegean_sec_exit();
	aegean_klp_exit();
	aegean_trace_exit();
	aegean_net_pkt_exit();
	aegean_sock_ext_exit();
	aegean_stream_exit();
	aegean_dgram_exit();
	aegean_slot_exit();
	aegean_async_exit();
	aegean_obj_storage_exit();
	aegean_rb_exit();
	aegean_slab_exit();
	aegean_mem_exit();
	pr_info("unloaded\n");
}

module_init(aegean_init);
module_exit(aegean_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Aegean Project");
MODULE_DESCRIPTION("Aegean stock-kernel mechanism layer");
MODULE_VERSION("0.3");
