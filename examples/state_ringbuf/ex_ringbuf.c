// SPDX-License-Identifier: GPL-2.0
/* Minimal example: slab + K2U ringbuf + task obj_storage + ctl + iter */
#include <linux/module.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seq_file.h>

#include "aegean/core.h"
#include "aegean/state.h"

static struct aegean_slab        *g_slab;
static struct aegean_ringbuf     *g_rb;
static struct aegean_obj_storage *g_obj;
static struct aegean_ctl_handle  *g_ctl;
static struct aegean_iter_handle *g_iter;

static int ex_ctl_cb(const void *in, size_t in_len,
		     void *out, size_t *out_len, void *priv)
{
	u32 pid = (u32)current->pid;

	rcu_read_lock();
	{
		u64 *cnt = aegean_obj_storage_get(g_obj, current, true);
		if (cnt)
			(*cnt)++;
	}
	rcu_read_unlock();

	aegean_rb_submit(g_rb, &pid, sizeof(pid), AEGEAN_RB_F_AUTO_WAKEUP);
	*out_len = (size_t)scnprintf(out, *out_len, "ok pid=%u", pid);
	return 0;
}

static int ex_iter_show(struct seq_file *m, void *priv)
{
	seq_puts(m, "ex_ringbuf_ready=1\n");
	return 0;
}

static int __init ex_rb_init(void)
{
	g_slab = aegean_slab_create("ex_slab", 64, 256, 16);
	if (IS_ERR(g_slab))
		return PTR_ERR(g_slab);

	g_rb = aegean_rb_create("ex_k2u_rb", 65536, AEGEAN_RB_K2U);
	if (IS_ERR(g_rb)) {
		aegean_slab_destroy(g_slab);
		return PTR_ERR(g_rb);
	}

	g_obj = aegean_obj_storage_create("ex_task_obj", AEGEAN_OBJ_TASK,
					  sizeof(u64), 1024, NULL, NULL);
	if (IS_ERR(g_obj)) {
		aegean_rb_destroy(g_rb);
		aegean_slab_destroy(g_slab);
		return PTR_ERR(g_obj);
	}

	g_ctl  = aegean_ctl_register("ex_ctl", ex_ctl_cb, NULL);
	g_iter = aegean_iter_register_single("ex_iter", ex_iter_show, NULL);
	return 0;
}

static void __exit ex_rb_exit(void)
{
	aegean_iter_unregister(g_iter);
	aegean_ctl_unregister(g_ctl);
	aegean_obj_storage_destroy(g_obj);
	aegean_rb_destroy(g_rb);
	aegean_slab_destroy(g_slab);
}

module_init(ex_rb_init);
module_exit(ex_rb_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean example: slab, ringbuf, obj_storage, ctl, and iter");
