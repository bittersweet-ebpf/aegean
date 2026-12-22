// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/completion.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/percpu-refcount.h>
#include <linux/proc_fs.h>
#include <linux/rcupdate.h>
#include <linux/sched/signal.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "internal.h"

struct aegean_iter_handle {
	struct list_head       list;
	struct percpu_ref      ref;
	struct completion      drained;
	char                   name[AEGEAN_NAME_MAX];
	struct proc_dir_entry *pde;
	bool                   is_single;
	struct aegean_iter_ops ops;
	int                  (*single_show)(struct seq_file *m, void *priv);
	void                  *priv;
};

static DEFINE_MUTEX(iter_mutex);
static LIST_HEAD(iter_list);
static struct proc_dir_entry *proc_aegean_dir;
static struct proc_dir_entry *proc_iter_dir;

static struct aegean_iter_handle *builtin_iter_slots;
static struct aegean_iter_handle *builtin_iter_tasks;

static void aegean_iter_ref_release(struct percpu_ref *ref)
{
	struct aegean_iter_handle *h =
		container_of(ref, struct aegean_iter_handle, ref);

	complete(&h->drained);
}

/* ==================== Multi-step seq_file ops ==================== */

static void *aegean_iter_seq_start(struct seq_file *m, loff_t *pos)
{
	struct aegean_iter_handle *h = m->private;

	if (!percpu_ref_tryget_live(&h->ref))
		return ERR_PTR(-ENODEV);

	return h->ops.start(m, pos, h->priv);
}

static void *aegean_iter_seq_next(struct seq_file *m, void *v, loff_t *pos)
{
	struct aegean_iter_handle *h = m->private;

	return h->ops.next(m, v, pos, h->priv);
}

static void aegean_iter_seq_stop(struct seq_file *m, void *v)
{
	struct aegean_iter_handle *h = m->private;

	if (!IS_ERR(v) && h->ops.stop)
		h->ops.stop(m, v, h->priv);
	if (!IS_ERR(v) || PTR_ERR(v) != -ENODEV)
		percpu_ref_put(&h->ref);
}

static int aegean_iter_seq_show(struct seq_file *m, void *v)
{
	struct aegean_iter_handle *h = m->private;

	return h->ops.show(m, v, h->priv);
}

static const struct seq_operations aegean_iter_seq_ops = {
	.start = aegean_iter_seq_start,
	.next  = aegean_iter_seq_next,
	.stop  = aegean_iter_seq_stop,
	.show  = aegean_iter_seq_show,
};

static int aegean_iter_proc_open(struct inode *inode, struct file *file)
{
	struct aegean_iter_handle *h = pde_data(inode);
	struct seq_file *m;
	int err;

	if (!h)
		return -ENODEV;

	err = seq_open(file, &aegean_iter_seq_ops);
	if (err)
		return err;

	m = file->private_data;
	m->private = h;
	return 0;
}

static const struct proc_ops aegean_iter_proc_ops = {
	.proc_open    = aegean_iter_proc_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = seq_release,
};

/* ==================== Single-shot seq_file ops ==================== */

static int aegean_iter_single_show(struct seq_file *m, void *v)
{
	struct aegean_iter_handle *h = m->private;
	int ret;

	if (!percpu_ref_tryget_live(&h->ref))
		return -ENODEV;
	ret = h->single_show(m, h->priv);
	percpu_ref_put(&h->ref);
	return ret;
}

static int aegean_iter_single_open(struct inode *inode, struct file *file)
{
	struct aegean_iter_handle *h = pde_data(inode);

	if (!h)
		return -ENODEV;
	return single_open(file, aegean_iter_single_show, h);
}

static const struct proc_ops aegean_iter_single_proc_ops = {
	.proc_open    = aegean_iter_single_open,
	.proc_read    = seq_read,
	.proc_lseek   = seq_lseek,
	.proc_release = single_release,
};

/* ==================== Public registration API ==================== */

static bool aegean_iter_name_valid(const char *name)
{
	size_t i;

	if (!name || !name[0] || strnlen(name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return false;
	for (i = 0; name[i]; i++) {
		if (name[i] == '/' || name[i] == '.')
			return false;
	}
	return true;
}

static struct aegean_iter_handle *
aegean_iter_create_common(const char *name, bool is_single,
			  const struct aegean_iter_ops *ops,
			  int (*single_show)(struct seq_file *m, void *priv),
			  void *priv)
{
	struct aegean_iter_handle *h, *iter;
	int err;

	if (!proc_iter_dir)
		return ERR_PTR(-ENODEV);
	if (!aegean_iter_name_valid(name))
		return ERR_PTR(-EINVAL);

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return ERR_PTR(-ENOMEM);

	INIT_LIST_HEAD(&h->list);
	init_completion(&h->drained);
	err = percpu_ref_init(&h->ref, aegean_iter_ref_release, 0, GFP_KERNEL);
	if (err) {
		kfree(h);
		return ERR_PTR(err);
	}

	strscpy(h->name, name, sizeof(h->name));
	h->is_single   = is_single;
	h->single_show = single_show;
	h->priv        = priv;
	if (ops)
		h->ops = *ops;

	mutex_lock(&iter_mutex);
	list_for_each_entry(iter, &iter_list, list) {
		if (strcmp(iter->name, name) == 0) {
			mutex_unlock(&iter_mutex);
			percpu_ref_exit(&h->ref);
			kfree(h);
			return ERR_PTR(-EEXIST);
		}
	}

	h->pde = proc_create_data(h->name, 0444, proc_iter_dir,
				  is_single ? &aegean_iter_single_proc_ops :
					      &aegean_iter_proc_ops,
				  h);
	if (!h->pde) {
		mutex_unlock(&iter_mutex);
		percpu_ref_exit(&h->ref);
		kfree(h);
		return ERR_PTR(-ENOMEM);
	}

	list_add_tail(&h->list, &iter_list);
	mutex_unlock(&iter_mutex);

	pr_info("registered iterator '/proc/aegean/iter/%s'\n", h->name);
	return h;
}

struct aegean_iter_handle *
aegean_iter_register(const char *name, const struct aegean_iter_ops *ops,
		     void *priv)
{
	if (!ops || !ops->start || !ops->next || !ops->show)
		return ERR_PTR(-EINVAL);
	return aegean_iter_create_common(name, false, ops, NULL, priv);
}
EXPORT_SYMBOL_GPL(aegean_iter_register);

struct aegean_iter_handle *
aegean_iter_register_single(const char *name,
			    int (*show)(struct seq_file *m, void *priv),
			    void *priv)
{
	if (!show)
		return ERR_PTR(-EINVAL);
	return aegean_iter_create_common(name, true, NULL, show, priv);
}
EXPORT_SYMBOL_GPL(aegean_iter_register_single);

void aegean_iter_unregister(struct aegean_iter_handle *h)
{
	if (IS_ERR_OR_NULL(h))
		return;

	mutex_lock(&iter_mutex);
	list_del_init(&h->list);
	if (h->pde) {
		remove_proc_entry(h->name, proc_iter_dir);
		h->pde = NULL;
	}
	mutex_unlock(&iter_mutex);

	percpu_ref_kill(&h->ref);
	wait_for_completion(&h->drained);
	percpu_ref_exit(&h->ref);

	pr_info("unregistered iterator '/proc/aegean/iter/%s'\n", h->name);
	kfree(h);
}
EXPORT_SYMBOL_GPL(aegean_iter_unregister);

/* ==================== Built-in iterators ==================== */

static int builtin_slots_show(struct seq_file *m, void *priv)
{
	aegean_slot_dump(m);
	return 0;
}

static int builtin_tasks_show(struct seq_file *m, void *priv)
{
	struct task_struct *p;

	seq_puts(m, "PID\tTGID\tCOMM\n");
	rcu_read_lock();
	for_each_process(p) {
		seq_printf(m, "%d\t%d\t%s\n", p->pid, p->tgid, p->comm);
	}
	rcu_read_unlock();
	return 0;
}

u32 aegean_iter_count(void)
{
	struct aegean_iter_handle *h;
	u32 n = 0;

	mutex_lock(&iter_mutex);
	list_for_each_entry(h, &iter_list, list)
		n++;
	mutex_unlock(&iter_mutex);
	return n;
}

void aegean_iter_dump(struct seq_file *m)
{
	struct aegean_iter_handle *h;

	mutex_lock(&iter_mutex);
	seq_puts(m, "[Object Iterators (/proc/aegean/iter)]\n");
	if (list_empty(&iter_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(h, &iter_list, list)
			seq_printf(m, "  /proc/aegean/iter/%s (%s)\n",
				   h->name, h->is_single ? "single" : "seq");
	}
	mutex_unlock(&iter_mutex);
}

int aegean_iter_init(void)
{
	proc_aegean_dir = proc_mkdir("aegean", NULL);
	if (!proc_aegean_dir)
		return -ENOMEM;

	proc_iter_dir = proc_mkdir("iter", proc_aegean_dir);
	if (!proc_iter_dir) {
		remove_proc_subtree("aegean", NULL);
		proc_aegean_dir = NULL;
		return -ENOMEM;
	}

	builtin_iter_slots = aegean_iter_register_single("slots",
							 builtin_slots_show,
							 NULL);
	if (IS_ERR(builtin_iter_slots))
		builtin_iter_slots = NULL;

	builtin_iter_tasks = aegean_iter_register_single("tasks",
							 builtin_tasks_show,
							 NULL);
	if (IS_ERR(builtin_iter_tasks))
		builtin_iter_tasks = NULL;

	return 0;
}

void aegean_iter_exit(void)
{
	aegean_iter_unregister(builtin_iter_tasks);
	builtin_iter_tasks = NULL;
	aegean_iter_unregister(builtin_iter_slots);
	builtin_iter_slots = NULL;

	mutex_lock(&iter_mutex);
	WARN_ON(!list_empty(&iter_list));
	mutex_unlock(&iter_mutex);

	if (proc_aegean_dir) {
		remove_proc_subtree("aegean", NULL);
		proc_iter_dir = NULL;
		proc_aegean_dir = NULL;
	}
}
