// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/miscdevice.h>
#include <linux/mutex.h>
#include <linux/percpu-refcount.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include "internal.h"

#define AEGEAN_CTL_MAX_SLOTS_REQ	1024U
#define AEGEAN_CTL_MAX_CALL_BUF		65536U

/* ==================== Registered SYSCALL-style ctl handlers ==================== */

struct aegean_ctl_handle {
	struct list_head   list;
	struct percpu_ref  ref;
	struct completion  drained;
	char               name[AEGEAN_NAME_MAX];
	aegean_ctl_fn      fn;
	void              *priv;
	atomic64_t         calls;
};

static DEFINE_MUTEX(ctl_mutex);
static LIST_HEAD(ctl_list);
static atomic_t stat_active_links = ATOMIC_INIT(0);

static void aegean_ctl_ref_release(struct percpu_ref *ref)
{
	struct aegean_ctl_handle *h =
		container_of(ref, struct aegean_ctl_handle, ref);

	complete(&h->drained);
}

struct aegean_ctl_handle *aegean_ctl_register(const char *name,
					      aegean_ctl_fn fn,
					      void *priv)
{
	struct aegean_ctl_handle *h, *iter;
	int err;

	if (!name || !name[0] || !fn)
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	h = kzalloc(sizeof(*h), GFP_KERNEL);
	if (!h)
		return ERR_PTR(-ENOMEM);

	INIT_LIST_HEAD(&h->list);
	init_completion(&h->drained);
	err = percpu_ref_init(&h->ref, aegean_ctl_ref_release, 0, GFP_KERNEL);
	if (err) {
		kfree(h);
		return ERR_PTR(err);
	}

	strscpy(h->name, name, sizeof(h->name));
	h->fn   = fn;
	h->priv = priv;

	mutex_lock(&ctl_mutex);
	list_for_each_entry(iter, &ctl_list, list) {
		if (strcmp(iter->name, name) == 0) {
			mutex_unlock(&ctl_mutex);
			percpu_ref_exit(&h->ref);
			kfree(h);
			return ERR_PTR(-EEXIST);
		}
	}
	list_add_tail_rcu(&h->list, &ctl_list);
	mutex_unlock(&ctl_mutex);

	pr_info("registered ctl handler '%s'\n", h->name);
	return h;
}
EXPORT_SYMBOL_GPL(aegean_ctl_register);

void aegean_ctl_unregister(struct aegean_ctl_handle *h)
{
	if (IS_ERR_OR_NULL(h))
		return;

	mutex_lock(&ctl_mutex);
	list_del_rcu(&h->list);
	mutex_unlock(&ctl_mutex);

	synchronize_rcu();
	percpu_ref_kill(&h->ref);
	wait_for_completion(&h->drained);
	percpu_ref_exit(&h->ref);

	pr_info("unregistered ctl handler '%s'\n", h->name);
	kfree(h);
}
EXPORT_SYMBOL_GPL(aegean_ctl_unregister);

static struct aegean_ctl_handle *aegean_ctl_get_by_name(const char *name)
{
	struct aegean_ctl_handle *h, *found = NULL;

	rcu_read_lock();
	list_for_each_entry_rcu(h, &ctl_list, list) {
		if (strcmp(h->name, name) == 0) {
			if (percpu_ref_tryget_live(&h->ref))
				found = h;
			break;
		}
	}
	rcu_read_unlock();
	return found;
}

static u32 aegean_ctl_handler_count(void)
{
	struct aegean_ctl_handle *h;
	u32 n = 0;

	mutex_lock(&ctl_mutex);
	list_for_each_entry(h, &ctl_list, list)
		n++;
	mutex_unlock(&ctl_mutex);
	return n;
}

/* ==================== FD-bound auto-detach link ==================== */

struct aegean_fd_link {
	char slot_name[AEGEAN_NAME_MAX];
	char entry_name[AEGEAN_NAME_MAX];
};

static int aegean_link_fd_release(struct inode *inode, struct file *file)
{
	struct aegean_fd_link *lnk = file->private_data;

	if (lnk) {
		aegean_slot_detach_by_name(lnk->slot_name, lnk->entry_name);
		atomic_dec(&stat_active_links);
		kfree(lnk);
	}
	return 0;
}

static const struct file_operations aegean_link_fops = {
	.owner   = THIS_MODULE,
	.release = aegean_link_fd_release,
	.llseek  = noop_llseek,
};

/* ==================== /dev/aegean_ctl ioctl handlers ==================== */

static long ctl_ioctl_get_info(void __user *argp)
{
	struct aegean_ctl_info info = { 0 };

	info.api_version         = AEGEAN_UAPI_VERSION;
	info.active_slots        = aegean_slot_count();
	info.active_mems         = aegean_mem_count();
	info.active_slabs        = aegean_slab_count();
	info.active_ringbufs     = aegean_rb_count();
	info.active_obj_storages = aegean_obj_storage_count();
	info.active_links        = (u32)atomic_read(&stat_active_links);
	info.active_ctl_handlers = aegean_ctl_handler_count();
	info.active_iters        = aegean_iter_count();

	if (copy_to_user(argp, &info, sizeof(info)))
		return -EFAULT;
	return 0;
}

static long ctl_ioctl_list_slots(void __user *argp)
{
	struct aegean_ctl_list_slots req;
	struct aegean_ctl_slot_info *kbuf;
	u32 cap, written;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;

	cap = min_t(u32, req.max_slots, AEGEAN_CTL_MAX_SLOTS_REQ);
	if (cap == 0 || !req.slots_ptr) {
		req.count = aegean_slot_count();
		if (copy_to_user(argp, &req, sizeof(req)))
			return -EFAULT;
		return 0;
	}

	kbuf = kvcalloc(cap, sizeof(*kbuf), GFP_KERNEL);
	if (!kbuf)
		return -ENOMEM;

	written = aegean_slot_snapshot(kbuf, cap);
	if (written > 0 &&
	    copy_to_user((void __user *)(uintptr_t)req.slots_ptr,
			 kbuf, written * sizeof(*kbuf))) {
		kvfree(kbuf);
		return -EFAULT;
	}
	kvfree(kbuf);

	req.count = written;
	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long ctl_ioctl_detach_slot(void __user *argp)
{
	struct aegean_ctl_slot_target req;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.slot_name[AEGEAN_NAME_MAX - 1] = '\0';
	req.entry_name[AEGEAN_NAME_MAX - 1] = '\0';

	return aegean_slot_detach_by_name(req.slot_name, req.entry_name);
}

static long ctl_ioctl_bind_link(void __user *argp)
{
	struct aegean_ctl_slot_target req;
	struct aegean_fd_link *lnk;
	int err, fd;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.slot_name[AEGEAN_NAME_MAX - 1] = '\0';
	req.entry_name[AEGEAN_NAME_MAX - 1] = '\0';

	err = aegean_slot_verify_entry(req.slot_name, req.entry_name);
	if (err)
		return err;

	lnk = kzalloc(sizeof(*lnk), GFP_KERNEL);
	if (!lnk)
		return -ENOMEM;

	strscpy(lnk->slot_name, req.slot_name, sizeof(lnk->slot_name));
	strscpy(lnk->entry_name,
		req.entry_name[0] ? req.entry_name : req.slot_name,
		sizeof(lnk->entry_name));

	fd = anon_inode_getfd("[aegean-link]", &aegean_link_fops, lnk,
			      O_CLOEXEC);
	if (fd < 0) {
		kfree(lnk);
		return fd;
	}

	atomic_inc(&stat_active_links);
	req.fd = fd;
	if (copy_to_user(argp, &req, sizeof(req))) {
		/* FD is already installed; userspace exit/close will clean up. */
		return -EFAULT;
	}
	return 0;
}

static long ctl_ioctl_open_mem(void __user *argp)
{
	struct aegean_ctl_open_mem req;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_NAME_MAX - 1] = '\0';

	err = aegean_mem_open_fd(req.name, &req);
	if (err)
		return err;

	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long ctl_ioctl_open_rb(void __user *argp)
{
	struct aegean_ctl_open_rb req;
	int err;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_NAME_MAX - 1] = '\0';

	err = aegean_rb_open_fd(req.name, &req);
	if (err)
		return err;

	if (copy_to_user(argp, &req, sizeof(req)))
		return -EFAULT;
	return 0;
}

static long ctl_ioctl_call(void __user *argp)
{
	struct aegean_ctl_call req;
	struct aegean_ctl_handle *h;
	void *in_buf = NULL, *out_buf = NULL;
	size_t out_len = 0;
	int retval;

	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	req.name[AEGEAN_NAME_MAX - 1] = '\0';

	if (req.in_len > AEGEAN_CTL_MAX_CALL_BUF ||
	    req.out_len > AEGEAN_CTL_MAX_CALL_BUF)
		return -EINVAL;

	h = aegean_ctl_get_by_name(req.name);
	if (!h)
		return -ENOENT;

	if (req.in_len > 0) {
		if (!req.in_ptr) {
			retval = -EINVAL;
			goto out_put;
		}
		in_buf = kvmalloc(req.in_len, GFP_KERNEL);
		if (!in_buf) {
			retval = -ENOMEM;
			goto out_put;
		}
		if (copy_from_user(in_buf,
				   (const void __user *)(uintptr_t)req.in_ptr,
				   req.in_len)) {
			retval = -EFAULT;
			goto out_free;
		}
	}

	if (req.out_len > 0) {
		if (!req.out_ptr) {
			retval = -EINVAL;
			goto out_free;
		}
		out_buf = kvzalloc(req.out_len, GFP_KERNEL);
		if (!out_buf) {
			retval = -ENOMEM;
			goto out_free;
		}
		out_len = req.out_len;
	}

	atomic64_inc(&h->calls);
	retval = h->fn(in_buf, req.in_len, out_buf, &out_len, h->priv);
	if (out_len > req.out_len)
		out_len = req.out_len;

	if (out_buf && out_len > 0 &&
	    copy_to_user((void __user *)(uintptr_t)req.out_ptr,
			 out_buf, out_len)) {
		retval = -EFAULT;
		goto out_free;
	}

	req.out_len = (u32)out_len;
	req.retval  = retval;
	if (copy_to_user(argp, &req, sizeof(req))) {
		retval = -EFAULT;
		goto out_free;
	}
	retval = 0;

out_free:
	kvfree(out_buf);
	kvfree(in_buf);
out_put:
	percpu_ref_put(&h->ref);
	return retval;
}

static long aegean_ctl_ioctl(struct file *file, unsigned int cmd,
			     unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case AEGEAN_CTL_GET_INFO:
		return ctl_ioctl_get_info(argp);
	case AEGEAN_CTL_LIST_SLOTS:
		return ctl_ioctl_list_slots(argp);
	case AEGEAN_CTL_DETACH_SLOT:
		return ctl_ioctl_detach_slot(argp);
	case AEGEAN_CTL_BIND_LINK:
		return ctl_ioctl_bind_link(argp);
	case AEGEAN_CTL_OPEN_MEM:
		return ctl_ioctl_open_mem(argp);
	case AEGEAN_CTL_OPEN_RINGBUF:
		return ctl_ioctl_open_rb(argp);
	case AEGEAN_CTL_CALL:
		return ctl_ioctl_call(argp);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations aegean_ctl_fops = {
	.owner          = THIS_MODULE,
	.unlocked_ioctl = aegean_ctl_ioctl,
	.llseek         = noop_llseek,
};

static struct miscdevice aegean_ctl_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name  = "aegean_ctl",
	.fops  = &aegean_ctl_fops,
	.mode  = 0600,
};

void aegean_ctl_dump(struct seq_file *m)
{
	struct aegean_ctl_handle *h;

	seq_puts(m, "[Control Plane (/dev/aegean_ctl)]\n");
	seq_printf(m, "  active_fd_links=%d\n", atomic_read(&stat_active_links));
	mutex_lock(&ctl_mutex);
	if (list_empty(&ctl_list)) {
		seq_puts(m, "  handlers=(none)\n");
	} else {
		list_for_each_entry(h, &ctl_list, list) {
			seq_printf(m, "  handler %-20s calls=%lld\n",
				   h->name, atomic64_read(&h->calls));
		}
	}
	mutex_unlock(&ctl_mutex);
}

int aegean_ctl_init(void)
{
	int err = misc_register(&aegean_ctl_misc);

	if (err)
		pr_err("misc_register(/dev/aegean_ctl) failed: %d\n", err);
	return err;
}

void aegean_ctl_exit(void)
{
	misc_deregister(&aegean_ctl_misc);
	mutex_lock(&ctl_mutex);
	WARN_ON(!list_empty(&ctl_list));
	mutex_unlock(&ctl_mutex);
	rcu_barrier();
}
