// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/anon_inodes.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "internal.h"

struct aegean_mem_region {
	struct list_head list;
	char             name[AEGEAN_NAME_MAX];
	void            *addr;
	size_t           size;		/* Logical requested size */
	size_t           map_size;	/* PAGE_ALIGN(size) for mmap */
	u32              layout_ver;
	u32              refcnt;	/* Kernel + userspace FD references */
};

static DEFINE_MUTEX(mem_mutex);
static LIST_HEAD(mem_list);

static int aegean_mem_fd_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct aegean_mem_region *r = file->private_data;
	size_t len = vma->vm_end - vma->vm_start;

	if (!r || !r->addr)
		return -ENODEV;
	if (vma->vm_pgoff != 0 || len == 0 || len > r->map_size)
		return -EINVAL;

	return remap_vmalloc_range(vma, r->addr, 0);
}

static int aegean_mem_fd_release(struct inode *inode, struct file *file)
{
	struct aegean_mem_region *r = file->private_data;

	if (r) {
		mutex_lock(&mem_mutex);
		if (r->refcnt > 0)
			r->refcnt--;
		mutex_unlock(&mem_mutex);
	}
	return 0;
}

static const struct file_operations aegean_mem_fops = {
	.owner   = THIS_MODULE,
	.mmap    = aegean_mem_fd_mmap,
	.release = aegean_mem_fd_release,
	.llseek  = noop_llseek,
};

int aegean_mem_open_fd(const char *name, struct aegean_ctl_open_mem *out)
{
	struct aegean_mem_region *r, *found = NULL;
	int fd;

	if (!name || !name[0] || !out)
		return -EINVAL;

	mutex_lock(&mem_mutex);
	list_for_each_entry(r, &mem_list, list) {
		if (strcmp(r->name, name) == 0) {
			found = r;
			r->refcnt++;
			break;
		}
	}
	if (!found) {
		mutex_unlock(&mem_mutex);
		return -ENOENT;
	}

	out->layout_ver = found->layout_ver;
	out->size       = found->size;
	out->map_size   = found->map_size;
	mutex_unlock(&mem_mutex);

	fd = anon_inode_getfd("[aegean-mem]", &aegean_mem_fops, found,
			      O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		mutex_lock(&mem_mutex);
		if (found->refcnt > 0)
			found->refcnt--;
		mutex_unlock(&mem_mutex);
		return fd;
	}

	out->fd = fd;
	return 0;
}

void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
			 bool *reused)
{
	struct aegean_mem_region *r;
	size_t map_size;
	void *addr;

	if (reused)
		*reused = false;

	if (!name || !name[0] || size == 0)
		return NULL;
	if (strnlen(name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return NULL;

	map_size = PAGE_ALIGN(size);
	if (map_size < size)
		return NULL;

	mutex_lock(&mem_mutex);

	list_for_each_entry(r, &mem_list, list) {
		if (strcmp(r->name, name) != 0)
			continue;

		if (r->size == size && r->layout_ver == layout_ver) {
			r->refcnt++;
			if (reused)
				*reused = true;
			addr = r->addr;
			mutex_unlock(&mem_mutex);
			return addr;
		}

		if (r->refcnt > 0) {
			pr_warn("mem '%s' layout/size mismatch while refcnt=%u\n",
				name, r->refcnt);
			mutex_unlock(&mem_mutex);
			return NULL;
		}

		addr = vmalloc_user(map_size);
		if (!addr) {
			mutex_unlock(&mem_mutex);
			return NULL;
		}

		vfree(r->addr);
		r->addr = addr;
		r->size = size;
		r->map_size = map_size;
		r->layout_ver = layout_ver;
		r->refcnt = 1;
		pr_info("mem '%s' reallocated (size=%zu, map_size=%zu, ver=%u)\n",
			name, size, map_size, layout_ver);
		mutex_unlock(&mem_mutex);
		return addr;
	}

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) {
		mutex_unlock(&mem_mutex);
		return NULL;
	}

	addr = vmalloc_user(map_size);
	if (!addr) {
		kfree(r);
		mutex_unlock(&mem_mutex);
		return NULL;
	}

	strscpy(r->name, name, sizeof(r->name));
	r->addr = addr;
	r->size = size;
	r->map_size = map_size;
	r->layout_ver = layout_ver;
	r->refcnt = 1;
	list_add_tail(&r->list, &mem_list);

	pr_info("mem '%s' allocated (size=%zu, map_size=%zu, ver=%u)\n",
		name, size, map_size, layout_ver);
	mutex_unlock(&mem_mutex);
	return addr;
}
EXPORT_SYMBOL_GPL(aegean_mem_acquire);

void aegean_mem_put(void *addr)
{
	struct aegean_mem_region *r;

	if (!addr)
		return;

	mutex_lock(&mem_mutex);
	list_for_each_entry(r, &mem_list, list) {
		if (r->addr == addr) {
			if (r->refcnt > 0)
				r->refcnt--;
			else
				pr_warn("mem '%s' put with refcnt=0\n", r->name);
			break;
		}
	}
	mutex_unlock(&mem_mutex);
}
EXPORT_SYMBOL_GPL(aegean_mem_put);

int aegean_mem_destroy(const char *name)
{
	struct aegean_mem_region *r, *tmp;

	if (!name || !name[0])
		return -EINVAL;

	mutex_lock(&mem_mutex);
	list_for_each_entry_safe(r, tmp, &mem_list, list) {
		if (strcmp(r->name, name) != 0)
			continue;

		if (r->refcnt > 0) {
			mutex_unlock(&mem_mutex);
			return -EBUSY;
		}

		list_del(&r->list);
		vfree(r->addr);
		pr_info("mem '%s' destroyed\n", r->name);
		kfree(r);
		mutex_unlock(&mem_mutex);
		return 0;
	}
	mutex_unlock(&mem_mutex);
	return -ENOENT;
}
EXPORT_SYMBOL_GPL(aegean_mem_destroy);

u32 aegean_mem_count(void)
{
	struct aegean_mem_region *r;
	u32 n = 0;

	mutex_lock(&mem_mutex);
	list_for_each_entry(r, &mem_list, list)
		n++;
	mutex_unlock(&mem_mutex);
	return n;
}

void aegean_mem_dump(struct seq_file *m)
{
	struct aegean_mem_region *r;

	mutex_lock(&mem_mutex);
	seq_puts(m, "[Persistent Memory Regions]\n");
	if (list_empty(&mem_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(r, &mem_list, list) {
			seq_printf(m, "  %-24s size=%-10zu map=%-10zu ver=%-4u refs=%u\n",
				   r->name, r->size, r->map_size,
				   r->layout_ver, r->refcnt);
		}
	}
	mutex_unlock(&mem_mutex);
}

int aegean_mem_init(void)
{
	return 0;
}

void aegean_mem_exit(void)
{
	struct aegean_mem_region *r, *tmp;

	mutex_lock(&mem_mutex);
	list_for_each_entry_safe(r, tmp, &mem_list, list) {
		list_del(&r->list);
		vfree(r->addr);
		kfree(r);
	}
	mutex_unlock(&mem_mutex);
}
