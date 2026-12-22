// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/anon_inodes.h>
#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#include <linux/wait.h>

#include "internal.h"

#define AEGEAN_RB_MAX_DATA_SIZE		(64U << 20)
#define AEGEAN_VALID_SUBMIT_FLAGS \
	(AEGEAN_RB_F_FORCE_WAKEUP | AEGEAN_RB_F_NO_WAKEUP)

struct aegean_ringbuf {
	struct list_head      list;
	refcount_t            refcnt;
	char                  name[AEGEAN_NAME_MAX];
	u32                   direction;
	u32                   data_size;
	u32                   mask;
	size_t                map_size;
	void                 *mem;		/* vmalloc_user(PAGE_SIZE + data_size) */
	struct aegean_rb_hdr *hdr;
	u8                   *data;
	spinlock_t            prod_lock;
	spinlock_t            cons_lock;
	wait_queue_head_t     wq;
	bool                  dead;
	atomic64_t            submits;
	atomic64_t            consumes;
};

static DEFINE_MUTEX(rb_mutex);
static LIST_HEAD(rb_list);

static void aegean_rb_put(struct aegean_ringbuf *rb)
{
	if (refcount_dec_and_test(&rb->refcnt)) {
		vfree(rb->mem);
		kfree(rb);
	}
}

static int aegean_rb_fd_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct aegean_ringbuf *rb = file->private_data;
	size_t len = vma->vm_end - vma->vm_start;

	if (!rb || !rb->mem)
		return -ENODEV;
	if (vma->vm_pgoff != 0 || len == 0 || len > rb->map_size)
		return -EINVAL;

	return remap_vmalloc_range(vma, rb->mem, 0);
}

static __poll_t aegean_rb_fd_poll(struct file *file,
				  struct poll_table_struct *wait)
{
	struct aegean_ringbuf *rb = file->private_data;
	__poll_t mask = 0;
	u64 prod, cons;

	if (!rb)
		return EPOLLERR;

	poll_wait(file, &rb->wq, wait);

	prod = smp_load_acquire(&rb->hdr->prod_pos);
	cons = smp_load_acquire(&rb->hdr->cons_pos);

	if (rb->direction == AEGEAN_RB_K2U) {
		if (prod != cons)
			mask |= EPOLLIN | EPOLLRDNORM;
	} else {
		if ((prod - cons) < rb->data_size)
			mask |= EPOLLOUT | EPOLLWRNORM;
	}

	if (READ_ONCE(rb->dead))
		mask |= EPOLLHUP;

	return mask;
}

static long aegean_rb_fd_ioctl(struct file *file, unsigned int cmd,
			       unsigned long arg)
{
	struct aegean_ringbuf *rb = file->private_data;

	if (!rb)
		return -ENODEV;

	switch (cmd) {
	case AEGEAN_RB_NOTIFY:
		wake_up_interruptible_poll(&rb->wq, EPOLLIN | EPOLLOUT);
		return 0;
	default:
		return -ENOTTY;
	}
}

static int aegean_rb_fd_release(struct inode *inode, struct file *file)
{
	struct aegean_ringbuf *rb = file->private_data;

	if (rb)
		aegean_rb_put(rb);
	return 0;
}

static const struct file_operations aegean_rb_fops = {
	.owner          = THIS_MODULE,
	.mmap           = aegean_rb_fd_mmap,
	.poll           = aegean_rb_fd_poll,
	.unlocked_ioctl = aegean_rb_fd_ioctl,
	.release        = aegean_rb_fd_release,
	.llseek         = noop_llseek,
};

int aegean_rb_open_fd(const char *name, struct aegean_ctl_open_rb *out)
{
	struct aegean_ringbuf *rb, *found = NULL;
	int fd;

	if (!name || !name[0] || !out)
		return -EINVAL;

	mutex_lock(&rb_mutex);
	list_for_each_entry(rb, &rb_list, list) {
		if (strcmp(rb->name, name) == 0) {
			if (refcount_inc_not_zero(&rb->refcnt))
				found = rb;
			break;
		}
	}
	mutex_unlock(&rb_mutex);

	if (!found)
		return -ENOENT;

	fd = anon_inode_getfd("[aegean-ringbuf]", &aegean_rb_fops, found,
			      O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		aegean_rb_put(found);
		return fd;
	}

	out->fd        = fd;
	out->direction = found->direction;
	out->data_size = found->data_size;
	out->map_size  = found->map_size;
	return 0;
}

struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
					u32 direction)
{
	struct aegean_ringbuf *rb, *iter;
	size_t map_size;

	if (!name || !name[0])
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	if (direction != AEGEAN_RB_K2U && direction != AEGEAN_RB_U2K)
		return ERR_PTR(-EINVAL);
	if (data_size < PAGE_SIZE || data_size > AEGEAN_RB_MAX_DATA_SIZE ||
	    !is_power_of_2(data_size))
		return ERR_PTR(-EINVAL);

	map_size = PAGE_SIZE + (size_t)data_size;

	rb = kzalloc(sizeof(*rb), GFP_KERNEL);
	if (!rb)
		return ERR_PTR(-ENOMEM);

	rb->mem = vmalloc_user(map_size);
	if (!rb->mem) {
		kfree(rb);
		return ERR_PTR(-ENOMEM);
	}

	refcount_set(&rb->refcnt, 1);
	strscpy(rb->name, name, sizeof(rb->name));
	rb->direction = direction;
	rb->data_size = data_size;
	rb->mask      = data_size - 1;
	rb->map_size  = map_size;
	rb->hdr       = rb->mem;
	rb->data      = (u8 *)rb->mem + PAGE_SIZE;
	spin_lock_init(&rb->prod_lock);
	spin_lock_init(&rb->cons_lock);
	init_waitqueue_head(&rb->wq);

	rb->hdr->magic     = AEGEAN_RB_MAGIC;
	rb->hdr->version   = AEGEAN_RB_VERSION;
	rb->hdr->data_size = data_size;
	rb->hdr->mask      = data_size - 1;
	rb->hdr->direction = direction;

	mutex_lock(&rb_mutex);
	list_for_each_entry(iter, &rb_list, list) {
		if (strcmp(iter->name, name) == 0) {
			mutex_unlock(&rb_mutex);
			vfree(rb->mem);
			kfree(rb);
			return ERR_PTR(-EEXIST);
		}
	}
	list_add_tail(&rb->list, &rb_list);
	mutex_unlock(&rb_mutex);

	pr_info("ringbuf '%s' created (dir=%s, data_size=%u)\n",
		rb->name, direction == AEGEAN_RB_K2U ? "K2U" : "U2K",
		data_size);
	return rb;
}
EXPORT_SYMBOL_GPL(aegean_rb_create);

int aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
		     u32 flags)
{
	struct aegean_rb_hdr *hdr;
	struct aegean_rb_rec_hdr *rh;
	unsigned long irqflags;
	u64 prod, cons, used;
	u32 off, rem, rec_size;
	bool was_empty;

	if (unlikely(IS_ERR_OR_NULL(rb) || !data || len == 0))
		return -EINVAL;
	if (unlikely(rb->direction != AEGEAN_RB_K2U))
		return -EINVAL;
	if (unlikely(flags & ~AEGEAN_VALID_SUBMIT_FLAGS))
		return -EINVAL;

	if (len > rb->data_size - sizeof(*rh))
		return -EMSGSIZE;
	rec_size = ALIGN(sizeof(*rh) + len, 8);
	if (rec_size > rb->data_size)
		return -EMSGSIZE;

	hdr = rb->hdr;

	spin_lock_irqsave(&rb->prod_lock, irqflags);
	prod = hdr->prod_pos;
	cons = smp_load_acquire(&hdr->cons_pos);
	used = prod - cons;
	was_empty = (used == 0);

	off = (u32)(prod & rb->mask);
	rem = rb->data_size - off;

	if (rem < rec_size) {
		u64 need = (u64)rem + rec_size;

		if (used + need > rb->data_size) {
			hdr->drops++;
			spin_unlock_irqrestore(&rb->prod_lock, irqflags);
			return -ENOSPC;
		}
		rh = (struct aegean_rb_rec_hdr *)(rb->data + off);
		rh->len   = rem - sizeof(*rh);
		rh->flags = AEGEAN_RB_REC_PAD;
		prod += rem;
		off = 0;
	} else {
		if (used + rec_size > rb->data_size) {
			hdr->drops++;
			spin_unlock_irqrestore(&rb->prod_lock, irqflags);
			return -ENOSPC;
		}
	}

	rh = (struct aegean_rb_rec_hdr *)(rb->data + off);
	rh->len   = len;
	rh->flags = 0;
	memcpy(rh + 1, data, len);

	smp_store_release(&hdr->prod_pos, prod + rec_size);
	spin_unlock_irqrestore(&rb->prod_lock, irqflags);

	atomic64_inc(&rb->submits);

	if (!(flags & AEGEAN_RB_F_NO_WAKEUP) &&
	    (was_empty || (flags & AEGEAN_RB_F_FORCE_WAKEUP)))
		wake_up_interruptible_poll(&rb->wq, EPOLLIN | EPOLLRDNORM);

	return 0;
}
EXPORT_SYMBOL_GPL(aegean_rb_submit);

int aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
		      void *ctx, u32 max_records)
{
	struct aegean_rb_hdr *hdr;
	unsigned long irqflags;
	u64 cons, prod;
	int count = 0;

	if (unlikely(IS_ERR_OR_NULL(rb) || !fn))
		return -EINVAL;
	if (unlikely(rb->direction != AEGEAN_RB_U2K))
		return -EINVAL;

	hdr = rb->hdr;

	spin_lock_irqsave(&rb->cons_lock, irqflags);
	cons = hdr->cons_pos;
	prod = smp_load_acquire(&hdr->prod_pos);

	/* Guard against corrupted or out-of-range userspace producer cursor */
	if (unlikely(prod < cons || (prod - cons) > rb->data_size)) {
		spin_unlock_irqrestore(&rb->cons_lock, irqflags);
		return -EPROTO;
	}

	while (cons < prod && (max_records == 0 || (u32)count < max_records)) {
		u32 off = (u32)(cons & rb->mask);
		u32 rem = rb->data_size - off;
		struct aegean_rb_rec_hdr *rh;
		u32 rec_len, rec_flags, rec_size;

		if (unlikely(rem < sizeof(*rh)))
			break;

		rh = (struct aegean_rb_rec_hdr *)(rb->data + off);
		rec_len   = READ_ONCE(rh->len);
		rec_flags = READ_ONCE(rh->flags);
		if (unlikely(rec_len > rb->data_size - sizeof(*rh)))
			break;

		rec_size = ALIGN(sizeof(*rh) + rec_len, 8);
		if (unlikely(rec_size > rem || cons + rec_size > prod))
			break;

		if (!(rec_flags & AEGEAN_RB_REC_PAD)) {
			fn(rh + 1, rec_len, ctx);
			count++;
		}
		cons += rec_size;
	}

	smp_store_release(&hdr->cons_pos, cons);
	spin_unlock_irqrestore(&rb->cons_lock, irqflags);

	if (count > 0) {
		atomic64_add(count, &rb->consumes);
		wake_up_interruptible_poll(&rb->wq, EPOLLOUT | EPOLLWRNORM);
	}
	return count;
}
EXPORT_SYMBOL_GPL(aegean_rb_consume);

void aegean_rb_destroy(struct aegean_ringbuf *rb)
{
	if (IS_ERR_OR_NULL(rb))
		return;

	mutex_lock(&rb_mutex);
	list_del_init(&rb->list);
	WRITE_ONCE(rb->dead, true);
	mutex_unlock(&rb_mutex);

	wake_up_interruptible_poll(&rb->wq, EPOLLIN | EPOLLOUT | EPOLLHUP);
	pr_info("ringbuf '%s' destroyed\n", rb->name);
	aegean_rb_put(rb);
}
EXPORT_SYMBOL_GPL(aegean_rb_destroy);

u32 aegean_rb_count(void)
{
	struct aegean_ringbuf *rb;
	u32 n = 0;

	mutex_lock(&rb_mutex);
	list_for_each_entry(rb, &rb_list, list)
		n++;
	mutex_unlock(&rb_mutex);
	return n;
}

void aegean_rb_dump(struct seq_file *m)
{
	struct aegean_ringbuf *rb;

	mutex_lock(&rb_mutex);
	seq_puts(m, "[Zero-Copy RingBufs]\n");
	if (list_empty(&rb_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(rb, &rb_list, list) {
			u64 prod = READ_ONCE(rb->hdr->prod_pos);
			u64 cons = READ_ONCE(rb->hdr->cons_pos);

			seq_printf(m,
				   "  %-24s dir=%-3s size=%-8u pending=%-8llu submits=%-8lld consumes=%-8lld drops=%llu\n",
				   rb->name,
				   rb->direction == AEGEAN_RB_K2U ? "K2U" : "U2K",
				   rb->data_size,
				   prod >= cons ? (prod - cons) : 0ULL,
				   atomic64_read(&rb->submits),
				   atomic64_read(&rb->consumes),
				   READ_ONCE(rb->hdr->drops));
		}
	}
	mutex_unlock(&rb_mutex);
}

int aegean_rb_init(void)
{
	return 0;
}

void aegean_rb_exit(void)
{
	mutex_lock(&rb_mutex);
	WARN_ON(!list_empty(&rb_list));
	mutex_unlock(&rb_mutex);
}
