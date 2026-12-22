// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/irqflags.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/vmalloc.h>

#include "internal.h"

#define AEGEAN_SLAB_DEFAULT_PCPU	32U
#define AEGEAN_SLAB_MAX_PCPU		256U

struct aegean_slab_node {
	struct aegean_slab_node *next;
};

struct aegean_slab_pcpu {
	struct aegean_slab_node *head;
	u32                      count;
};

struct aegean_slab {
	struct list_head             list;
	char                         name[AEGEAN_NAME_MAX];
	size_t                       obj_size;
	size_t                       stride;
	u32                          max_objs;
	u32                          pcpu_cap;
	u32                          batch;
	u8                          *pool;
	size_t                       pool_bytes;
	spinlock_t                   lock;
	struct aegean_slab_node     *central_head;
	u32                          central_count;
	struct aegean_slab_pcpu __percpu *pcpu;
	atomic64_t                   in_use;
	atomic64_t                   allocs;
	atomic64_t                   fails;
};

static DEFINE_MUTEX(slab_mutex);
static LIST_HEAD(slab_list);

struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
				       u32 max_objs, u32 pcpu_cache)
{
	struct aegean_slab *s;
	size_t stride, pool_bytes;
	u32 i;

	if (!name || !name[0] || obj_size == 0 || max_objs == 0)
		return ERR_PTR(-EINVAL);
	if (strnlen(name, AEGEAN_NAME_MAX) >= AEGEAN_NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);

	stride = max_t(size_t, sizeof(struct aegean_slab_node),
		       ALIGN(obj_size, sizeof(void *)));
	if (stride > (SIZE_MAX / max_objs))
		return ERR_PTR(-ENOMEM);
	pool_bytes = stride * max_objs;

	if (pcpu_cache == 0)
		pcpu_cache = AEGEAN_SLAB_DEFAULT_PCPU;
	if (pcpu_cache > AEGEAN_SLAB_MAX_PCPU)
		pcpu_cache = AEGEAN_SLAB_MAX_PCPU;
	if (pcpu_cache > max_objs)
		pcpu_cache = max_objs;

	s = kzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return ERR_PTR(-ENOMEM);

	s->pcpu = alloc_percpu(struct aegean_slab_pcpu);
	if (!s->pcpu) {
		kfree(s);
		return ERR_PTR(-ENOMEM);
	}

	s->pool = vzalloc(pool_bytes);
	if (!s->pool) {
		free_percpu(s->pcpu);
		kfree(s);
		return ERR_PTR(-ENOMEM);
	}

	strscpy(s->name, name, sizeof(s->name));
	s->obj_size   = obj_size;
	s->stride     = stride;
	s->max_objs   = max_objs;
	s->pcpu_cap   = pcpu_cache;
	s->batch      = max_t(u32, 1, pcpu_cache / 2);
	s->pool_bytes = pool_bytes;
	spin_lock_init(&s->lock);

	/* Link all slots onto the central freelist */
	s->central_head = NULL;
	for (i = 0; i < max_objs; i++) {
		struct aegean_slab_node *n =
			(struct aegean_slab_node *)(s->pool + (size_t)i * stride);
		n->next = s->central_head;
		s->central_head = n;
	}
	s->central_count = max_objs;

	mutex_lock(&slab_mutex);
	list_add_tail(&s->list, &slab_list);
	mutex_unlock(&slab_mutex);

	pr_info("slab '%s' created (obj=%zu stride=%zu max=%u pcpu=%u)\n",
		s->name, s->obj_size, s->stride, s->max_objs, s->pcpu_cap);
	return s;
}
EXPORT_SYMBOL_GPL(aegean_slab_create);

void *aegean_slab_alloc(struct aegean_slab *s)
{
	struct aegean_slab_pcpu *pc;
	struct aegean_slab_node *node = NULL;
	unsigned long flags;

	if (unlikely(IS_ERR_OR_NULL(s)))
		return NULL;

	local_irq_save(flags);
	pc = this_cpu_ptr(s->pcpu);
	if (likely(pc->head)) {
		node = pc->head;
		pc->head = node->next;
		pc->count--;
		local_irq_restore(flags);
		atomic64_inc(&s->in_use);
		atomic64_inc(&s->allocs);
		return node;
	}

	/* Slow path: refill per-CPU cache from central list */
	spin_lock(&s->lock);
	if (s->central_head) {
		u32 take = min(s->batch, s->central_count);
		u32 i;

		node = s->central_head;
		s->central_head = node->next;
		s->central_count--;
		take--;

		for (i = 0; i < take && s->central_head; i++) {
			struct aegean_slab_node *extra = s->central_head;

			s->central_head = extra->next;
			s->central_count--;
			extra->next = pc->head;
			pc->head = extra;
			pc->count++;
		}
	}
	spin_unlock(&s->lock);
	local_irq_restore(flags);

	if (likely(node)) {
		atomic64_inc(&s->in_use);
		atomic64_inc(&s->allocs);
		return node;
	}

	atomic64_inc(&s->fails);
	return NULL;
}
EXPORT_SYMBOL_GPL(aegean_slab_alloc);

void aegean_slab_free(struct aegean_slab *s, void *obj)
{
	struct aegean_slab_pcpu *pc;
	struct aegean_slab_node *node = obj;
	unsigned long flags;
	uintptr_t off;

	if (unlikely(IS_ERR_OR_NULL(s) || !obj))
		return;

	if (unlikely((u8 *)obj < s->pool ||
		     (u8 *)obj >= s->pool + s->pool_bytes)) {
		WARN_ONCE(1, "aegean: slab '%s' free out-of-range ptr %px\n",
			  s->name, obj);
		return;
	}
	off = (uintptr_t)((u8 *)obj - s->pool);
	if (unlikely(off % s->stride != 0)) {
		WARN_ONCE(1, "aegean: slab '%s' free misaligned ptr %px\n",
			  s->name, obj);
		return;
	}

	local_irq_save(flags);
	pc = this_cpu_ptr(s->pcpu);
	node->next = pc->head;
	pc->head = node;
	pc->count++;

	if (unlikely(pc->count > s->pcpu_cap)) {
		u32 give = s->batch;
		u32 i;

		spin_lock(&s->lock);
		for (i = 0; i < give && pc->head; i++) {
			struct aegean_slab_node *n = pc->head;

			pc->head = n->next;
			pc->count--;
			n->next = s->central_head;
			s->central_head = n;
			s->central_count++;
		}
		spin_unlock(&s->lock);
	}
	local_irq_restore(flags);

	atomic64_dec(&s->in_use);
}
EXPORT_SYMBOL_GPL(aegean_slab_free);

void aegean_slab_destroy(struct aegean_slab *s)
{
	s64 leaked;

	if (IS_ERR_OR_NULL(s))
		return;

	mutex_lock(&slab_mutex);
	list_del_init(&s->list);
	mutex_unlock(&slab_mutex);

	leaked = atomic64_read(&s->in_use);
	if (leaked != 0)
		pr_warn("slab '%s' destroyed with %lld objects still in use\n",
			s->name, leaked);

	vfree(s->pool);
	free_percpu(s->pcpu);
	pr_info("slab '%s' destroyed\n", s->name);
	kfree(s);
}
EXPORT_SYMBOL_GPL(aegean_slab_destroy);

u32 aegean_slab_count(void)
{
	struct aegean_slab *s;
	u32 n = 0;

	mutex_lock(&slab_mutex);
	list_for_each_entry(s, &slab_list, list)
		n++;
	mutex_unlock(&slab_mutex);
	return n;
}

void aegean_slab_dump(struct seq_file *m)
{
	struct aegean_slab *s;

	mutex_lock(&slab_mutex);
	seq_puts(m, "[Per-CPU Slabs]\n");
	if (list_empty(&slab_list)) {
		seq_puts(m, "  (none)\n");
	} else {
		list_for_each_entry(s, &slab_list, list) {
			seq_printf(m,
				   "  %-24s obj=%-6zu max=%-8u in_use=%-8lld allocs=%-10lld fails=%lld\n",
				   s->name, s->obj_size, s->max_objs,
				   atomic64_read(&s->in_use),
				   atomic64_read(&s->allocs),
				   atomic64_read(&s->fails));
		}
	}
	mutex_unlock(&slab_mutex);
}

int aegean_slab_init(void)
{
	return 0;
}

void aegean_slab_exit(void)
{
	mutex_lock(&slab_mutex);
	WARN_ON(!list_empty(&slab_list));
	mutex_unlock(&slab_mutex);
}
