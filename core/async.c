// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/hrtimer.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include "internal.h"

#define AEGEAN_VALID_TIMER_FLAGS	(AEGEAN_TIMER_F_SLEEPABLE)
#define AEGEAN_VALID_WQ_FLAGS		(AEGEAN_WQ_F_HIGHPRI)

struct aegean_timer {
	struct hrtimer           hrt;
	struct work_struct       work;
	struct list_head         owner_node;
	struct aegean_active_cb *owner_cb;
	refcount_t               refcnt;
	spinlock_t               lock;
	bool                     armed;
	bool                     stopping;
	u64                      interval_ns;
	u32                      flags;
	aegean_timer_fn          fn;
	void                    *priv;
	atomic64_t               fires;
};

struct aegean_work {
	struct work_struct       work;
	struct list_head         owner_node;
	struct aegean_active_cb *owner_cb;
	refcount_t               refcnt;
	spinlock_t               lock;
	bool                     stopping;
	u32                      flags;
	aegean_work_fn           fn;
	void                    *priv;
	atomic64_t               runs;
};

/* Protects owner_cb->timers / owner_cb->works attachment & detachment only. */
static DEFINE_SPINLOCK(async_owner_lock);

static struct workqueue_struct *aegean_async_wq;
static struct workqueue_struct *aegean_async_hi_wq;

static atomic64_t stat_timers_active = ATOMIC64_INIT(0);
static atomic64_t stat_timers_fires  = ATOMIC64_INIT(0);
static atomic64_t stat_works_active  = ATOMIC64_INIT(0);
static atomic64_t stat_works_runs    = ATOMIC64_INIT(0);

/* ==================== Managed timers ==================== */

static inline void aegean_timer_put(struct aegean_timer *t)
{
	if (refcount_dec_and_test(&t->refcnt)) {
		atomic64_dec(&stat_timers_active);
		kfree(t);
	}
}

static void aegean_timer_work_fn(struct work_struct *work)
{
	struct aegean_timer *t = container_of(work, struct aegean_timer, work);
	enum aegean_timer_act act;
	unsigned long flags;

	if (READ_ONCE(t->stopping) || !READ_ONCE(t->armed))
		return;

	atomic64_inc(&t->fires);
	atomic64_inc(&stat_timers_fires);
	act = t->fn(t, t->priv);

	if (act == AEGEAN_TIMER_RESTART) {
		spin_lock_irqsave(&t->lock, flags);
		if (!t->stopping && t->armed && t->interval_ns > 0)
			hrtimer_start(&t->hrt, ns_to_ktime(t->interval_ns),
				      HRTIMER_MODE_REL_SOFT);
		spin_unlock_irqrestore(&t->lock, flags);
	}
}

static enum hrtimer_restart aegean_hrt_cb(struct hrtimer *hrt)
{
	struct aegean_timer *t = container_of(hrt, struct aegean_timer, hrt);
	enum aegean_timer_act act;
	unsigned long flags;

	if (READ_ONCE(t->stopping) || !READ_ONCE(t->armed))
		return HRTIMER_NORESTART;

	if (t->flags & AEGEAN_TIMER_F_SLEEPABLE) {
		spin_lock_irqsave(&t->lock, flags);
		if (!t->stopping && t->armed && aegean_async_wq)
			queue_work(aegean_async_wq, &t->work);
		spin_unlock_irqrestore(&t->lock, flags);
		return HRTIMER_NORESTART;
	}

	atomic64_inc(&t->fires);
	atomic64_inc(&stat_timers_fires);
	act = t->fn(t, t->priv);

	if (act == AEGEAN_TIMER_RESTART) {
		u64 iv;
		bool restart;

		spin_lock_irqsave(&t->lock, flags);
		iv = t->interval_ns;
		restart = (!t->stopping && t->armed && iv > 0);
		spin_unlock_irqrestore(&t->lock, flags);

		if (restart) {
			hrtimer_forward_now(&t->hrt, ns_to_ktime(iv));
			return HRTIMER_RESTART;
		}
	}

	return HRTIMER_NORESTART;
}

static void aegean_timer_stop_and_drain(struct aegean_timer *t)
{
	unsigned long flags;

	spin_lock_irqsave(&t->lock, flags);
	t->stopping = true;
	t->armed = false;
	spin_unlock_irqrestore(&t->lock, flags);

	hrtimer_cancel(&t->hrt);
	cancel_work_sync(&t->work);
}

struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
					 aegean_timer_fn fn,
					 void *priv, u32 flags)
{
	struct aegean_timer *t;
	unsigned long irqflags;

	if (!fn || (flags & ~AEGEAN_VALID_TIMER_FLAGS))
		return ERR_PTR(-EINVAL);
	if (owner && (IS_ERR(owner) || !owner->cb))
		return ERR_PTR(-EINVAL);

	t = kzalloc(sizeof(*t), GFP_KERNEL);
	if (!t)
		return ERR_PTR(-ENOMEM);

	INIT_LIST_HEAD(&t->owner_node);
	refcount_set(&t->refcnt, 1);
	spin_lock_init(&t->lock);
	hrtimer_setup(&t->hrt, aegean_hrt_cb, CLOCK_MONOTONIC,
		      HRTIMER_MODE_REL_SOFT);
	INIT_WORK(&t->work, aegean_timer_work_fn);
	t->flags = flags;
	t->fn = fn;
	t->priv = priv;

	if (owner) {
		struct aegean_active_cb *cb = owner->cb;

		spin_lock_irqsave(&async_owner_lock, irqflags);
		if (cb->async_closing || cb->killed) {
			spin_unlock_irqrestore(&async_owner_lock, irqflags);
			kfree(t);
			return ERR_PTR(-ESHUTDOWN);
		}
		t->owner_cb = cb;
		list_add_tail(&t->owner_node, &cb->timers);
		spin_unlock_irqrestore(&async_owner_lock, irqflags);
	}

	atomic64_inc(&stat_timers_active);
	return t;
}
EXPORT_SYMBOL_GPL(aegean_timer_create);

int aegean_timer_start(struct aegean_timer *t, u64 delay_ns, u64 interval_ns)
{
	unsigned long flags;

	if (IS_ERR_OR_NULL(t))
		return -EINVAL;

	spin_lock_irqsave(&t->lock, flags);
	if (t->stopping) {
		spin_unlock_irqrestore(&t->lock, flags);
		return -ESHUTDOWN;
	}
	t->interval_ns = interval_ns;
	t->armed = true;
	hrtimer_start(&t->hrt, ns_to_ktime(delay_ns), HRTIMER_MODE_REL_SOFT);
	spin_unlock_irqrestore(&t->lock, flags);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_timer_start);

void aegean_timer_stop(struct aegean_timer *t)
{
	unsigned long flags;

	if (IS_ERR_OR_NULL(t))
		return;

	spin_lock_irqsave(&t->lock, flags);
	t->armed = false;
	spin_unlock_irqrestore(&t->lock, flags);

	hrtimer_cancel(&t->hrt);
	cancel_work_sync(&t->work);
}
EXPORT_SYMBOL_GPL(aegean_timer_stop);

void aegean_timer_destroy(struct aegean_timer *t)
{
	unsigned long flags;

	if (IS_ERR_OR_NULL(t))
		return;

	spin_lock_irqsave(&async_owner_lock, flags);
	if (t->owner_cb) {
		list_del_init(&t->owner_node);
		t->owner_cb = NULL;
	}
	spin_unlock_irqrestore(&async_owner_lock, flags);

	aegean_timer_stop_and_drain(t);
	aegean_timer_put(t);
}
EXPORT_SYMBOL_GPL(aegean_timer_destroy);

/* ==================== Managed workqueue items ==================== */

static inline void aegean_work_put(struct aegean_work *w)
{
	if (refcount_dec_and_test(&w->refcnt)) {
		atomic64_dec(&stat_works_active);
		kfree(w);
	}
}

static void aegean_work_runner(struct work_struct *work)
{
	struct aegean_work *w = container_of(work, struct aegean_work, work);

	if (READ_ONCE(w->stopping))
		return;

	atomic64_inc(&w->runs);
	atomic64_inc(&stat_works_runs);
	w->fn(w, w->priv);
}

static void aegean_work_stop_and_drain(struct aegean_work *w)
{
	unsigned long flags;

	spin_lock_irqsave(&w->lock, flags);
	w->stopping = true;
	spin_unlock_irqrestore(&w->lock, flags);

	cancel_work_sync(&w->work);
}

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags)
{
	struct aegean_work *w;
	unsigned long irqflags;

	if (!fn || (flags & ~AEGEAN_VALID_WQ_FLAGS))
		return ERR_PTR(-EINVAL);
	if (owner && (IS_ERR(owner) || !owner->cb))
		return ERR_PTR(-EINVAL);

	w = kzalloc(sizeof(*w), GFP_KERNEL);
	if (!w)
		return ERR_PTR(-ENOMEM);

	INIT_LIST_HEAD(&w->owner_node);
	refcount_set(&w->refcnt, 1);
	spin_lock_init(&w->lock);
	INIT_WORK(&w->work, aegean_work_runner);
	w->flags = flags;
	w->fn = fn;
	w->priv = priv;

	if (owner) {
		struct aegean_active_cb *cb = owner->cb;

		spin_lock_irqsave(&async_owner_lock, irqflags);
		if (cb->async_closing || cb->killed) {
			spin_unlock_irqrestore(&async_owner_lock, irqflags);
			kfree(w);
			return ERR_PTR(-ESHUTDOWN);
		}
		w->owner_cb = cb;
		list_add_tail(&w->owner_node, &cb->works);
		spin_unlock_irqrestore(&async_owner_lock, irqflags);
	}

	atomic64_inc(&stat_works_active);
	return w;
}
EXPORT_SYMBOL_GPL(aegean_work_create);

static int aegean_work_queue_internal(struct aegean_work *w, int cpu)
{
	struct workqueue_struct *wq;
	unsigned long flags;
	bool queued;

	if (IS_ERR_OR_NULL(w))
		return -EINVAL;

	wq = (w->flags & AEGEAN_WQ_F_HIGHPRI) ?
	     aegean_async_hi_wq : aegean_async_wq;
	if (unlikely(!wq))
		return -ESHUTDOWN;

	spin_lock_irqsave(&w->lock, flags);
	if (w->stopping) {
		spin_unlock_irqrestore(&w->lock, flags);
		return -ESHUTDOWN;
	}
	if (cpu >= 0)
		queued = queue_work_on(cpu, wq, &w->work);
	else
		queued = queue_work(wq, &w->work);
	spin_unlock_irqrestore(&w->lock, flags);

	return queued ? 0 : 1;
}

int aegean_work_schedule(struct aegean_work *w)
{
	return aegean_work_queue_internal(w, -1);
}
EXPORT_SYMBOL_GPL(aegean_work_schedule);

int aegean_work_schedule_on(struct aegean_work *w, int cpu)
{
	if (cpu < 0 || !cpu_possible(cpu))
		return -EINVAL;
	return aegean_work_queue_internal(w, cpu);
}
EXPORT_SYMBOL_GPL(aegean_work_schedule_on);

void aegean_work_flush(struct aegean_work *w)
{
	if (IS_ERR_OR_NULL(w))
		return;
	flush_work(&w->work);
}
EXPORT_SYMBOL_GPL(aegean_work_flush);

void aegean_work_destroy(struct aegean_work *w)
{
	unsigned long flags;

	if (IS_ERR_OR_NULL(w))
		return;

	spin_lock_irqsave(&async_owner_lock, flags);
	if (w->owner_cb) {
		list_del_init(&w->owner_node);
		w->owner_cb = NULL;
	}
	spin_unlock_irqrestore(&async_owner_lock, flags);

	aegean_work_stop_and_drain(w);
	aegean_work_put(w);
}
EXPORT_SYMBOL_GPL(aegean_work_destroy);

/* ==================== Callback owner teardown ==================== */

void aegean_async_drain_cb(struct aegean_active_cb *cb)
{
	unsigned long flags;

	spin_lock_irqsave(&async_owner_lock, flags);
	cb->async_closing = true;

	while (!list_empty(&cb->timers)) {
		struct aegean_timer *t =
			list_first_entry(&cb->timers, struct aegean_timer,
					 owner_node);

		list_del_init(&t->owner_node);
		t->owner_cb = NULL;
		refcount_inc(&t->refcnt);
		spin_unlock_irqrestore(&async_owner_lock, flags);

		aegean_timer_stop_and_drain(t);
		aegean_timer_put(t);

		spin_lock_irqsave(&async_owner_lock, flags);
	}

	while (!list_empty(&cb->works)) {
		struct aegean_work *w =
			list_first_entry(&cb->works, struct aegean_work,
					 owner_node);

		list_del_init(&w->owner_node);
		w->owner_cb = NULL;
		refcount_inc(&w->refcnt);
		spin_unlock_irqrestore(&async_owner_lock, flags);

		aegean_work_stop_and_drain(w);
		aegean_work_put(w);

		spin_lock_irqsave(&async_owner_lock, flags);
	}

	spin_unlock_irqrestore(&async_owner_lock, flags);
}

void aegean_async_dump(struct seq_file *m)
{
	seq_puts(m, "[Managed Async]\n");
	seq_printf(m,
		   "  active_timers=%-6lld timer_fires=%-10lld active_works=%-6lld work_runs=%lld\n",
		   atomic64_read(&stat_timers_active),
		   atomic64_read(&stat_timers_fires),
		   atomic64_read(&stat_works_active),
		   atomic64_read(&stat_works_runs));
}

int aegean_async_init(void)
{
	aegean_async_wq = alloc_workqueue("aegean_async", WQ_UNBOUND, 0);
	if (!aegean_async_wq)
		return -ENOMEM;

	aegean_async_hi_wq = alloc_workqueue("aegean_async_hi",
					     WQ_UNBOUND | WQ_HIGHPRI, 0);
	if (!aegean_async_hi_wq) {
		destroy_workqueue(aegean_async_wq);
		aegean_async_wq = NULL;
		return -ENOMEM;
	}

	return 0;
}

void aegean_async_exit(void)
{
	WARN_ON(atomic64_read(&stat_timers_active) != 0);
	WARN_ON(atomic64_read(&stat_works_active) != 0);

	if (aegean_async_hi_wq) {
		destroy_workqueue(aegean_async_hi_wq);
		aegean_async_hi_wq = NULL;
	}
	if (aegean_async_wq) {
		destroy_workqueue(aegean_async_wq);
		aegean_async_wq = NULL;
	}
}
