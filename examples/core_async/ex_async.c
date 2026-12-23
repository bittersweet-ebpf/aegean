// SPDX-License-Identifier: GPL-2.0
/* Minimal example: persistent mem + managed sleepable timer + workqueue */
#include <linux/atomic.h>
#include <linux/module.h>

#include "aegean/core.h"
#include "aegean/state.h"

struct ex_state {
	u64        magic;
	atomic64_t ticks;
};

static struct ex_state     *g_state;
static struct aegean_timer *g_timer;
static struct aegean_work  *g_work;

static void ex_work_cb(struct aegean_work *work, void *priv)
{
	atomic64_inc(&g_state->ticks);
}

static enum aegean_timer_act ex_timer_cb(struct aegean_timer *timer, void *priv)
{
	aegean_work_schedule(g_work);
	return AEGEAN_TIMER_RESTART;
}

static int __init ex_async_init(void)
{
	bool reused = false;

	g_state = aegean_mem_acquire("ex_async_state", sizeof(*g_state), 1,
				     &reused);
	if (!g_state)
		return -ENOMEM;
	if (!reused)
		g_state->magic = 0xAE6E0001ULL;

	g_work = aegean_work_create(NULL, ex_work_cb, NULL, AEGEAN_WQ_F_NORMAL);
	if (IS_ERR(g_work)) {
		aegean_mem_put(g_state);
		return PTR_ERR(g_work);
	}

	g_timer = aegean_timer_create(NULL, ex_timer_cb, NULL,
				      AEGEAN_TIMER_F_SLEEPABLE);
	if (IS_ERR(g_timer)) {
		aegean_work_destroy(g_work);
		aegean_mem_put(g_state);
		return PTR_ERR(g_timer);
	}

	aegean_timer_start(g_timer, 100000000ULL, 100000000ULL); /* 100ms */
	return 0;
}

static void __exit ex_async_exit(void)
{
	aegean_timer_destroy(g_timer);
	aegean_work_destroy(g_work);
	aegean_mem_put(g_state);
}

module_init(ex_async_init);
module_exit(ex_async_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean example: persistent mem + managed timer/wq");
