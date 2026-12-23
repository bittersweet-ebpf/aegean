// SPDX-License-Identifier: GPL-2.0
/*
 * Core + State + Control Plane domain test (requires ONLY aegean.ko).
 */
#define pr_fmt(fmt) "test_core: " fmt

#include <linux/atomic.h>
#include <linux/delay.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "aegean/core.h"
#include "aegean/state.h"

static bool destroy_mem_on_exit;
module_param(destroy_mem_on_exit, bool, 0444);

#define CORE_TEST_MAGIC		0xAE6EA400CAFEBABEULL
#define CORE_TEST_MEM_NAME	"test_core_state"

struct core_test_state {
	u64 magic;
	u64 load_count;
	u64 mmap_sentinel;
};

static struct core_test_state    *g_state;
static struct aegean_slab        *g_slab;
static struct aegean_ringbuf     *g_rb_k2u;
static struct aegean_ringbuf     *g_rb_u2k;
static struct aegean_obj_storage *g_task_store;
static struct aegean_ctl_handle  *g_ctl_echo;
static struct aegean_ctl_handle  *g_ctl_cmd;
static struct aegean_iter_handle *g_iter;

static DEFINE_MUTEX(async_mutex);
static atomic64_t t_soft_fires  = ATOMIC64_INIT(0);
static atomic64_t t_sleep_fires = ATOMIC64_INIT(0);
static atomic64_t w_runs        = ATOMIC64_INIT(0);
static atomic64_t task_dtors    = ATOMIC64_INIT(0);
static atomic64_t u2k_consumed  = ATOMIC64_INIT(0);
static atomic64_t u2k_sum       = ATOMIC64_INIT(0);

static void task_dtor_cb(void *val, void *priv)
{
	atomic64_inc(&task_dtors);
}

static void u2k_consume_cb(const void *data, u32 len, void *ctx)
{
	if (len >= sizeof(u32)) {
		atomic64_inc(&u2k_consumed);
		atomic64_add(*(const u32 *)data, &u2k_sum);
	}
}

static enum aegean_timer_act soft_timer_cb(struct aegean_timer *t, void *priv)
{
	atomic64_inc(&t_soft_fires);
	return AEGEAN_TIMER_RESTART;
}

static enum aegean_timer_act sleep_timer_cb(struct aegean_timer *t, void *priv)
{
	mutex_lock(&async_mutex);
	atomic64_inc(&t_sleep_fires);
	mutex_unlock(&async_mutex);
	usleep_range(200, 400);
	return AEGEAN_TIMER_RESTART;
}

static void work_cb(struct aegean_work *w, void *priv)
{
	mutex_lock(&async_mutex);
	atomic64_inc(&w_runs);
	mutex_unlock(&async_mutex);
}

static int run_standalone_async_check(void)
{
	struct aegean_timer *ts, *tl;
	struct aegean_work *w;
	s64 sf, sl, wr;

	atomic64_set(&t_soft_fires, 0);
	atomic64_set(&t_sleep_fires, 0);
	atomic64_set(&w_runs, 0);

	ts = aegean_timer_create(NULL, soft_timer_cb, NULL,
				 AEGEAN_TIMER_F_SOFTIRQ);
	if (IS_ERR(ts))
		return PTR_ERR(ts);

	tl = aegean_timer_create(NULL, sleep_timer_cb, NULL,
				 AEGEAN_TIMER_F_SLEEPABLE);
	if (IS_ERR(tl)) {
		aegean_timer_destroy(ts);
		return PTR_ERR(tl);
	}

	w = aegean_work_create(NULL, work_cb, NULL, AEGEAN_WQ_F_HIGHPRI);
	if (IS_ERR(w)) {
		aegean_timer_destroy(tl);
		aegean_timer_destroy(ts);
		return PTR_ERR(w);
	}

	aegean_timer_start(ts, 1000000ULL, 1000000ULL);
	aegean_timer_start(tl, 2000000ULL, 2000000ULL);
	aegean_work_schedule(w);
	msleep(25);

	aegean_timer_destroy(ts);
	aegean_timer_destroy(tl);
	aegean_work_destroy(w);

	sf = atomic64_read(&t_soft_fires);
	sl = atomic64_read(&t_sleep_fires);
	wr = atomic64_read(&w_runs);
	if (sf < 3 || sl < 3 || wr < 1) {
		pr_err("async check failed (soft=%lld sleep=%lld work=%lld)\n",
		       sf, sl, wr);
		return -EIO;
	}
	return 0;
}

static int run_slab_check(void)
{
	void **ptrs = kcalloc(128, sizeof(*ptrs), GFP_KERNEL);
	int i, err = 0;

	if (!ptrs)
		return -ENOMEM;

	for (i = 0; i < 128; i++) {
		ptrs[i] = aegean_slab_alloc(g_slab);
		if (!ptrs[i]) {
			err = -ENOMEM;
			break;
		}
		memset(ptrs[i], (u8)i, 64);
	}
	if (!err && aegean_slab_alloc(g_slab) != NULL)
		err = -EIO;
	for (i = 0; i < 128; i++) {
		if (ptrs[i])
			aegean_slab_free(g_slab, ptrs[i]);
	}
	kfree(ptrs);
	return err;
}

static int ctl_echo_fn(const void *in, size_t in_len,
		       void *out, size_t *out_len, void *priv)
{
	int n = scnprintf(out, *out_len, "ECHO:%.*s",
			  (int)min_t(size_t, in_len, 128),
			  in ? (const char *)in : "");
	*out_len = (size_t)n;
	return 0;
}

static int ctl_cmd_fn(const void *in, size_t in_len,
		      void *out, size_t *out_len, void *priv)
{
	char cmd[128];
	char resp[192];
	int n = 0;

	if (!in || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strncmp(cmd, "BURST:", 6) == 0) {
		u32 start = 0, count = 0, i, ok = 0;

		if (sscanf(cmd + 6, "%u:%u", &start, &count) != 2)
			return -EINVAL;
		for (i = 0; i < count; i++) {
			struct {
				u32 seq;
				u32 pad;
				char tag[16];
			} rec = {
				.seq = start + i,
				.pad = 0x5A5A5A5A,
				.tag = "AEGEAN_CORE_RB",
			};
			u32 fl = (i + 1 == count) ? AEGEAN_RB_F_FORCE_WAKEUP :
						    AEGEAN_RB_F_AUTO_WAKEUP;

			if (aegean_rb_submit(g_rb_k2u, &rec, sizeof(rec), fl) == 0)
				ok++;
		}
		n = scnprintf(resp, sizeof(resp), "sent=%u", ok);
	} else if (strcmp(cmd, "DRAIN_U2K") == 0) {
		int c = aegean_rb_consume(g_rb_u2k, u2k_consume_cb, NULL, 0);

		if (c < 0)
			return c;
		n = scnprintf(resp, sizeof(resp), "consumed=%lld sum=%lld",
			      atomic64_read(&u2k_consumed),
			      atomic64_read(&u2k_sum));
	} else if (strcmp(cmd, "TAG_TASK") == 0) {
		u64 *v, found = 0;

		rcu_read_lock();
		v = aegean_obj_storage_get(g_task_store, current, true);
		if (v) {
			*v = (u64)current->pid;
			v = aegean_obj_storage_get(g_task_store, current, false);
			if (v)
				found = *v;
		}
		rcu_read_unlock();
		if (found != (u64)current->pid)
			return -EIO;
		n = scnprintf(resp, sizeof(resp), "tagged=%llu", found);
	} else if (strcmp(cmd, "CHECK") == 0) {
		unsigned long kt[8], ut[8];
		u32 knr = aegean_stack_trace_kernel(kt, ARRAY_SIZE(kt), 0);
		u32 unr = aegean_stack_trace_user(ut, ARRAY_SIZE(ut));

		n = scnprintf(resp, sizeof(resp),
			      "load=%llu sentinel=%llx dtors=%lld kstack=%u ustack=%u",
			      g_state->load_count,
			      READ_ONCE(g_state->mmap_sentinel),
			      atomic64_read(&task_dtors), knr, unr);
	} else {
		return -EINVAL;
	}

	if (out && *out_len > 0) {
		size_t cp = min_t(size_t, (size_t)n, *out_len);

		memcpy(out, resp, cp);
		*out_len = cp;
	}
	return 0;
}

static int custom_iter_show(struct seq_file *m, void *priv)
{
	seq_printf(m, "TEST_CORE_ITER_OK load=%llu dtors=%lld\n",
		   g_state->load_count, atomic64_read(&task_dtors));
	return 0;
}

static void core_cleanup(void)
{
	aegean_iter_unregister(g_iter);
	aegean_ctl_unregister(g_ctl_cmd);
	aegean_ctl_unregister(g_ctl_echo);
	aegean_obj_storage_destroy(g_task_store);
	aegean_rb_destroy(g_rb_u2k);
	aegean_rb_destroy(g_rb_k2u);
	aegean_slab_destroy(g_slab);
	aegean_mem_put(g_state);
	if (destroy_mem_on_exit)
		aegean_mem_destroy(CORE_TEST_MEM_NAME);
}

static int __init test_core_init(void)
{
	bool reused = false;
	int err;

	g_state = aegean_mem_acquire(CORE_TEST_MEM_NAME, sizeof(*g_state), 1,
				     &reused);
	if (!g_state)
		return -ENOMEM;

	if (!reused) {
		g_state->magic      = CORE_TEST_MAGIC;
		g_state->load_count = 1;
	} else {
		if (g_state->magic != CORE_TEST_MAGIC) {
			aegean_mem_put(g_state);
			return -EIO;
		}
		g_state->load_count++;
	}

	err = run_standalone_async_check();
	if (err)
		goto err_out;

	g_slab = aegean_slab_create("test_core_slab", 64, 128, 16);
	if (IS_ERR(g_slab)) {
		err = PTR_ERR(g_slab);
		g_slab = NULL;
		goto err_out;
	}
	err = run_slab_check();
	if (err)
		goto err_out;

	g_rb_k2u = aegean_rb_create("test_core_rb_k2u", 65536, AEGEAN_RB_K2U);
	if (IS_ERR(g_rb_k2u)) {
		err = PTR_ERR(g_rb_k2u);
		g_rb_k2u = NULL;
		goto err_out;
	}

	g_rb_u2k = aegean_rb_create("test_core_rb_u2k", 65536, AEGEAN_RB_U2K);
	if (IS_ERR(g_rb_u2k)) {
		err = PTR_ERR(g_rb_u2k);
		g_rb_u2k = NULL;
		goto err_out;
	}

	g_task_store = aegean_obj_storage_create("test_core_task",
						 AEGEAN_OBJ_TASK, sizeof(u64),
						 1024, task_dtor_cb, NULL);
	if (IS_ERR(g_task_store)) {
		err = PTR_ERR(g_task_store);
		g_task_store = NULL;
		goto err_out;
	}

	g_ctl_echo = aegean_ctl_register("test_core_echo", ctl_echo_fn, NULL);
	if (IS_ERR(g_ctl_echo)) {
		err = PTR_ERR(g_ctl_echo);
		g_ctl_echo = NULL;
		goto err_out;
	}

	g_ctl_cmd = aegean_ctl_register("test_core_cmd", ctl_cmd_fn, NULL);
	if (IS_ERR(g_ctl_cmd)) {
		err = PTR_ERR(g_ctl_cmd);
		g_ctl_cmd = NULL;
		goto err_out;
	}

	g_iter = aegean_iter_register_single("test_core_iter",
					     custom_iter_show, NULL);
	if (IS_ERR(g_iter)) {
		err = PTR_ERR(g_iter);
		g_iter = NULL;
		goto err_out;
	}

	pr_info("loaded (reused=%d load_count=%llu)\n", reused,
		g_state->load_count);
	return 0;

err_out:
	core_cleanup();
	return err;
}

static void __exit test_core_exit(void)
{
	core_cleanup();
	pr_info("unloaded\n");
}

module_init(test_core_init);
module_exit(test_core_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean core + state + ctl domain selftest");
