/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _AEGEAN_INTERNAL_H_
#define _AEGEAN_INTERNAL_H_

#include <linux/atomic.h>
#include <linux/completion.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/percpu-refcount.h>
#include <linux/rcupdate.h>
#include <linux/refcount.h>
#include <linux/seq_file.h>

#include "aegean.h"

#define AEGEAN_NAME_MAX		64

struct aegean_active_cb {
	struct percpu_ref     ref;
	struct completion     drained;
	bool                  killed;
	void                 *priv;
	union {
		struct {
			aegean_dgram_rx_fn on_rx;
			aegean_dgram_tx_fn on_tx;
		} dgram;
		struct {
			aegean_stream_rx_fn on_rx;
			aegean_stream_tx_fn on_tx;
		} stream;
	};
};

struct aegean_slot {
	struct list_head              list;
	struct rcu_head               rcu;
	refcount_t                    refcnt;
	char                          name[AEGEAN_NAME_MAX];
	enum aegean_hook_type         type;
	u16                           port;
	struct aegean_active_cb __rcu *active;
	void                         *backend_priv;
	bool                          backend_attached;
	u64 __percpu                 *invocations;
	atomic64_t                    replacements;
};

static inline void aegean_slot_inc_calls(struct aegean_slot *slot)
{
	if (likely(slot->invocations))
		this_cpu_inc(*slot->invocations);
}

static inline u64 aegean_slot_sum_calls(const struct aegean_slot *slot)
{
	u64 total = 0;
	int cpu;

	if (!slot->invocations)
		return 0;
	for_each_possible_cpu(cpu)
		total += READ_ONCE(*per_cpu_ptr(slot->invocations, cpu));
	return total;
}

struct aegean_handle {
	struct aegean_slot      *slot;
	struct aegean_active_cb *cb;
};

static inline struct aegean_active_cb *
aegean_slot_get_cb(struct aegean_slot *slot)
{
	struct aegean_active_cb *cb;

	rcu_read_lock();
	cb = rcu_dereference(slot->active);
	if (likely(cb && percpu_ref_tryget_live(&cb->ref)))
		return cb;
	rcu_read_unlock();
	return NULL;
}

static inline void aegean_slot_put_cb(struct aegean_active_cb *cb)
{
	percpu_ref_put(&cb->ref);
	rcu_read_unlock();
}

int  aegean_slot_init(void);
void aegean_slot_exit(void);
void aegean_slot_dump(struct seq_file *m);
void aegean_slot_put(struct aegean_slot *slot);

int  aegean_mem_init(void);
void aegean_mem_exit(void);
void aegean_mem_dump(struct seq_file *m);

int  aegean_dgram_init(void);
void aegean_dgram_exit(void);
int  aegean_dgram_attach(struct aegean_slot *slot);
void aegean_dgram_detach(struct aegean_slot *slot);
void aegean_dgram_dump(struct seq_file *m);

int  aegean_stream_init(void);
void aegean_stream_exit(void);
int  aegean_stream_attach(struct aegean_slot *slot);
void aegean_stream_detach(struct aegean_slot *slot);
void aegean_stream_dump(struct seq_file *m);

#endif /* _AEGEAN_INTERNAL_H_ */
