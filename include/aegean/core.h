/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean core runtime contract (provided by aegean.ko):
 *  - Slot registration, RCU multi-policy priority chains & hot-replace
 *  - Scope queries (netns / cgroup v2)
 *  - Managed async timers & workqueues
 *  - /dev/aegean_ctl SYSCALL handlers & /proc/aegean/iter seq_file iterators
 */
#ifndef _AEGEAN_CORE_H_
#define _AEGEAN_CORE_H_

#include "abi.h"
#include "net.h"
#include "trace.h"
#include "sec.h"

struct seq_file;
struct aegean_handle;

/* ==================== 1. Scope helpers ==================== */

u32 aegean_current_netns_inum(void);
u64 aegean_current_cgroup_id(void);

/* ==================== 2. Hook descriptor & slot lifecycle ==================== */

struct aegean_hook_desc {
	const char           *slot_name;
	enum aegean_hook_type type;
	void                 *priv;
	const char           *entry_name;
	s32                   priority;
	u32                   flags;
	struct aegean_scope   scope;
	union {
		struct {
			u16                port;	/* Host byte order */
			aegean_dgram_rx_fn on_rx;
			aegean_dgram_tx_fn on_tx;
		} dgram;
		struct {
			u16                    port;	/* Host byte order */
			aegean_stream_rx_fn    on_rx;
			aegean_stream_tx_fn    on_tx;
			aegean_stream_close_fn on_close;
		} stream;
		struct {
			u16                port;	/* 0 = all; host byte order */
			aegean_sock_ops_fn on_state;
		} sock_ops;
		struct {
			u16                   port;	/* 0 = all; host byte order */
			u8                    l4_proto;	/* 0 = all */
			aegean_sock_filter_fn on_pkt;
		} sock_filter;
		struct {
			u16                 port;	/* Non-zero; host byte order */
			aegean_reuseport_fn on_select;
		} reuseport;
		struct {
			enum aegean_pkt_hook hook_point;
			u8                   pf;
			const char          *ifname;
			u32                  netns_inum;
			aegean_pkt_fn        on_pkt;
		} pkt;
		struct {
			u16                  encap_type;
			aegean_lwt_input_fn  on_input;
			aegean_lwt_output_fn on_output;
			aegean_lwt_xmit_fn   on_xmit;
		} lwt;
		struct {
			const char          *ifname;
			u32                  netns_inum;
			aegean_rx_handler_fn on_rx;
		} rx_handler;
		struct {
			const char  *tp_name;
			aegean_tp_fn on_event;
		} tracepoint;
		struct {
			const char      *filter;
			aegean_ftrace_fn on_entry;
		} ftrace;
		struct {
			const char      *symbol;
			u32              offset;
			aegean_kprobe_fn on_entry;
			aegean_kprobe_fn on_ret;
		} kprobe;
		struct {
			u32            attr_type;
			u64            config;
			u64            sample_period;
			int            cpu;
			aegean_perf_fn on_sample;
		} perf;
		struct {
			const char      *path;
			u64              offset;
			aegean_uprobe_fn on_entry;
			aegean_uprobe_fn on_ret;
		} uprobe;
		struct {
			const char    *symbol;
			aegean_fmod_fn on_call;
		} fmod_ret;
		struct {
			u64                cgroup_id;
			u8                 direction;
			u32                cgrp_flags;
			aegean_cgrp_skb_fn on_skb;
		} cgrp_skb;
		struct {
			u64                 cgroup_id;
			u32                 op_mask;
			u32                 cgrp_flags;
			aegean_cgrp_sock_fn on_op;
		} cgrp_sock;
		struct {
			const char      *path;
			u32              mask;
			bool             watch_sb;
			u64              cgroup_id;
			u32              cgrp_flags;
			aegean_sec_fs_fn on_perm;
		} sec_fs;
	};
};

struct aegean_handle *aegean_hook_register(const struct aegean_hook_desc *desc);
void aegean_hook_unregister(struct aegean_handle *h);

/* ==================== 3. Managed async timers & workqueue ==================== */

enum aegean_timer_act {
	AEGEAN_TIMER_NORESTART = 0,
	AEGEAN_TIMER_RESTART = 1,
};

#define AEGEAN_TIMER_F_SOFTIRQ		0x00U
#define AEGEAN_TIMER_F_SLEEPABLE	0x01U

struct aegean_timer;
typedef enum aegean_timer_act (*aegean_timer_fn)(struct aegean_timer *timer,
						 void *priv);

struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
					 aegean_timer_fn fn,
					 void *priv, u32 flags);
int  aegean_timer_start(struct aegean_timer *timer, u64 delay_ns,
			u64 interval_ns);
void aegean_timer_stop(struct aegean_timer *timer);
void aegean_timer_destroy(struct aegean_timer *timer);

#define AEGEAN_WQ_F_NORMAL		0x00U
#define AEGEAN_WQ_F_HIGHPRI		0x01U

struct aegean_work;
typedef void (*aegean_work_fn)(struct aegean_work *work, void *priv);

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
				       aegean_work_fn fn,
				       void *priv, u32 flags);
int  aegean_work_schedule(struct aegean_work *work);
int  aegean_work_schedule_on(struct aegean_work *work, int cpu);
void aegean_work_flush(struct aegean_work *work);
void aegean_work_destroy(struct aegean_work *work);

/* ==================== 4. Control handlers (/dev/aegean_ctl) ==================== */

struct aegean_ctl_handle;
typedef int (*aegean_ctl_fn)(const void *in_buf, size_t in_len,
			     void *out_buf, size_t *out_len,
			     void *priv);

struct aegean_ctl_handle *aegean_ctl_register(const char *name,
					      aegean_ctl_fn fn,
					      void *priv);
void aegean_ctl_unregister(struct aegean_ctl_handle *h);

/* ==================== 5. Kernel object iterators (/proc/aegean/iter) ==================== */

struct aegean_iter_handle;

struct aegean_iter_ops {
	void *(*start)(struct seq_file *m, loff_t *pos, void *priv);
	void *(*next)(struct seq_file *m, void *v, loff_t *pos, void *priv);
	void  (*stop)(struct seq_file *m, void *v, void *priv);
	int   (*show)(struct seq_file *m, void *v, void *priv);
};

struct aegean_iter_handle *
aegean_iter_register(const char *name, const struct aegean_iter_ops *ops,
		     void *priv);
struct aegean_iter_handle *
aegean_iter_register_single(const char *name,
			    int (*show)(struct seq_file *m, void *priv),
			    void *priv);
void aegean_iter_unregister(struct aegean_iter_handle *h);

#endif /* _AEGEAN_CORE_H_ */
