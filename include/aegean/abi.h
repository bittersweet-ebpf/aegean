/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean frozen public ABI definitions (v1).
 *
 * All enum discriminators and public flags in this header are ABI-stable:
 * never renumber existing enum values or reorder existing struct fields.
 */
#ifndef _AEGEAN_ABI_H_
#define _AEGEAN_ABI_H_

#include <linux/types.h>
#include "../aegean_uapi.h"

#define AEGEAN_ABI_VERSION		1U
#define AEGEAN_API_VERSION_MAJOR	1U
#define AEGEAN_API_VERSION_MINOR	0U

/* Scope filter flags (zero = global, no filtering) */
#define AEGEAN_SCOPE_F_NETNS		0x01U	/* Match target net->ns.inum */
#define AEGEAN_SCOPE_F_CGROUP		0x02U	/* Match target cgroup v2 ID */

struct aegean_scope {
	u32 flags;				/* Bitmask of AEGEAN_SCOPE_F_* */
	u32 netns_inum;				/* Non-zero when NETNS set */
	u64 cgroup_id;				/* Non-zero when CGROUP set */
};

/* Slot registration flags (desc->flags) */
#define AEGEAN_HOOK_F_REPLACE		0x00U	/* Default: hot-replace same entry */
#define AEGEAN_HOOK_F_EXCL		0x01U	/* Fail with -EEXIST if entry exists */

#define AEGEAN_PRIO_DEFAULT		0
#define AEGEAN_SLOT_MAX_CHAIN		16

/* Shared packet verdict for PKT / SOCK_FILTER / RX_HANDLER / CGRP_SKB */
enum aegean_pkt_act {
	AEGEAN_PKT_PASS = 0,			/* Continue chain; default accept */
	AEGEAN_PKT_ACCEPT = 1,			/* Short-circuit accept */
	AEGEAN_PKT_DROP = 2,			/* Short-circuit drop */
	AEGEAN_PKT_STOLEN = 3,			/* Plugin took ownership of skb */
};

/*
 * Frozen hook type IDs (stable across domain modules).
 * IDs 1..17 are assigned; 18..31 are reserved for future Phase 5 modules.
 */
enum aegean_hook_type {
	/* aegean_net.ko */
	AEGEAN_HOOK_SOCK_DGRAM   = 1,
	AEGEAN_HOOK_SOCK_STREAM  = 2,
	AEGEAN_HOOK_SOCK_OPS     = 3,
	AEGEAN_HOOK_SOCK_FILTER  = 4,
	AEGEAN_HOOK_REUSEPORT    = 5,
	AEGEAN_HOOK_PKT          = 6,
	AEGEAN_HOOK_LWT          = 7,
	AEGEAN_HOOK_RX_HANDLER   = 8,

	/* aegean_trace.ko */
	AEGEAN_HOOK_TRACEPOINT   = 9,
	AEGEAN_HOOK_FTRACE       = 10,
	AEGEAN_HOOK_KPROBE       = 11,
	AEGEAN_HOOK_PERF         = 12,
	AEGEAN_HOOK_UPROBE       = 13,
	AEGEAN_HOOK_FMOD_RET     = 14,

	/* aegean_sec.ko */
	AEGEAN_HOOK_CGRP_SKB     = 15,
	AEGEAN_HOOK_CGRP_SOCK    = 16,
	AEGEAN_HOOK_SEC_FS       = 17,

	AEGEAN_HOOK_TYPE_MAX     = 32,
};

#endif /* _AEGEAN_ABI_H_ */
