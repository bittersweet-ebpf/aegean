/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Aegean container cgroup v2 & stock-kernel security contract
 * (provided by aegean_sec.ko).
 */
#ifndef _AEGEAN_SEC_H_
#define _AEGEAN_SEC_H_

#include "abi.h"

struct sk_buff;
struct sock;

#define AEGEAN_CGRP_SKB_INGRESS		1U
#define AEGEAN_CGRP_SKB_EGRESS		2U
#define AEGEAN_CGRP_F_SUBTREE		0x01U

struct aegean_cgrp_skb_ctx {
	struct sk_buff *skb;
	u64             cgroup_id;
	u32             netns_inum;
	u8              pf;
	u8              direction;
	u8              l4_proto;
	__be32          saddr;
	__be32          daddr;
	__be16          sport;
	__be16          dport;
};

typedef enum aegean_pkt_act (*aegean_cgrp_skb_fn)(
	struct aegean_cgrp_skb_ctx *ctx, void *priv);

enum aegean_cgrp_sock_op {
	AEGEAN_CGRP_SOCK_CREATE = 1,
	AEGEAN_CGRP_SOCK_RELEASE = 2,
	AEGEAN_CGRP_SOCK_CONNECT = 3,
	AEGEAN_CGRP_SOCK_SETSOCKOPT = 4,
	AEGEAN_CGRP_SOCK_GETSOCKOPT = 5,
};

#define AEGEAN_CGRP_SOCK_M_CREATE	(1U << AEGEAN_CGRP_SOCK_CREATE)
#define AEGEAN_CGRP_SOCK_M_RELEASE	(1U << AEGEAN_CGRP_SOCK_RELEASE)
#define AEGEAN_CGRP_SOCK_M_CONNECT	(1U << AEGEAN_CGRP_SOCK_CONNECT)
#define AEGEAN_CGRP_SOCK_M_SETSOCKOPT	(1U << AEGEAN_CGRP_SOCK_SETSOCKOPT)
#define AEGEAN_CGRP_SOCK_M_GETSOCKOPT	(1U << AEGEAN_CGRP_SOCK_GETSOCKOPT)

struct aegean_cgrp_sock_ctx {
	struct sock              *sk;
	enum aegean_cgrp_sock_op  op;
	u8                        protocol;
	u64                       cgroup_id;
	u32                       netns_inum;
	__be32                    daddr;
	__be16                    dport;
	bool                      addr_modified;
	int                       level;
	int                       optname;
	void                     *optval;
	unsigned int              optlen;
	bool                      opt_modified;
	bool                      handled;
};

typedef int (*aegean_cgrp_sock_fn)(struct aegean_cgrp_sock_ctx *ctx, void *priv);

#define AEGEAN_FS_OPEN_PERM		0x01U
#define AEGEAN_FS_ACCESS_PERM		0x02U
#define AEGEAN_FS_EXEC_PERM		0x04U

struct aegean_sec_fs_ctx {
	const char *path;
	u32         event_mask;
	u32         i_mode;
	u32         dev_major;
	u32         dev_minor;
	u32         uid;
	u32         pid;
	u64         cgroup_id;
	u32         netns_inum;
};

typedef int (*aegean_sec_fs_fn)(struct aegean_sec_fs_ctx *ctx, void *priv);

__printf(2, 3)
void aegean_audit_log(const char *tag, const char *fmt, ...);

#endif /* _AEGEAN_SEC_H_ */
