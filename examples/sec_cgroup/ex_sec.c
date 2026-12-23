// SPDX-License-Identifier: GPL-2.0
/* Minimal example: cgroup v2 connect redirect + fsnotify -EPERM + audit */
#include <linux/in.h>
#include <linux/module.h>
#include <linux/moduleparam.h>

#include "aegean/core.h"
#include "aegean/sec.h"

static unsigned long target_cgrp_id = 1;
module_param(target_cgrp_id, ulong, 0444);

static struct aegean_handle *g_sock;
static struct aegean_handle *g_fs;

static int ex_sock_cb(struct aegean_cgrp_sock_ctx *ctx, void *priv)
{
	if (ctx->op == AEGEAN_CGRP_SOCK_CONNECT && ntohs(ctx->dport) == 80) {
		ctx->dport         = htons(15001);
		ctx->addr_modified = true;
	}
	return 0;
}

static int ex_fs_cb(struct aegean_sec_fs_ctx *ctx, void *priv)
{
	aegean_audit_log("ex_deny", "path=%s cgrp=%llu", ctx->path,
			 ctx->cgroup_id);
	return -EPERM;
}

static int __init ex_sec_init(void)
{
	struct aegean_hook_desc d_sock = {
		.slot_name = "ex_cgrp_sock",
		.type      = AEGEAN_HOOK_CGRP_SOCK,
		.cgrp_sock = {
			.cgroup_id  = target_cgrp_id,
			.op_mask    = AEGEAN_CGRP_SOCK_M_CONNECT,
			.cgrp_flags = AEGEAN_CGRP_F_SUBTREE,
			.on_op      = ex_sock_cb,
		},
	};
	struct aegean_hook_desc d_fs = {
		.slot_name = "ex_sec_fs",
		.type      = AEGEAN_HOOK_SEC_FS,
		.sec_fs    = {
			.path       = "/proc/sys/kernel/hostname",
			.mask       = AEGEAN_FS_OPEN_PERM,
			.cgroup_id  = target_cgrp_id,
			.cgrp_flags = AEGEAN_CGRP_F_SUBTREE,
			.on_perm    = ex_fs_cb,
		},
	};

	g_sock = aegean_hook_register(&d_sock);
	if (IS_ERR(g_sock))
		return PTR_ERR(g_sock);

	g_fs = aegean_hook_register(&d_fs);
	if (IS_ERR(g_fs)) {
		aegean_hook_unregister(g_sock);
		return PTR_ERR(g_fs);
	}
	return 0;
}

static void __exit ex_sec_exit(void)
{
	aegean_hook_unregister(g_fs);
	aegean_hook_unregister(g_sock);
}

module_init(ex_sec_init);
module_exit(ex_sec_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean example: cgroup v2 connect redirect and fsnotify deny");
