// SPDX-License-Identifier: GPL-2.0
/*
 * Container cgroup v2 & security domain test (requires aegean.ko + aegean_sec.ko).
 */
#define pr_fmt(fmt) "test_sec: " fmt

#include <linux/atomic.h>
#include <linux/in.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/string.h>
#include <linux/tcp.h>

#include "aegean/core.h"
#include "aegean/sec.h"

static int base_port = 20010;
module_param(base_port, int, 0444);

static struct aegean_handle     *h_skb;
static struct aegean_handle     *h_sock;
static struct aegean_handle     *h_dev;
static struct aegean_handle     *h_file;
static struct aegean_handle     *h_sysctl;
static struct aegean_ctl_handle *g_ctl;

static atomic64_t skb_drops     = ATOMIC64_INIT(0);
static atomic64_t conn_rewrites = ATOMIC64_INIT(0);
static atomic64_t opt_denies    = ATOMIC64_INIT(0);
static atomic64_t fs_denies     = ATOMIC64_INIT(0);

static enum aegean_pkt_act
skb_cb(struct aegean_cgrp_skb_ctx *ctx, void *priv)
{
	if (ctx->l4_proto == IPPROTO_UDP && ntohs(ctx->dport) == (u16)base_port) {
		atomic64_inc(&skb_drops);
		return AEGEAN_PKT_DROP;
	}
	return AEGEAN_PKT_PASS;
}

static int sock_cb(struct aegean_cgrp_sock_ctx *ctx, void *priv)
{
	if (ctx->op == AEGEAN_CGRP_SOCK_CONNECT &&
	    ctx->protocol == IPPROTO_TCP &&
	    ntohs(ctx->dport) == (u16)(base_port + 1)) {
		ctx->dport         = htons((u16)(base_port + 2));
		ctx->addr_modified = true;
		atomic64_inc(&conn_rewrites);
		return 0;
	}
	if (ctx->op == AEGEAN_CGRP_SOCK_SETSOCKOPT &&
	    ctx->level == IPPROTO_TCP && ctx->optname == TCP_QUICKACK) {
		atomic64_inc(&opt_denies);
		return -EPERM;
	}
	return 0;
}

static int fs_cb(struct aegean_sec_fs_ctx *ctx, void *priv)
{
	atomic64_inc(&fs_denies);
	aegean_audit_log("test_sec_deny", "path=%s cgrp=%llu",
			 ctx->path ?: "", ctx->cgroup_id);
	return -EPERM;
}

static void sec_hooks_detach(void)
{
	aegean_hook_unregister(h_sysctl);
	h_sysctl = NULL;
	aegean_hook_unregister(h_file);
	h_file = NULL;
	aegean_hook_unregister(h_dev);
	h_dev = NULL;
	aegean_hook_unregister(h_sock);
	h_sock = NULL;
	aegean_hook_unregister(h_skb);
	h_skb = NULL;
}

static int sec_ctl_fn(const void *in, size_t in_len,
		      void *out, size_t *out_len, void *priv)
{
	char cmd[192];
	char resp[192];
	int n = 0;

	if (!in || in_len == 0)
		return -EINVAL;
	strscpy(cmd, in, min_t(size_t, sizeof(cmd), in_len + 1));

	if (strncmp(cmd, "ATTACH:", 7) == 0) {
		unsigned long long cid = 0;
		char secret[128];
		struct aegean_hook_desc d;
		int err;

		if (sscanf(cmd + 7, "%llu:%127s", &cid, secret) != 2)
			return -EINVAL;

		sec_hooks_detach();
		atomic64_set(&skb_drops, 0);
		atomic64_set(&conn_rewrites, 0);
		atomic64_set(&opt_denies, 0);
		atomic64_set(&fs_denies, 0);

		memset(&d, 0, sizeof(d));
		d.slot_name           = "test_sec_skb";
		d.type                = AEGEAN_HOOK_CGRP_SKB;
		d.cgrp_skb.cgroup_id  = (u64)cid;
		d.cgrp_skb.direction  = AEGEAN_CGRP_SKB_EGRESS;
		d.cgrp_skb.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.cgrp_skb.on_skb     = skb_cb;
		h_skb = aegean_hook_register(&d);
		if (IS_ERR(h_skb)) {
			err = PTR_ERR(h_skb);
			h_skb = NULL;
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name            = "test_sec_sock";
		d.type                 = AEGEAN_HOOK_CGRP_SOCK;
		d.cgrp_sock.cgroup_id  = (u64)cid;
		d.cgrp_sock.op_mask    = AEGEAN_CGRP_SOCK_M_CONNECT |
					 AEGEAN_CGRP_SOCK_M_SETSOCKOPT;
		d.cgrp_sock.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.cgrp_sock.on_op      = sock_cb;
		h_sock = aegean_hook_register(&d);
		if (IS_ERR(h_sock)) {
			err = PTR_ERR(h_sock);
			h_sock = NULL;
			sec_hooks_detach();
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name         = "test_sec_dev";
		d.type              = AEGEAN_HOOK_SEC_FS;
		d.sec_fs.path       = "/dev/null";
		d.sec_fs.mask       = AEGEAN_FS_OPEN_PERM;
		d.sec_fs.cgroup_id  = (u64)cid;
		d.sec_fs.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.sec_fs.on_perm    = fs_cb;
		h_dev = aegean_hook_register(&d);
		if (IS_ERR(h_dev)) {
			err = PTR_ERR(h_dev);
			h_dev = NULL;
			sec_hooks_detach();
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name         = "test_sec_file";
		d.type              = AEGEAN_HOOK_SEC_FS;
		d.sec_fs.path       = secret;
		d.sec_fs.mask       = AEGEAN_FS_OPEN_PERM;
		d.sec_fs.cgroup_id  = (u64)cid;
		d.sec_fs.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.sec_fs.on_perm    = fs_cb;
		h_file = aegean_hook_register(&d);
		if (IS_ERR(h_file)) {
			err = PTR_ERR(h_file);
			h_file = NULL;
			sec_hooks_detach();
			return err;
		}

		memset(&d, 0, sizeof(d));
		d.slot_name         = "test_sec_sysctl";
		d.type              = AEGEAN_HOOK_SEC_FS;
		d.sec_fs.path       = "/proc/sys/kernel/hostname";
		d.sec_fs.mask       = AEGEAN_FS_OPEN_PERM;
		d.sec_fs.cgroup_id  = (u64)cid;
		d.sec_fs.cgrp_flags = AEGEAN_CGRP_F_SUBTREE;
		d.sec_fs.on_perm    = fs_cb;
		h_sysctl = aegean_hook_register(&d);
		if (IS_ERR(h_sysctl)) {
			err = PTR_ERR(h_sysctl);
			h_sysctl = NULL;
			sec_hooks_detach();
			return err;
		}

		n = scnprintf(resp, sizeof(resp), "sec_attached");
	} else if (strcmp(cmd, "STATS") == 0) {
		n = scnprintf(resp, sizeof(resp),
			      "skb_drops=%lld conn_rw=%lld opt_denies=%lld fs_denies=%lld",
			      atomic64_read(&skb_drops),
			      atomic64_read(&conn_rewrites),
			      atomic64_read(&opt_denies),
			      atomic64_read(&fs_denies));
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

static int __init test_sec_init(void)
{
	g_ctl = aegean_ctl_register("test_sec_ctl", sec_ctl_fn, NULL);
	if (IS_ERR(g_ctl)) {
		int err = PTR_ERR(g_ctl);

		g_ctl = NULL;
		return err;
	}
	pr_info("loaded\n");
	return 0;
}

static void __exit test_sec_exit(void)
{
	aegean_ctl_unregister(g_ctl);
	sec_hooks_detach();
	pr_info("unloaded\n");
}

module_init(test_sec_init);
module_exit(test_sec_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Aegean container cgroup v2 & security domain selftest");
