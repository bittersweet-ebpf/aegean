// SPDX-License-Identifier: GPL-2.0
/*
 * Phase 4: Container cgroup v2 control plane & stock-kernel security layer
 * (zero kernel modification, zero eBPF):
 *  - AEGEAN_HOOK_CGRP_SKB  : pernet NF_INET_LOCAL_IN/OUT + cgroup v2 filter
 *  - AEGEAN_HOOK_CGRP_SOCK : tcp_prot/udp_prot wrap (CREATE/RELEASE/CONNECT/SOCKOPT)
 *  - AEGEAN_HOOK_SEC_FS    : fsnotify_alloc_group sync -EPERM (DEVICE/SYSCTL/LSM)
 *  - aegean_audit_log()    : native Linux audit record emitter
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/audit.h>
#include <linux/cgroup.h>
#include <linux/cred.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/fsnotify_backend.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/kdev_t.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/sockptr.h>
#include <linux/stdarg.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/uidgid.h>
#include <linux/wait.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/udp.h>

#include "internal.h"

#define AEGEAN_SOCKOPT_MAX		512U

static atomic64_t stat_cgrp_skb_hits    = ATOMIC64_INIT(0);
static atomic64_t stat_cgrp_skb_drops   = ATOMIC64_INIT(0);
static atomic64_t stat_cgrp_sock_ops    = ATOMIC64_INIT(0);
static atomic64_t stat_cgrp_sock_blocks = ATOMIC64_INIT(0);
static atomic64_t stat_sec_fs_checks    = ATOMIC64_INIT(0);
static atomic64_t stat_sec_fs_denies    = ATOMIC64_INIT(0);

/* ==================== Shared cgroup v2 & audit helpers ==================== */

static inline bool aegean_cgrp_match(struct cgroup *cur_cgrp, u64 cur_id,
				     u64 target_id, u32 cgrp_flags,
				     struct cgroup *target_cgrp)
{
	if (target_id == 0)
		return true;
	if (cur_id == target_id)
		return true;
#ifdef CONFIG_CGROUPS
	if ((cgrp_flags & AEGEAN_CGRP_F_SUBTREE) && cur_cgrp && target_cgrp)
		return cgroup_is_descendant(cur_cgrp, target_cgrp);
#endif
	return false;
}

static inline struct cgroup *aegean_get_cur_cgrp_rcu(struct sock *sk,
						     u64 *out_id)
{
	struct cgroup *cgrp = NULL;

#ifdef CONFIG_SOCK_CGROUP_DATA
	if (sk)
		cgrp = sock_cgroup_ptr(&sk->sk_cgrp_data);
#endif
#ifdef CONFIG_CGROUPS
	if (!cgrp && current)
		cgrp = task_dfl_cgroup(current);
	*out_id = cgrp ? cgroup_id(cgrp) : 0;
#else
	*out_id = 0;
#endif
	return cgrp;
}

void aegean_audit_log(const char *tag, const char *fmt, ...)
{
	struct audit_buffer *ab;
	char msg[256];
	va_list ap;

	va_start(ap, fmt);
	vscnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);

	ab = audit_log_start(audit_context(), GFP_ATOMIC, AUDIT_KERNEL);
	if (!ab)
		return;
	audit_log_format(ab, "aegean tag=%s pid=%d uid=%u %s",
			 tag ?: "sec",
			 current ? current->pid : 0,
			 from_kuid_munged(&init_user_ns, current_uid()),
			 msg);
	audit_log_end(ab);
}
EXPORT_SYMBOL_GPL(aegean_audit_log);

/* ==================== 1. AEGEAN_HOOK_CGRP_SKB ==================== */

struct aegean_cgrp_skb_entry {
	struct list_head    list;
	struct rcu_head     rcu;
	struct aegean_slot *slot;
	u64                 target_cgrp_id;
	u32                 cgrp_flags;
	struct cgroup      *target_cgrp;
	u8                  direction;
};

static DEFINE_MUTEX(cgrp_skb_mutex);
static LIST_HEAD(cgrp_skb_in_list);
static LIST_HEAD(cgrp_skb_out_list);
static int cgrp_skb_users;

static unsigned int aegean_cgrp_skb_nf(u8 direction, struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
	struct list_head *head = (direction == AEGEAN_CGRP_SKB_INGRESS) ?
				 &cgrp_skb_in_list : &cgrp_skb_out_list;
	struct aegean_cgrp_skb_ctx ctx = { 0 };
	struct aegean_cgrp_skb_entry *e;
	struct cgroup *cur_cgrp;
	u64 cur_cgrp_id = 0;

	if (unlikely(!skb || !state || !state->net))
		return NF_ACCEPT;

	ctx.skb        = skb;
	ctx.netns_inum = state->net->ns.inum;
	ctx.pf         = state->pf;
	ctx.direction  = direction;

	if (state->pf == NFPROTO_IPV4) {
		const struct iphdr *iph = ip_hdr(skb);

		if (iph && iph->version == 4) {
			ctx.l4_proto = iph->protocol;
			ctx.saddr    = iph->saddr;
			ctx.daddr    = iph->daddr;
			if (ctx.l4_proto == IPPROTO_TCP ||
			    ctx.l4_proto == IPPROTO_UDP) {
				__be16 ports[2];

				if (skb_copy_bits(skb, iph->ihl * 4, ports,
						  sizeof(ports)) == 0) {
					ctx.sport = ports[0];
					ctx.dport = ports[1];
				}
			}
		}
	} else if (state->pf == NFPROTO_IPV6) {
		const struct ipv6hdr *ip6h = ipv6_hdr(skb);

		if (ip6h)
			ctx.l4_proto = ip6h->nexthdr;
	}

	rcu_read_lock();
	cur_cgrp = aegean_get_cur_cgrp_rcu(skb->sk, &cur_cgrp_id);
	ctx.cgroup_id = cur_cgrp_id;

	list_for_each_entry_rcu(e, head, list) {
		struct aegean_cb_chain *chain;
		u32 i;

		if (!aegean_cgrp_match(cur_cgrp, cur_cgrp_id,
				       e->target_cgrp_id, e->cgrp_flags,
				       e->target_cgrp))
			continue;

		chain = aegean_slot_get_chain_rcu(e->slot);
		if (!chain)
			continue;

		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];
			enum aegean_pkt_act act;

			if (!aegean_cb_tryget(cb))
				continue;
			if (!cb->cgrp_skb.on_skb ||
			    !aegean_scope_matches_net(&cb->scope,
						      ctx.netns_inum, skb->sk)) {
				aegean_cb_put(cb);
				continue;
			}

			aegean_slot_inc_calls(e->slot);
			atomic64_inc(&stat_cgrp_skb_hits);
			act = cb->cgrp_skb.on_skb(&ctx, cb->priv);
			aegean_cb_put(cb);

			if (act == AEGEAN_PKT_DROP) {
				rcu_read_unlock();
				atomic64_inc(&stat_cgrp_skb_drops);
				return NF_DROP;
			}
			if (act == AEGEAN_PKT_STOLEN) {
				rcu_read_unlock();
				return NF_STOLEN;
			}
			if (act == AEGEAN_PKT_ACCEPT) {
				rcu_read_unlock();
				return NF_ACCEPT;
			}
		}
	}
	rcu_read_unlock();
	return NF_ACCEPT;
}

static unsigned int aegean_cgrp_skb_in_cb(void *priv, struct sk_buff *skb,
					  const struct nf_hook_state *state)
{
	return aegean_cgrp_skb_nf(AEGEAN_CGRP_SKB_INGRESS, skb, state);
}

static unsigned int aegean_cgrp_skb_out_cb(void *priv, struct sk_buff *skb,
					   const struct nf_hook_state *state)
{
	return aegean_cgrp_skb_nf(AEGEAN_CGRP_SKB_EGRESS, skb, state);
}

static const struct nf_hook_ops cgrp_skb_nf_ops[2] = {
	{
		.hook     = aegean_cgrp_skb_in_cb,
		.pf       = NFPROTO_INET,
		.hooknum  = NF_INET_LOCAL_IN,
		.priority = NF_IP_PRI_FILTER - 5,
	},
	{
		.hook     = aegean_cgrp_skb_out_cb,
		.pf       = NFPROTO_INET,
		.hooknum  = NF_INET_LOCAL_OUT,
		.priority = NF_IP_PRI_FILTER - 5,
	},
};

static int cgrp_skb_pernet_init(struct net *net)
{
	return nf_register_net_hooks(net, cgrp_skb_nf_ops,
				     ARRAY_SIZE(cgrp_skb_nf_ops));
}

static void cgrp_skb_pernet_exit(struct net *net)
{
	nf_unregister_net_hooks(net, cgrp_skb_nf_ops,
				ARRAY_SIZE(cgrp_skb_nf_ops));
}

static struct pernet_operations cgrp_skb_pernet_ops = {
	.init = cgrp_skb_pernet_init,
	.exit = cgrp_skb_pernet_exit,
};

static int cgrp_skb_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->cgrp_skb.on_skb)
		return -EINVAL;
	if (desc->cgrp_skb.direction != AEGEAN_CGRP_SKB_INGRESS &&
	    desc->cgrp_skb.direction != AEGEAN_CGRP_SKB_EGRESS)
		return -EINVAL;
	if (desc->cgrp_skb.cgrp_flags & ~AEGEAN_CGRP_F_SUBTREE)
		return -EINVAL;
	return 0;
}

static int cgrp_skb_init_cb(struct aegean_active_cb *cb,
			    const struct aegean_hook_desc *desc)
{
	cb->cgrp_skb.on_skb = desc->cgrp_skb.on_skb;
	return 0;
}

static int cgrp_skb_init_slot(struct aegean_slot *slot,
			      const struct aegean_hook_desc *desc)
{
	slot->target_cgrp_id = desc->cgrp_skb.cgroup_id;
	slot->target_flags   = desc->cgrp_skb.cgrp_flags;
	slot->l4_proto       = desc->cgrp_skb.direction;
	return 0;
}

static bool cgrp_skb_target_matches(const struct aegean_slot *slot,
				    const struct aegean_hook_desc *desc)
{
	return slot->target_cgrp_id == desc->cgrp_skb.cgroup_id &&
	       slot->target_flags == desc->cgrp_skb.cgrp_flags &&
	       slot->l4_proto == desc->cgrp_skb.direction;
}

static void cgrp_skb_format_target(const struct aegean_slot *slot,
				   struct seq_file *m)
{
	seq_printf(m, "dir=%s cgrp=%llu",
		   slot->l4_proto == AEGEAN_CGRP_SKB_INGRESS ? "IN" : "OUT",
		   slot->target_cgrp_id);
}

static int cgrp_skb_attach(struct aegean_slot *slot)
{
	struct aegean_cgrp_skb_entry *e;
	struct list_head *head = (slot->l4_proto == AEGEAN_CGRP_SKB_INGRESS) ?
				 &cgrp_skb_in_list : &cgrp_skb_out_list;
	int err = 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	e->slot           = slot;
	e->target_cgrp_id = slot->target_cgrp_id;
	e->cgrp_flags     = slot->target_flags;
	e->direction      = slot->l4_proto;

	if (e->target_cgrp_id && (e->cgrp_flags & AEGEAN_CGRP_F_SUBTREE)) {
		e->target_cgrp = cgroup_get_from_id(e->target_cgrp_id);
		if (IS_ERR(e->target_cgrp)) {
			err = PTR_ERR(e->target_cgrp);
			kfree(e);
			return err;
		}
	}

	mutex_lock(&cgrp_skb_mutex);
	if (cgrp_skb_users == 0) {
		err = register_pernet_subsys(&cgrp_skb_pernet_ops);
		if (err) {
			mutex_unlock(&cgrp_skb_mutex);
			if (e->target_cgrp)
				cgroup_put(e->target_cgrp);
			kfree(e);
			return err;
		}
	}
	cgrp_skb_users++;
	list_add_tail_rcu(&e->list, head);
	slot->backend_priv = e;
	mutex_unlock(&cgrp_skb_mutex);
	return 0;
}

static void cgrp_skb_detach(struct aegean_slot *slot)
{
	struct aegean_cgrp_skb_entry *e = slot->backend_priv;

	if (!e)
		return;

	mutex_lock(&cgrp_skb_mutex);
	list_del_rcu(&e->list);
	slot->backend_priv = NULL;
	cgrp_skb_users--;
	if (cgrp_skb_users == 0)
		unregister_pernet_subsys(&cgrp_skb_pernet_ops);
	mutex_unlock(&cgrp_skb_mutex);

	synchronize_rcu();
	if (e->target_cgrp)
		cgroup_put(e->target_cgrp);
	kfree_rcu(e, rcu);
}

static void cgrp_skb_dump(struct seq_file *m)
{
	seq_puts(m, "[Cgroup SKB Backend]\n");
	seq_printf(m, "  active_slots=%-6d hits=%-10lld drops=%lld\n",
		   cgrp_skb_users,
		   atomic64_read(&stat_cgrp_skb_hits),
		   atomic64_read(&stat_cgrp_skb_drops));
}

static const struct aegean_backend_ops cgrp_skb_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_CGRP_SKB,
	.name           = "CGRP_SKB",
	.validate       = cgrp_skb_validate,
	.init_cb        = cgrp_skb_init_cb,
	.init_slot      = cgrp_skb_init_slot,
	.target_matches = cgrp_skb_target_matches,
	.attach         = cgrp_skb_attach,
	.detach         = cgrp_skb_detach,
	.format_target  = cgrp_skb_format_target,
	.dump           = cgrp_skb_dump,
};

/* ==================== 2. AEGEAN_HOOK_CGRP_SOCK ==================== */

struct aegean_cgrp_sock_entry {
	struct list_head    list;
	struct rcu_head     rcu;
	struct aegean_slot *slot;
	u64                 target_cgrp_id;
	u32                 op_mask;
	u32                 cgrp_flags;
	struct cgroup      *target_cgrp;
};

static DEFINE_MUTEX(cgrp_sock_mutex);
static LIST_HEAD(cgrp_sock_list);
static int cgrp_sock_users;

/* Saved original tcp_prot / udp_prot methods */
static int  (*orig_tcp_init)(struct sock *sk);
static void (*orig_tcp_destroy)(struct sock *sk);
static int  (*orig_tcp_connect)(struct sock *sk, struct sockaddr_unsized *uaddr,
				int addr_len);
static int  (*orig_tcp_setsockopt)(struct sock *sk, int level, int optname,
				   sockptr_t optval, unsigned int optlen);
static int  (*orig_tcp_getsockopt)(struct sock *sk, int level, int optname,
				   char __user *optval, int __user *option);

static int  (*orig_udp_init)(struct sock *sk);
static void (*orig_udp_destroy)(struct sock *sk);
static int  (*orig_udp_connect)(struct sock *sk, struct sockaddr_unsized *uaddr,
				int addr_len);
static int  (*orig_udp_setsockopt)(struct sock *sk, int level, int optname,
				   sockptr_t optval, unsigned int optlen);
static int  (*orig_udp_getsockopt)(struct sock *sk, int level, int optname,
				   char __user *optval, int __user *option);

static int aegean_cgrp_sock_dispatch(struct aegean_cgrp_sock_ctx *ctx)
{
	struct aegean_cgrp_sock_entry *e;
	struct cgroup *cur_cgrp;
	u64 cur_cgrp_id = 0;
	u32 op_bit = 1U << ctx->op;
	int ret = 0;

	rcu_read_lock();
	cur_cgrp = aegean_get_cur_cgrp_rcu(ctx->sk, &cur_cgrp_id);
	ctx->cgroup_id  = cur_cgrp_id;
	ctx->netns_inum = ctx->sk ? sock_net(ctx->sk)->ns.inum :
				    aegean_current_netns_inum();

	list_for_each_entry_rcu(e, &cgrp_sock_list, list) {
		struct aegean_cb_chain *chain;
		u32 i;

		if (e->op_mask && !(e->op_mask & op_bit))
			continue;
		if (!aegean_cgrp_match(cur_cgrp, cur_cgrp_id,
				       e->target_cgrp_id, e->cgrp_flags,
				       e->target_cgrp))
			continue;

		chain = aegean_slot_get_chain_rcu(e->slot);
		if (!chain)
			continue;

		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (!cb->cgrp_sock.on_op ||
			    !aegean_scope_matches_net(&cb->scope,
						      ctx->netns_inum,
						      ctx->sk)) {
				aegean_cb_put(cb);
				continue;
			}

			aegean_slot_inc_calls(e->slot);
			atomic64_inc(&stat_cgrp_sock_ops);
			ret = cb->cgrp_sock.on_op(ctx, cb->priv);
			aegean_cb_put(cb);
			if (ret < 0) {
				atomic64_inc(&stat_cgrp_sock_blocks);
				rcu_read_unlock();
				return ret;
			}
			if (ctx->handled) {
				rcu_read_unlock();
				return 0;
			}
		}
	}
	rcu_read_unlock();
	return 0;
}

static int aegean_wrap_init(struct sock *sk, u8 proto,
			    int (*orig)(struct sock *))
{
	struct aegean_cgrp_sock_ctx ctx = {
		.sk       = sk,
		.op       = AEGEAN_CGRP_SOCK_CREATE,
		.protocol = proto,
	};
	int err = aegean_cgrp_sock_dispatch(&ctx);

	if (err < 0)
		return err;
	return orig ? orig(sk) : 0;
}

static void aegean_wrap_destroy(struct sock *sk, u8 proto,
				void (*orig)(struct sock *))
{
	struct aegean_cgrp_sock_ctx ctx = {
		.sk       = sk,
		.op       = AEGEAN_CGRP_SOCK_RELEASE,
		.protocol = proto,
	};

	aegean_cgrp_sock_dispatch(&ctx);
	if (orig)
		orig(sk);
}

static int aegean_wrap_connect(struct sock *sk, struct sockaddr_unsized *uaddr,
			       int addr_len, u8 proto,
			       int (*orig)(struct sock *,
					   struct sockaddr_unsized *, int))
{
	struct aegean_cgrp_sock_ctx ctx = {
		.sk       = sk,
		.op       = AEGEAN_CGRP_SOCK_CONNECT,
		.protocol = proto,
	};
	struct sockaddr_in *sin = NULL;
	int err;

	if (uaddr && addr_len >= (int)sizeof(struct sockaddr_in)) {
		sin = (struct sockaddr_in *)uaddr;
		if (sin->sin_family == AF_INET) {
			ctx.daddr = sin->sin_addr.s_addr;
			ctx.dport = sin->sin_port;
		} else {
			sin = NULL;
		}
	}

	err = aegean_cgrp_sock_dispatch(&ctx);
	if (err < 0)
		return err;

	if (ctx.addr_modified && sin) {
		sin->sin_addr.s_addr = ctx.daddr;
		sin->sin_port        = ctx.dport;
	}
	return orig(sk, uaddr, addr_len);
}

static int aegean_wrap_setsockopt(struct sock *sk, int level, int optname,
				  sockptr_t optval, unsigned int optlen,
				  u8 proto,
				  int (*orig)(struct sock *, int, int,
					      sockptr_t, unsigned int))
{
	u8 kbuf[AEGEAN_SOCKOPT_MAX];
	unsigned int copy_len = min_t(unsigned int, optlen, sizeof(kbuf));
	struct aegean_cgrp_sock_ctx ctx = {
		.sk       = sk,
		.op       = AEGEAN_CGRP_SOCK_SETSOCKOPT,
		.protocol = proto,
		.level    = level,
		.optname  = optname,
		.optval   = copy_len ? kbuf : NULL,
		.optlen   = copy_len,
	};
	int err;

	if (copy_len > 0 && copy_from_sockptr(kbuf, optval, copy_len) != 0)
		return -EFAULT;

	err = aegean_cgrp_sock_dispatch(&ctx);
	if (err < 0)
		return err;
	if (ctx.handled)
		return 0;

	if (ctx.opt_modified && ctx.optlen <= sizeof(kbuf))
		return orig(sk, level, optname, KERNEL_SOCKPTR(kbuf),
			    ctx.optlen);

	return orig(sk, level, optname, optval, optlen);
}

static int aegean_wrap_getsockopt(struct sock *sk, int level, int optname,
				  char __user *optval, int __user *option,
				  u8 proto,
				  int (*orig)(struct sock *, int, int,
					      char __user *, int __user *))
{
	struct aegean_cgrp_sock_ctx ctx = {
		.sk       = sk,
		.op       = AEGEAN_CGRP_SOCK_GETSOCKOPT,
		.protocol = proto,
		.level    = level,
		.optname  = optname,
	};
	int err = aegean_cgrp_sock_dispatch(&ctx);

	if (err < 0)
		return err;
	return orig(sk, level, optname, optval, option);
}

/* Concrete tcp_prot / udp_prot wrappers */
static int aegean_tcp_init_w(struct sock *sk)
{
	return aegean_wrap_init(sk, IPPROTO_TCP, orig_tcp_init);
}
static void aegean_tcp_destroy_w(struct sock *sk)
{
	aegean_wrap_destroy(sk, IPPROTO_TCP, orig_tcp_destroy);
}
static int aegean_tcp_connect_w(struct sock *sk, struct sockaddr_unsized *uaddr,
				int addr_len)
{
	return aegean_wrap_connect(sk, uaddr, addr_len, IPPROTO_TCP,
				   orig_tcp_connect);
}
static int aegean_tcp_setsockopt_w(struct sock *sk, int level, int optname,
				   sockptr_t optval, unsigned int optlen)
{
	return aegean_wrap_setsockopt(sk, level, optname, optval, optlen,
				      IPPROTO_TCP, orig_tcp_setsockopt);
}
static int aegean_tcp_getsockopt_w(struct sock *sk, int level, int optname,
				   char __user *optval, int __user *option)
{
	return aegean_wrap_getsockopt(sk, level, optname, optval, option,
				      IPPROTO_TCP, orig_tcp_getsockopt);
}

static int aegean_udp_init_w(struct sock *sk)
{
	return aegean_wrap_init(sk, IPPROTO_UDP, orig_udp_init);
}
static void aegean_udp_destroy_w(struct sock *sk)
{
	aegean_wrap_destroy(sk, IPPROTO_UDP, orig_udp_destroy);
}
static int aegean_udp_connect_w(struct sock *sk, struct sockaddr_unsized *uaddr,
				int addr_len)
{
	return aegean_wrap_connect(sk, uaddr, addr_len, IPPROTO_UDP,
				   orig_udp_connect);
}
static int aegean_udp_setsockopt_w(struct sock *sk, int level, int optname,
				   sockptr_t optval, unsigned int optlen)
{
	return aegean_wrap_setsockopt(sk, level, optname, optval, optlen,
				      IPPROTO_UDP, orig_udp_setsockopt);
}
static int aegean_udp_getsockopt_w(struct sock *sk, int level, int optname,
				   char __user *optval, int __user *option)
{
	return aegean_wrap_getsockopt(sk, level, optname, optval, option,
				      IPPROTO_UDP, orig_udp_getsockopt);
}

static void cgrp_sock_install_prots_locked(void)
{
	orig_tcp_init       = tcp_prot.init;
	orig_tcp_destroy    = tcp_prot.destroy;
	orig_tcp_connect    = tcp_prot.connect;
	orig_tcp_setsockopt = tcp_prot.setsockopt;
	orig_tcp_getsockopt = tcp_prot.getsockopt;

	orig_udp_init       = udp_prot.init;
	orig_udp_destroy    = udp_prot.destroy;
	orig_udp_connect    = udp_prot.connect;
	orig_udp_setsockopt = udp_prot.setsockopt;
	orig_udp_getsockopt = udp_prot.getsockopt;

	WRITE_ONCE(tcp_prot.init,       aegean_tcp_init_w);
	WRITE_ONCE(tcp_prot.destroy,    aegean_tcp_destroy_w);
	WRITE_ONCE(tcp_prot.connect,    aegean_tcp_connect_w);
	WRITE_ONCE(tcp_prot.setsockopt, aegean_tcp_setsockopt_w);
	WRITE_ONCE(tcp_prot.getsockopt, aegean_tcp_getsockopt_w);

	WRITE_ONCE(udp_prot.init,       aegean_udp_init_w);
	WRITE_ONCE(udp_prot.destroy,    aegean_udp_destroy_w);
	WRITE_ONCE(udp_prot.connect,    aegean_udp_connect_w);
	WRITE_ONCE(udp_prot.setsockopt, aegean_udp_setsockopt_w);
	WRITE_ONCE(udp_prot.getsockopt, aegean_udp_getsockopt_w);
}

static void cgrp_sock_restore_prots_locked(void)
{
	WRITE_ONCE(tcp_prot.init,       orig_tcp_init);
	WRITE_ONCE(tcp_prot.destroy,    orig_tcp_destroy);
	WRITE_ONCE(tcp_prot.connect,    orig_tcp_connect);
	WRITE_ONCE(tcp_prot.setsockopt, orig_tcp_setsockopt);
	WRITE_ONCE(tcp_prot.getsockopt, orig_tcp_getsockopt);

	WRITE_ONCE(udp_prot.init,       orig_udp_init);
	WRITE_ONCE(udp_prot.destroy,    orig_udp_destroy);
	WRITE_ONCE(udp_prot.connect,    orig_udp_connect);
	WRITE_ONCE(udp_prot.setsockopt, orig_udp_setsockopt);
	WRITE_ONCE(udp_prot.getsockopt, orig_udp_getsockopt);
}

static int cgrp_sock_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->cgrp_sock.on_op)
		return -EINVAL;
	if (desc->cgrp_sock.cgrp_flags & ~AEGEAN_CGRP_F_SUBTREE)
		return -EINVAL;
	return 0;
}

static int cgrp_sock_init_cb(struct aegean_active_cb *cb,
			     const struct aegean_hook_desc *desc)
{
	cb->cgrp_sock.on_op = desc->cgrp_sock.on_op;
	return 0;
}

static int cgrp_sock_init_slot(struct aegean_slot *slot,
			       const struct aegean_hook_desc *desc)
{
	slot->target_cgrp_id = desc->cgrp_sock.cgroup_id;
	slot->target_mask    = desc->cgrp_sock.op_mask;
	slot->target_flags   = desc->cgrp_sock.cgrp_flags;
	return 0;
}

static bool cgrp_sock_target_matches(const struct aegean_slot *slot,
				     const struct aegean_hook_desc *desc)
{
	return slot->target_cgrp_id == desc->cgrp_sock.cgroup_id &&
	       slot->target_mask == desc->cgrp_sock.op_mask &&
	       slot->target_flags == desc->cgrp_sock.cgrp_flags;
}

static void cgrp_sock_format_target(const struct aegean_slot *slot,
				    struct seq_file *m)
{
	seq_printf(m, "cgrp=%llu m=0x%x",
		   slot->target_cgrp_id, slot->target_mask);
}

static int cgrp_sock_attach(struct aegean_slot *slot)
{
	struct aegean_cgrp_sock_entry *e;
	int err;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	e->slot           = slot;
	e->target_cgrp_id = slot->target_cgrp_id;
	e->op_mask        = slot->target_mask;
	e->cgrp_flags     = slot->target_flags;

	if (e->target_cgrp_id && (e->cgrp_flags & AEGEAN_CGRP_F_SUBTREE)) {
		e->target_cgrp = cgroup_get_from_id(e->target_cgrp_id);
		if (IS_ERR(e->target_cgrp)) {
			err = PTR_ERR(e->target_cgrp);
			kfree(e);
			return err;
		}
	}

	mutex_lock(&cgrp_sock_mutex);
	if (cgrp_sock_users == 0)
		cgrp_sock_install_prots_locked();
	cgrp_sock_users++;
	list_add_tail_rcu(&e->list, &cgrp_sock_list);
	slot->backend_priv = e;
	mutex_unlock(&cgrp_sock_mutex);
	return 0;
}

static void cgrp_sock_detach(struct aegean_slot *slot)
{
	struct aegean_cgrp_sock_entry *e = slot->backend_priv;

	if (!e)
		return;

	mutex_lock(&cgrp_sock_mutex);
	list_del_rcu(&e->list);
	slot->backend_priv = NULL;
	cgrp_sock_users--;
	if (cgrp_sock_users == 0)
		cgrp_sock_restore_prots_locked();
	mutex_unlock(&cgrp_sock_mutex);

	synchronize_rcu();
	if (e->target_cgrp)
		cgroup_put(e->target_cgrp);
	kfree_rcu(e, rcu);
}

static void cgrp_sock_dump(struct seq_file *m)
{
	seq_puts(m, "[Cgroup Sock/Addr/Sockopt Backend]\n");
	seq_printf(m, "  active_slots=%-6d ops=%-10lld blocks=%lld\n",
		   cgrp_sock_users,
		   atomic64_read(&stat_cgrp_sock_ops),
		   atomic64_read(&stat_cgrp_sock_blocks));
}

static const struct aegean_backend_ops cgrp_sock_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_CGRP_SOCK,
	.name           = "CGRP_SOCK",
	.validate       = cgrp_sock_validate,
	.init_cb        = cgrp_sock_init_cb,
	.init_slot      = cgrp_sock_init_slot,
	.target_matches = cgrp_sock_target_matches,
	.attach         = cgrp_sock_attach,
	.detach         = cgrp_sock_detach,
	.format_target  = cgrp_sock_format_target,
	.dump           = cgrp_sock_dump,
};

/* ==================== 3. AEGEAN_HOOK_SEC_FS (fsnotify perm -EPERM) ==================== */

#define AEGEAN_VALID_FS_MASK \
	(AEGEAN_FS_OPEN_PERM | AEGEAN_FS_ACCESS_PERM | AEGEAN_FS_EXEC_PERM)

struct aegean_fsn_mark {
	struct fsnotify_mark mark;
	struct aegean_slot  *slot;
	u64                  target_cgrp_id;
	u32                  cgrp_flags;
	struct cgroup       *target_cgrp;
	bool                 closing;
};

struct aegean_sec_fs_priv {
	struct path            path;
	struct fsnotify_group *group;
	struct aegean_fsn_mark *fm;
};

static atomic_t fsn_live_marks = ATOMIC_INIT(0);
static DECLARE_WAIT_QUEUE_HEAD(fsn_free_wq);

static void aegean_fsn_free_mark(struct fsnotify_mark *mark)
{
	struct aegean_fsn_mark *fm =
		container_of(mark, struct aegean_fsn_mark, mark);

	if (fm->target_cgrp)
		cgroup_put(fm->target_cgrp);
	kfree(fm);
	if (atomic_dec_and_test(&fsn_live_marks))
		wake_up(&fsn_free_wq);
}

static int aegean_fsn_handle_event(struct fsnotify_group *group, u32 mask,
				   const void *data, int data_type,
				   struct inode *dir,
				   const struct qstr *file_name, u32 cookie,
				   struct fsnotify_iter_info *iter_info)
{
	struct fsnotify_mark *mark = NULL;
	struct aegean_fsn_mark *fm;
	struct aegean_cb_chain *chain;
	const struct path *p;
	struct inode *inode;
	struct cgroup *cur_cgrp;
	u64 cur_cgrp_id = 0;
	char path_buf[256];
	const char *resolved = "";
	struct aegean_sec_fs_ctx ctx = { 0 };
	u32 i;
	int ret = 0;

	if (iter_info->marks[FSNOTIFY_ITER_TYPE_INODE])
		mark = iter_info->marks[FSNOTIFY_ITER_TYPE_INODE];
	else if (iter_info->marks[FSNOTIFY_ITER_TYPE_SB])
		mark = iter_info->marks[FSNOTIFY_ITER_TYPE_SB];
	if (unlikely(!mark))
		return 0;

	fm = container_of(mark, struct aegean_fsn_mark, mark);
	if (unlikely(READ_ONCE(fm->closing) || !fm->slot))
		return 0;

	rcu_read_lock();
	cur_cgrp = aegean_get_cur_cgrp_rcu(NULL, &cur_cgrp_id);
	if (!aegean_cgrp_match(cur_cgrp, cur_cgrp_id, fm->target_cgrp_id,
			       fm->cgrp_flags, fm->target_cgrp)) {
		rcu_read_unlock();
		return 0;
	}
	rcu_read_unlock();

	p     = fsnotify_data_path(data, data_type);
	inode = fsnotify_data_inode(data, data_type);
	if (p) {
		char *s = d_path(p, path_buf, sizeof(path_buf));

		if (!IS_ERR(s))
			resolved = s;
	}

	if (mask & FS_OPEN_PERM)
		ctx.event_mask |= AEGEAN_FS_OPEN_PERM;
	if (mask & FS_ACCESS_PERM)
		ctx.event_mask |= AEGEAN_FS_ACCESS_PERM;
	if (mask & FS_OPEN_EXEC_PERM)
		ctx.event_mask |= AEGEAN_FS_EXEC_PERM;

	ctx.path       = resolved;
	ctx.i_mode     = inode ? inode->i_mode : 0;
	ctx.dev_major  = inode ? MAJOR(inode->i_rdev) : 0;
	ctx.dev_minor  = inode ? MINOR(inode->i_rdev) : 0;
	ctx.uid        = from_kuid_munged(&init_user_ns, current_uid());
	ctx.pid        = current ? (u32)current->pid : 0;
	ctx.cgroup_id  = cur_cgrp_id;
	ctx.netns_inum = aegean_current_netns_inum();

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(fm->slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (!cb->sec_fs.on_perm ||
			    !aegean_scope_matches_current(&cb->scope)) {
				aegean_cb_put(cb);
				continue;
			}

			aegean_slot_inc_calls(fm->slot);
			atomic64_inc(&stat_sec_fs_checks);
			ret = cb->sec_fs.on_perm(&ctx, cb->priv);
			aegean_cb_put(cb);
			if (ret < 0) {
				atomic64_inc(&stat_sec_fs_denies);
				break;
			}
		}
	}
	rcu_read_unlock();
	return ret;
}

static const struct fsnotify_ops aegean_fsn_ops = {
	.handle_event = aegean_fsn_handle_event,
	.free_mark    = aegean_fsn_free_mark,
};

static u32 sec_fs_to_fsn_mask(u32 mask)
{
	u32 m = 0;

	if (mask & AEGEAN_FS_OPEN_PERM)
		m |= FS_OPEN_PERM;
	if (mask & AEGEAN_FS_ACCESS_PERM)
		m |= FS_ACCESS_PERM;
	if (mask & AEGEAN_FS_EXEC_PERM)
		m |= FS_OPEN_EXEC_PERM;
	return m;
}

static int sec_fs_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->sec_fs.path || !desc->sec_fs.path[0] ||
	    !desc->sec_fs.on_perm)
		return -EINVAL;
	if (strnlen(desc->sec_fs.path, 128) >= 128)
		return -ENAMETOOLONG;
	if (desc->sec_fs.mask == 0 ||
	    (desc->sec_fs.mask & ~AEGEAN_VALID_FS_MASK))
		return -EINVAL;
	if (desc->sec_fs.cgrp_flags & ~AEGEAN_CGRP_F_SUBTREE)
		return -EINVAL;
	return 0;
}

static int sec_fs_init_cb(struct aegean_active_cb *cb,
			  const struct aegean_hook_desc *desc)
{
	cb->sec_fs.on_perm = desc->sec_fs.on_perm;
	return 0;
}

static int sec_fs_init_slot(struct aegean_slot *slot,
			    const struct aegean_hook_desc *desc)
{
	strscpy(slot->target_sym, desc->sec_fs.path, sizeof(slot->target_sym));
	slot->target_mask     = desc->sec_fs.mask;
	slot->target_watch_sb = desc->sec_fs.watch_sb;
	slot->target_cgrp_id  = desc->sec_fs.cgroup_id;
	slot->target_flags    = desc->sec_fs.cgrp_flags;
	return 0;
}

static bool sec_fs_target_matches(const struct aegean_slot *slot,
				  const struct aegean_hook_desc *desc)
{
	return desc->sec_fs.path &&
	       strcmp(slot->target_sym, desc->sec_fs.path) == 0 &&
	       slot->target_mask == desc->sec_fs.mask &&
	       slot->target_watch_sb == desc->sec_fs.watch_sb &&
	       slot->target_cgrp_id == desc->sec_fs.cgroup_id &&
	       slot->target_flags == desc->sec_fs.cgrp_flags;
}

static void sec_fs_format_target(const struct aegean_slot *slot,
				 struct seq_file *m)
{
	seq_printf(m, "fs=%-14s %s",
		   slot->target_sym, slot->target_watch_sb ? "sb" : "ino");
}

static int sec_fs_attach(struct aegean_slot *slot)
{
	struct aegean_sec_fs_priv *priv;
	struct aegean_fsn_mark *fm;
	struct fsnotify_group *group;
	void *obj;
	unsigned int obj_type;
	int err;

	priv = kzalloc(sizeof(*priv), GFP_KERNEL);
	if (!priv)
		return -ENOMEM;

	err = kern_path(slot->target_sym, LOOKUP_FOLLOW, &priv->path);
	if (err) {
		kfree(priv);
		return err;
	}

	group = fsnotify_alloc_group(&aegean_fsn_ops, 0);
	if (IS_ERR(group)) {
		err = PTR_ERR(group);
		path_put(&priv->path);
		kfree(priv);
		return err;
	}
	group->priority = FSNOTIFY_PRIO_CONTENT;

	fm = kzalloc(sizeof(*fm), GFP_KERNEL);
	if (!fm) {
		fsnotify_put_group(group);
		path_put(&priv->path);
		kfree(priv);
		return -ENOMEM;
	}

	fm->slot           = slot;
	fm->target_cgrp_id = slot->target_cgrp_id;
	fm->cgrp_flags     = slot->target_flags;
	if (fm->target_cgrp_id && (fm->cgrp_flags & AEGEAN_CGRP_F_SUBTREE)) {
		fm->target_cgrp = cgroup_get_from_id(fm->target_cgrp_id);
		if (IS_ERR(fm->target_cgrp)) {
			err = PTR_ERR(fm->target_cgrp);
			kfree(fm);
			fsnotify_put_group(group);
			path_put(&priv->path);
			kfree(priv);
			return err;
		}
	}

	atomic_inc(&fsn_live_marks);
	fsnotify_init_mark(&fm->mark, group);
	fm->mark.mask = sec_fs_to_fsn_mask(slot->target_mask);

	if (slot->target_watch_sb) {
		obj      = priv->path.dentry->d_sb;
		obj_type = FSNOTIFY_OBJ_TYPE_SB;
	} else {
		obj      = d_inode(priv->path.dentry);
		obj_type = FSNOTIFY_OBJ_TYPE_INODE;
	}

	err = fsnotify_add_mark(&fm->mark, obj, obj_type, 0);
	if (err) {
		fsnotify_put_mark(&fm->mark);
		fsnotify_put_group(group);
		path_put(&priv->path);
		kfree(priv);
		return err;
	}

	priv->group        = group;
	priv->fm           = fm;
	slot->backend_priv = priv;
	return 0;
}

static void sec_fs_detach(struct aegean_slot *slot)
{
	struct aegean_sec_fs_priv *priv = slot->backend_priv;

	if (!priv)
		return;
	slot->backend_priv = NULL;

	WRITE_ONCE(priv->fm->closing, true);
	fsnotify_destroy_mark(&priv->fm->mark, priv->group);
	fsnotify_put_mark(&priv->fm->mark);
	fsnotify_put_group(priv->group);
	path_put(&priv->path);
	synchronize_rcu();
	kfree(priv);
}

static void sec_fs_dump(struct seq_file *m)
{
	seq_puts(m, "[Security FS (fsnotify) Backend]\n");
	seq_printf(m, "  live_marks=%-6d checks=%-10lld denies=%lld\n",
		   atomic_read(&fsn_live_marks),
		   atomic64_read(&stat_sec_fs_checks),
		   atomic64_read(&stat_sec_fs_denies));
}

static const struct aegean_backend_ops sec_fs_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_SEC_FS,
	.name           = "SEC_FS",
	.validate       = sec_fs_validate,
	.init_cb        = sec_fs_init_cb,
	.init_slot      = sec_fs_init_slot,
	.target_matches = sec_fs_target_matches,
	.attach         = sec_fs_attach,
	.detach         = sec_fs_detach,
	.format_target  = sec_fs_format_target,
	.dump           = sec_fs_dump,
};

/* ==================== Init / Exit ==================== */

int aegean_sec_init(void)
{
	int err;

	err = aegean_backend_register(&cgrp_skb_backend);
	if (err)
		return err;

	err = aegean_backend_register(&cgrp_sock_backend);
	if (err)
		goto err_sock;

	err = aegean_backend_register(&sec_fs_backend);
	if (err)
		goto err_fs;

	return 0;

err_fs:
	aegean_backend_unregister(AEGEAN_HOOK_CGRP_SOCK);
err_sock:
	aegean_backend_unregister(AEGEAN_HOOK_CGRP_SKB);
	return err;
}

void aegean_sec_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_SEC_FS);
	aegean_backend_unregister(AEGEAN_HOOK_CGRP_SOCK);
	aegean_backend_unregister(AEGEAN_HOOK_CGRP_SKB);
	wait_event(fsn_free_wq, atomic_read(&fsn_live_marks) == 0);
	rcu_barrier();
}
