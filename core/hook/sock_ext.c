// SPDX-License-Identifier: GPL-2.0
/*
 * Extended stock-kernel socket hooks:
 * - AEGEAN_HOOK_SOCK_OPS    (kprobe on tcp_set_state)
 * - AEGEAN_HOOK_SOCK_FILTER (pernet NFPROTO_INET NF_INET_LOCAL_IN)
 * - AEGEAN_HOOK_REUSEPORT   (pernet UDP SO_REUSEPORT custom steering)
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <net/inet_sock.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/sock_reuseport.h>
#include <net/tcp.h>
#include <net/udp.h>

#include "internal.h"

/* ==================== 1. AEGEAN_HOOK_SOCK_OPS ==================== */

struct aegean_sock_ops_entry {
	struct list_head    list;
	struct rcu_head     rcu;
	u16                 port;
	struct aegean_slot *slot;
};

static DEFINE_MUTEX(sock_ops_mutex);
static LIST_HEAD(sock_ops_list);
static int sock_ops_users;
static struct kprobe kp_tcp_set_state;
static atomic64_t stat_sock_ops_events = ATOMIC64_INIT(0);

static int aegean_kp_tcp_set_state(struct kprobe *p, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	int new_state   = (int)regs_get_kernel_argument(regs, 1);
	struct aegean_sock_ops_entry *e;
	struct aegean_sock_ops_ctx ctx = { 0 };
	u16 lport, dport_h;

	if (unlikely(!sk))
		return 0;
	if (sk->sk_family != AF_INET && sk->sk_family != AF_INET6)
		return 0;

	lport   = inet_sk(sk)->inet_num;
	dport_h = ntohs(inet_sk(sk)->inet_dport);

	ctx.sk         = sk;
	ctx.old_state  = sk->sk_state;
	ctx.new_state  = new_state;
	ctx.family     = sk->sk_family;
	ctx.sport      = htons(lport);
	ctx.dport      = inet_sk(sk)->inet_dport;
	ctx.netns_inum = sock_net(sk)->ns.inum;
	if (sk->sk_family == AF_INET) {
		ctx.saddr = inet_sk(sk)->inet_saddr;
		ctx.daddr = inet_sk(sk)->inet_daddr;
	}
	if (sk->sk_protocol == IPPROTO_TCP) {
		const struct tcp_sock *tp = tcp_sk(sk);

		ctx.srtt_us  = tp->srtt_us >> 3;
		ctx.snd_cwnd = tp->snd_cwnd;
	}

	rcu_read_lock();
	list_for_each_entry_rcu(e, &sock_ops_list, list) {
		struct aegean_cb_chain *chain;
		u32 i;

		if (e->port != 0 && e->port != lport && e->port != dport_h)
			continue;

		chain = aegean_slot_get_chain_rcu(e->slot);
		if (!chain)
			continue;

		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (cb->sock_ops.on_state &&
			    aegean_scope_matches_sock(&cb->scope, sk)) {
				aegean_slot_inc_calls(e->slot);
				atomic64_inc(&stat_sock_ops_events);
				cb->sock_ops.on_state(&ctx, cb->priv);
			}
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
	return 0;
}

static int sock_ops_validate(const struct aegean_hook_desc *desc)
{
	return desc->sock_ops.on_state ? 0 : -EINVAL;
}

static int sock_ops_init_cb(struct aegean_active_cb *cb,
			    const struct aegean_hook_desc *desc)
{
	cb->sock_ops.on_state = desc->sock_ops.on_state;
	return 0;
}

static int sock_ops_init_slot(struct aegean_slot *slot,
			      const struct aegean_hook_desc *desc)
{
	slot->port = desc->sock_ops.port;
	return 0;
}

static bool sock_ops_target_matches(const struct aegean_slot *slot,
				    const struct aegean_hook_desc *desc)
{
	return slot->port == desc->sock_ops.port;
}

static void sock_ops_format_target(const struct aegean_slot *slot,
				   struct seq_file *m)
{
	seq_printf(m, "port=%-6u", slot->port);
}

static int sock_ops_attach(struct aegean_slot *slot)
{
	struct aegean_sock_ops_entry *e;
	int err = 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	mutex_lock(&sock_ops_mutex);
	if (sock_ops_users == 0) {
		memset(&kp_tcp_set_state, 0, sizeof(kp_tcp_set_state));
		kp_tcp_set_state.symbol_name = "tcp_set_state";
		kp_tcp_set_state.pre_handler = aegean_kp_tcp_set_state;
		err = register_kprobe(&kp_tcp_set_state);
		if (err) {
			mutex_unlock(&sock_ops_mutex);
			kfree(e);
			return err;
		}
	}
	sock_ops_users++;
	e->port = slot->port;
	e->slot = slot;
	list_add_tail_rcu(&e->list, &sock_ops_list);
	slot->backend_priv = e;
	mutex_unlock(&sock_ops_mutex);
	return 0;
}

static void sock_ops_detach(struct aegean_slot *slot)
{
	struct aegean_sock_ops_entry *e = slot->backend_priv;

	if (!e)
		return;

	mutex_lock(&sock_ops_mutex);
	list_del_rcu(&e->list);
	slot->backend_priv = NULL;
	sock_ops_users--;
	if (sock_ops_users == 0)
		unregister_kprobe(&kp_tcp_set_state);
	mutex_unlock(&sock_ops_mutex);

	synchronize_rcu();
	kfree_rcu(e, rcu);
}

static void sock_ops_dump(struct seq_file *m)
{
	seq_puts(m, "[SOCK_OPS Backend]\n");
	seq_printf(m, "  active_slots=%-6d events=%lld\n",
		   sock_ops_users, atomic64_read(&stat_sock_ops_events));
}

static const struct aegean_backend_ops sock_ops_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_SOCK_OPS,
	.name           = "SOCK_OPS",
	.validate       = sock_ops_validate,
	.init_cb        = sock_ops_init_cb,
	.init_slot      = sock_ops_init_slot,
	.target_matches = sock_ops_target_matches,
	.attach         = sock_ops_attach,
	.detach         = sock_ops_detach,
	.format_target  = sock_ops_format_target,
	.dump           = sock_ops_dump,
};

/* ==================== 2. AEGEAN_HOOK_SOCK_FILTER ==================== */

struct aegean_sock_filter_entry {
	struct list_head    list;
	struct rcu_head     rcu;
	u16                 port;
	u8                  l4_proto;
	struct aegean_slot *slot;
};

static DEFINE_MUTEX(sock_filter_mutex);
static LIST_HEAD(sock_filter_list);
static int sock_filter_users;
static atomic64_t stat_sock_filter_hits  = ATOMIC64_INIT(0);
static atomic64_t stat_sock_filter_drops = ATOMIC64_INIT(0);

static unsigned int aegean_sock_filter_nf(void *priv, struct sk_buff *skb,
					  const struct nf_hook_state *state)
{
	struct aegean_sock_filter_ctx ctx = { 0 };
	struct aegean_sock_filter_entry *e;
	u16 dport_h = 0;

	if (unlikely(!skb || !state || !state->net))
		return NF_ACCEPT;

	ctx.skb        = skb;
	ctx.pf         = state->pf;
	ctx.netns_inum = state->net->ns.inum;

	if (state->pf == NFPROTO_IPV4) {
		const struct iphdr *iph = ip_hdr(skb);

		if (!iph || iph->version != 4)
			return NF_ACCEPT;
		ctx.l4_proto = iph->protocol;
		ctx.saddr    = iph->saddr;
		ctx.daddr    = iph->daddr;
		if (ctx.l4_proto == IPPROTO_TCP || ctx.l4_proto == IPPROTO_UDP) {
			__be16 ports[2];

			if (skb_copy_bits(skb, iph->ihl * 4, ports, sizeof(ports)) == 0) {
				ctx.sport = ports[0];
				ctx.dport = ports[1];
				dport_h   = ntohs(ports[1]);
			}
		}
	} else if (state->pf == NFPROTO_IPV6) {
		const struct ipv6hdr *ip6h = ipv6_hdr(skb);

		if (!ip6h)
			return NF_ACCEPT;
		ctx.l4_proto = ip6h->nexthdr;
		if (ctx.l4_proto == IPPROTO_TCP || ctx.l4_proto == IPPROTO_UDP) {
			__be16 ports[2];

			if (skb_copy_bits(skb, sizeof(*ip6h), ports, sizeof(ports)) == 0) {
				ctx.sport = ports[0];
				ctx.dport = ports[1];
				dport_h   = ntohs(ports[1]);
			}
		}
	}

	rcu_read_lock();
	list_for_each_entry_rcu(e, &sock_filter_list, list) {
		struct aegean_cb_chain *chain;
		u32 i;

		if (e->l4_proto != 0 && e->l4_proto != ctx.l4_proto)
			continue;
		if (e->port != 0 && e->port != dport_h)
			continue;

		chain = aegean_slot_get_chain_rcu(e->slot);
		if (!chain)
			continue;

		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];
			enum aegean_pkt_act act;

			if (!aegean_cb_tryget(cb))
				continue;
			if (!cb->sock_filter.on_pkt ||
			    !aegean_scope_matches_net(&cb->scope,
						      ctx.netns_inum, skb->sk)) {
				aegean_cb_put(cb);
				continue;
			}

			aegean_slot_inc_calls(e->slot);
			atomic64_inc(&stat_sock_filter_hits);
			act = cb->sock_filter.on_pkt(&ctx, cb->priv);
			aegean_cb_put(cb);

			if (act == AEGEAN_PKT_DROP) {
				rcu_read_unlock();
				atomic64_inc(&stat_sock_filter_drops);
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

static const struct nf_hook_ops sock_filter_nf_ops = {
	.hook     = aegean_sock_filter_nf,
	.pf       = NFPROTO_INET,
	.hooknum  = NF_INET_LOCAL_IN,
	.priority = NF_IP_PRI_FILTER - 10,
};

static int sock_filter_pernet_init(struct net *net)
{
	return nf_register_net_hook(net, &sock_filter_nf_ops);
}

static void sock_filter_pernet_exit(struct net *net)
{
	nf_unregister_net_hook(net, &sock_filter_nf_ops);
}

static struct pernet_operations sock_filter_pernet_ops = {
	.init = sock_filter_pernet_init,
	.exit = sock_filter_pernet_exit,
};

static int sock_filter_validate(const struct aegean_hook_desc *desc)
{
	return desc->sock_filter.on_pkt ? 0 : -EINVAL;
}

static int sock_filter_init_cb(struct aegean_active_cb *cb,
			       const struct aegean_hook_desc *desc)
{
	cb->sock_filter.on_pkt = desc->sock_filter.on_pkt;
	return 0;
}

static int sock_filter_init_slot(struct aegean_slot *slot,
				 const struct aegean_hook_desc *desc)
{
	slot->port     = desc->sock_filter.port;
	slot->l4_proto = desc->sock_filter.l4_proto;
	return 0;
}

static bool sock_filter_target_matches(const struct aegean_slot *slot,
				       const struct aegean_hook_desc *desc)
{
	return slot->port == desc->sock_filter.port &&
	       slot->l4_proto == desc->sock_filter.l4_proto;
}

static void sock_filter_format_target(const struct aegean_slot *slot,
				      struct seq_file *m)
{
	seq_printf(m, "port=%-5u p=%-3u", slot->port, slot->l4_proto);
}

static int sock_filter_attach(struct aegean_slot *slot)
{
	struct aegean_sock_filter_entry *e;
	int err = 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	mutex_lock(&sock_filter_mutex);
	if (sock_filter_users == 0) {
		err = register_pernet_subsys(&sock_filter_pernet_ops);
		if (err) {
			mutex_unlock(&sock_filter_mutex);
			kfree(e);
			return err;
		}
	}
	sock_filter_users++;
	e->port     = slot->port;
	e->l4_proto = slot->l4_proto;
	e->slot     = slot;
	list_add_tail_rcu(&e->list, &sock_filter_list);
	slot->backend_priv = e;
	mutex_unlock(&sock_filter_mutex);
	return 0;
}

static void sock_filter_detach(struct aegean_slot *slot)
{
	struct aegean_sock_filter_entry *e = slot->backend_priv;

	if (!e)
		return;

	mutex_lock(&sock_filter_mutex);
	list_del_rcu(&e->list);
	slot->backend_priv = NULL;
	sock_filter_users--;
	if (sock_filter_users == 0)
		unregister_pernet_subsys(&sock_filter_pernet_ops);
	mutex_unlock(&sock_filter_mutex);

	synchronize_rcu();
	kfree_rcu(e, rcu);
}

static void sock_filter_dump(struct seq_file *m)
{
	seq_puts(m, "[SOCK_FILTER Backend]\n");
	seq_printf(m, "  active_slots=%-6d hits=%-10lld drops=%lld\n",
		   sock_filter_users,
		   atomic64_read(&stat_sock_filter_hits),
		   atomic64_read(&stat_sock_filter_drops));
}

static const struct aegean_backend_ops sock_filter_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_SOCK_FILTER,
	.name           = "SOCK_FILTER",
	.validate       = sock_filter_validate,
	.init_cb        = sock_filter_init_cb,
	.init_slot      = sock_filter_init_slot,
	.target_matches = sock_filter_target_matches,
	.attach         = sock_filter_attach,
	.detach         = sock_filter_detach,
	.format_target  = sock_filter_format_target,
	.dump           = sock_filter_dump,
};

/* ==================== 3. AEGEAN_HOOK_REUSEPORT (UDP) ==================== */

#define AEGEAN_REUSEPORT_MAX_SOCKS	64

struct aegean_reuseport_entry {
	struct list_head    list;
	struct rcu_head     rcu;
	u16                 port;
	struct aegean_slot *slot;
};

static DEFINE_MUTEX(reuseport_mutex);
static LIST_HEAD(reuseport_list);
static int reuseport_users;
static atomic64_t stat_reuseport_steered = ATOMIC64_INIT(0);

static unsigned int aegean_reuseport_nf(void *priv, struct sk_buff *skb,
					const struct nf_hook_state *state)
{
	struct net *net = state->net;
	const struct iphdr *iph;
	struct udphdr uh_buf;
	const struct udphdr *uh;
	struct aegean_reuseport_entry *e, *matched = NULL;
	struct sock *socks[AEGEAN_REUSEPORT_MAX_SOCKS];
	struct udp_hslot *hslot;
	struct sock *sk;
	u16 dport_h;
	u32 ip_hdr_len, n = 0, i;
	int selected = -1;

	if (unlikely(!skb || !net || !net->ipv4.udp_table))
		return NF_ACCEPT;

	iph = ip_hdr(skb);
	if (unlikely(!iph || iph->version != 4 || iph->protocol != IPPROTO_UDP))
		return NF_ACCEPT;

	ip_hdr_len = iph->ihl * 4;
	uh = skb_header_pointer(skb, ip_hdr_len, sizeof(uh_buf), &uh_buf);
	if (unlikely(!uh))
		return NF_ACCEPT;
	dport_h = ntohs(uh->dest);

	rcu_read_lock();
	list_for_each_entry_rcu(e, &reuseport_list, list) {
		if (e->port == dport_h) {
			matched = e;
			break;
		}
	}
	if (!matched) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	hslot = udp_hashslot(net->ipv4.udp_table, net, dport_h);
	sk_for_each_rcu(sk, &hslot->head) {
		struct sock_reuseport *reuse;

		if (sk->sk_family != AF_INET || !sk->sk_reuseport)
			continue;
		if (inet_sk(sk)->inet_num != dport_h)
			continue;
		if (inet_sk(sk)->inet_rcv_saddr &&
		    inet_sk(sk)->inet_rcv_saddr != iph->daddr)
			continue;

		reuse = rcu_dereference(sk->sk_reuseport_cb);
		if (reuse && reuse->num_socks > 0) {
			u32 limit = min_t(u32, reuse->num_socks,
					  AEGEAN_REUSEPORT_MAX_SOCKS);

			for (i = 0; i < limit; i++) {
				struct sock *rsk = reuse->socks[i];

				if (rsk && refcount_inc_not_zero(&rsk->sk_refcnt))
					socks[n++] = rsk;
			}
			break;
		}
	}

	if (n == 0) {
		rcu_read_unlock();
		return NF_ACCEPT;
	}

	{
		struct aegean_cb_chain *chain =
			aegean_slot_get_chain_rcu(matched->slot);
		struct aegean_reuseport_ctx ctx = {
			.skb        = skb,
			.saddr      = iph->saddr,
			.sport      = uh->source,
			.daddr      = iph->daddr,
			.dport      = uh->dest,
			.netns_inum = net->ns.inum,
			.sock_count = n,
		};

		if (chain) {
			for (i = 0; i < chain->count; i++) {
				struct aegean_active_cb *cb = chain->entries[i];

				if (!aegean_cb_tryget(cb))
					continue;
				if (cb->reuseport.on_select &&
				    aegean_scope_matches_net(&cb->scope,
							     net->ns.inum,
							     NULL)) {
					aegean_slot_inc_calls(matched->slot);
					selected = cb->reuseport.on_select(&ctx,
									   cb->priv);
					aegean_cb_put(cb);
					if (selected >= 0 && (u32)selected < n)
						break;
				} else {
					aegean_cb_put(cb);
				}
			}
		}
	}
	rcu_read_unlock();

	if (selected >= 0 && (u32)selected < n) {
		struct sock *target = socks[selected];

		/*
		 * Assign target socket to skb with sock_efree (non-prefetched)
		 * so udp_rcv() -> inet_steal_sock() delivers natively to target.
		 */
		skb_orphan(skb);
		skb->sk = target;
		skb->destructor = sock_efree;
		atomic64_inc(&stat_reuseport_steered);

		for (i = 0; i < n; i++) {
			if ((int)i != selected)
				sock_put(socks[i]);
		}
		return NF_ACCEPT;
	}

	for (i = 0; i < n; i++)
		sock_put(socks[i]);
	return NF_ACCEPT;
}

static const struct nf_hook_ops reuseport_nf_ops = {
	.hook     = aegean_reuseport_nf,
	.pf       = NFPROTO_IPV4,
	.hooknum  = NF_INET_LOCAL_IN,
	.priority = NF_IP_PRI_LAST - 10,
};

static int reuseport_pernet_init(struct net *net)
{
	return nf_register_net_hook(net, &reuseport_nf_ops);
}

static void reuseport_pernet_exit(struct net *net)
{
	nf_unregister_net_hook(net, &reuseport_nf_ops);
}

static struct pernet_operations reuseport_pernet_ops = {
	.init = reuseport_pernet_init,
	.exit = reuseport_pernet_exit,
};

static int reuseport_validate(const struct aegean_hook_desc *desc)
{
	if (desc->reuseport.port == 0 || !desc->reuseport.on_select)
		return -EINVAL;
	return 0;
}

static int reuseport_init_cb(struct aegean_active_cb *cb,
			     const struct aegean_hook_desc *desc)
{
	cb->reuseport.on_select = desc->reuseport.on_select;
	return 0;
}

static int reuseport_init_slot(struct aegean_slot *slot,
			       const struct aegean_hook_desc *desc)
{
	slot->port = desc->reuseport.port;
	return 0;
}

static bool reuseport_target_matches(const struct aegean_slot *slot,
				     const struct aegean_hook_desc *desc)
{
	return slot->port == desc->reuseport.port;
}

static void reuseport_format_target(const struct aegean_slot *slot,
				    struct seq_file *m)
{
	seq_printf(m, "port=%-6u", slot->port);
}

static int reuseport_attach(struct aegean_slot *slot)
{
	struct aegean_reuseport_entry *e, *iter;
	int err = 0;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return -ENOMEM;

	mutex_lock(&reuseport_mutex);
	list_for_each_entry(iter, &reuseport_list, list) {
		if (iter->port == slot->port) {
			mutex_unlock(&reuseport_mutex);
			kfree(e);
			return -EADDRINUSE;
		}
	}
	if (reuseport_users == 0) {
		err = register_pernet_subsys(&reuseport_pernet_ops);
		if (err) {
			mutex_unlock(&reuseport_mutex);
			kfree(e);
			return err;
		}
	}
	reuseport_users++;
	e->port = slot->port;
	e->slot = slot;
	list_add_tail_rcu(&e->list, &reuseport_list);
	slot->backend_priv = e;
	mutex_unlock(&reuseport_mutex);
	return 0;
}

static void reuseport_detach(struct aegean_slot *slot)
{
	struct aegean_reuseport_entry *e = slot->backend_priv;

	if (!e)
		return;

	mutex_lock(&reuseport_mutex);
	list_del_rcu(&e->list);
	slot->backend_priv = NULL;
	reuseport_users--;
	if (reuseport_users == 0)
		unregister_pernet_subsys(&reuseport_pernet_ops);
	mutex_unlock(&reuseport_mutex);

	synchronize_rcu();
	kfree_rcu(e, rcu);
}

static void reuseport_dump(struct seq_file *m)
{
	seq_puts(m, "[REUSEPORT Backend]\n");
	seq_printf(m, "  active_slots=%-6d steered=%lld\n",
		   reuseport_users, atomic64_read(&stat_reuseport_steered));
}

static const struct aegean_backend_ops reuseport_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_REUSEPORT,
	.name           = "REUSEPORT",
	.validate       = reuseport_validate,
	.init_cb        = reuseport_init_cb,
	.init_slot      = reuseport_init_slot,
	.target_matches = reuseport_target_matches,
	.attach         = reuseport_attach,
	.detach         = reuseport_detach,
	.format_target  = reuseport_format_target,
	.dump           = reuseport_dump,
};

/* ==================== Init / Exit ==================== */

int aegean_sock_ext_init(void)
{
	int err;

	err = aegean_backend_register(&sock_ops_backend);
	if (err)
		return err;

	err = aegean_backend_register(&sock_filter_backend);
	if (err)
		goto err_filter;

	err = aegean_backend_register(&reuseport_backend);
	if (err)
		goto err_reuseport;

	return 0;

err_reuseport:
	aegean_backend_unregister(AEGEAN_HOOK_SOCK_FILTER);
err_filter:
	aegean_backend_unregister(AEGEAN_HOOK_SOCK_OPS);
	return err;
}

void aegean_sock_ext_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_REUSEPORT);
	aegean_backend_unregister(AEGEAN_HOOK_SOCK_FILTER);
	aegean_backend_unregister(AEGEAN_HOOK_SOCK_OPS);
	rcu_barrier();
}
