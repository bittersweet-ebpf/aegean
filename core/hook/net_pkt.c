// SPDX-License-Identifier: GPL-2.0
/*
 * L2/L3 packet data plane, lightweight tunnel, L2 rx_handler, and
 * DEVMAP/CPUMAP forwarding / flow dissector / csum helpers (zero eBPF).
 *
 * - AEGEAN_HOOK_PKT        : NFPROTO_NETDEV (L2) & pernet NFPROTO_IPV4/6/INET (L3)
 * - AEGEAN_HOOK_LWT        : lwtunnel_encap_add_ops (non-BPF encap slots only)
 * - AEGEAN_HOOK_RX_HANDLER : netdev_rx_handler_register (L2 custom protocol)
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/export.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/kernel.h>
#include <linux/list.h>
#include <linux/lwtunnel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_netdev.h>
#include <linux/percpu.h>
#include <linux/rculist.h>
#include <linux/rcupdate.h>
#include <linux/rtnetlink.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/workqueue.h>
#include <net/checksum.h>
#include <net/flow_dissector.h>
#include <net/ip.h>
#include <net/lwtunnel.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>

#include "internal.h"

/* ==================== 1. Per-CPU redirect queue (CPUMAP equivalent) ==================== */

#define AEGEAN_CPUMAP_QMAX	2048

struct aegean_cpu_q {
	struct sk_buff_head q;
	struct work_struct  work;
};

static struct aegean_cpu_q __percpu *aegean_cpu_queues;
static struct workqueue_struct *aegean_cpu_wq;
static atomic64_t stat_dev_redirects = ATOMIC64_INIT(0);
static atomic64_t stat_cpu_redirects = ATOMIC64_INIT(0);
static atomic64_t stat_clones        = ATOMIC64_INIT(0);

static void aegean_cpu_q_worker(struct work_struct *work)
{
	struct aegean_cpu_q *cq = container_of(work, struct aegean_cpu_q, work);
	struct sk_buff *skb;

	while ((skb = skb_dequeue(&cq->q)) != NULL) {
		local_bh_disable();
		netif_rx(skb);
		local_bh_enable();
	}
}

/* ==================== 2. Packet / forwarding / dissector helpers ==================== */

int aegean_pkt_clone_xmit(struct sk_buff *skb, int target_ifindex)
{
	struct net_device *dev;
	struct sk_buff *nskb;
	struct net *net;

	if (unlikely(!skb || !skb->dev || target_ifindex <= 0))
		return -EINVAL;

	net = dev_net(skb->dev);
	dev = dev_get_by_index(net, target_ifindex);
	if (!dev)
		return -ENODEV;

	nskb = skb_clone(skb, GFP_ATOMIC);
	if (!nskb) {
		dev_put(dev);
		return -ENOMEM;
	}

	nskb->dev = dev;
	skb_orphan(nskb);
	dev_queue_xmit(nskb);
	dev_put(dev);
	atomic64_inc(&stat_clones);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_pkt_clone_xmit);

int aegean_pkt_redirect_dev(struct sk_buff *skb, int target_ifindex)
{
	struct net_device *dev;
	struct net *net;

	if (unlikely(!skb || !skb->dev || target_ifindex <= 0))
		return -EINVAL;

	net = dev_net(skb->dev);
	dev = dev_get_by_index(net, target_ifindex);
	if (!dev)
		return -ENODEV;

	skb->dev = dev;
	skb_orphan(skb);
	dev_queue_xmit(skb);
	dev_put(dev);
	atomic64_inc(&stat_dev_redirects);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_pkt_redirect_dev);

int aegean_pkt_redirect_cpu(struct sk_buff *skb, int target_cpu)
{
	struct aegean_cpu_q *cq;

	if (unlikely(!skb || !aegean_cpu_queues || !aegean_cpu_wq))
		return -EINVAL;
	if (target_cpu < 0 || !cpu_online(target_cpu))
		return -EINVAL;

	cq = per_cpu_ptr(aegean_cpu_queues, target_cpu);
	if (skb_queue_len(&cq->q) >= AEGEAN_CPUMAP_QMAX)
		return -ENOSPC;

	skb_orphan(skb);
	skb_queue_tail(&cq->q, skb);
	queue_work_on(target_cpu, aegean_cpu_wq, &cq->work);
	atomic64_inc(&stat_cpu_redirects);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_pkt_redirect_cpu);

int aegean_pkt_flow_dissect(const struct sk_buff *skb,
			    struct aegean_flow_keys *out)
{
	struct flow_keys keys;

	if (unlikely(!skb || !out))
		return -EINVAL;

	memset(out, 0, sizeof(*out));
	memset(&keys, 0, sizeof(keys));

	if (!skb_flow_dissect_flow_keys(skb, &keys, 0))
		return -EINVAL;

	out->n_proto  = ntohs(keys.basic.n_proto);
	out->ip_proto = keys.basic.ip_proto;
	out->sport    = keys.ports.src;
	out->dport    = keys.ports.dst;
	if (keys.control.addr_type == FLOW_DISSECTOR_KEY_IPV4_ADDRS) {
		out->addr_type = 4;
		out->src_ip4   = keys.addrs.v4addrs.src;
		out->dst_ip4   = keys.addrs.v4addrs.dst;
	} else if (keys.control.addr_type == FLOW_DISSECTOR_KEY_IPV6_ADDRS) {
		out->addr_type = 6;
	}
	out->flow_hash = skb_get_hash((struct sk_buff *)skb);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_pkt_flow_dissect);

int aegean_pkt_l4_csum_update(struct sk_buff *skb)
{
	struct iphdr *iph;
	unsigned int ip_hdr_len, l4_len;
	__wsum csum;

	if (unlikely(!skb))
		return -EINVAL;
	if (skb_linearize(skb))
		return -ENOMEM;

	iph = ip_hdr(skb);
	if (!iph || iph->version != 4 || iph->ihl < 5)
		return -EINVAL;

	ip_hdr_len = iph->ihl * 4;
	iph->check = 0;
	iph->check = ip_fast_csum((const unsigned char *)iph, iph->ihl);

	if (ntohs(iph->tot_len) < ip_hdr_len)
		return -EINVAL;
	l4_len = ntohs(iph->tot_len) - ip_hdr_len;

	if (iph->protocol == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
		struct udphdr *uh = (struct udphdr *)((u8 *)iph + ip_hdr_len);

		uh->check = 0;
		csum = csum_partial(uh, l4_len, 0);
		uh->check = csum_tcpudp_magic(iph->saddr, iph->daddr, l4_len,
					      IPPROTO_UDP, csum);
		if (uh->check == 0)
			uh->check = CSUM_MANGLED_0;
		skb->ip_summed = CHECKSUM_NONE;
	} else if (iph->protocol == IPPROTO_TCP && l4_len >= sizeof(struct tcphdr)) {
		struct tcphdr *th = (struct tcphdr *)((u8 *)iph + ip_hdr_len);

		th->check = 0;
		csum = csum_partial(th, l4_len, 0);
		th->check = csum_tcpudp_magic(iph->saddr, iph->daddr, l4_len,
					      IPPROTO_TCP, csum);
		skb->ip_summed = CHECKSUM_NONE;
	}

	return 0;
}
EXPORT_SYMBOL_GPL(aegean_pkt_l4_csum_update);

int aegean_lwt_encap_ip4(struct sk_buff *skb, __be32 saddr, __be32 daddr,
			 u8 proto)
{
	struct iphdr *iph;
	int err;

	if (unlikely(!skb))
		return -EINVAL;

	err = skb_cow_head(skb, sizeof(struct iphdr) + LL_MAX_HEADER);
	if (err)
		return err;

	skb_push(skb, sizeof(struct iphdr));
	skb_reset_network_header(skb);

	iph = ip_hdr(skb);
	iph->version  = 4;
	iph->ihl      = 5;
	iph->tos      = 0;
	iph->tot_len  = htons((u16)skb->len);
	iph->id       = 0;
	iph->frag_off = htons(IP_DF);
	iph->ttl      = 64;
	iph->protocol = proto ? proto : IPPROTO_IPIP;
	iph->saddr    = saddr;
	iph->daddr    = daddr;
	iph->check    = 0;
	iph->check    = ip_fast_csum((const unsigned char *)iph, iph->ihl);

	skb->protocol = htons(ETH_P_IP);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_lwt_encap_ip4);

/* ==================== 3. AEGEAN_HOOK_PKT (L2 NETDEV + L3 PERNET) ==================== */

struct aegean_pkt_slot_priv {
	struct list_head    pernet_node;	/* For L3 pernet tracking */
	struct aegean_slot *slot;
	bool                is_l2;
	/* L2 fields */
	struct net         *l2_net;
	struct net_device  *l2_dev;
	struct nf_hook_ops  l2_ops;
	/* L3 fields */
	struct nf_hook_ops  l3_ops;
};

static DEFINE_MUTEX(pkt_l3_mutex);
static LIST_HEAD(pkt_l3_slots);
static atomic64_t stat_pkt_l2_hits  = ATOMIC64_INIT(0);
static atomic64_t stat_pkt_l3_hits  = ATOMIC64_INIT(0);
static atomic64_t stat_pkt_drops    = ATOMIC64_INIT(0);

static inline void aegean_pkt_fill_ct(struct aegean_pkt_ctx *pctx,
				      struct sk_buff *skb)
{
#if IS_ENABLED(CONFIG_NF_CONNTRACK)
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);

	if (ct) {
		pctx->ct_info = (u32)ctinfo;
#ifdef CONFIG_NF_CONNTRACK_MARK
		pctx->ct_mark = READ_ONCE(ct->mark);
#endif
	}
#endif
}

static unsigned int aegean_pkt_nf_cb(void *priv, struct sk_buff *skb,
				     const struct nf_hook_state *state)
{
	struct aegean_pkt_slot_priv *sp = priv;
	struct aegean_slot *slot = sp->slot;
	struct aegean_cb_chain *chain;
	struct aegean_pkt_ctx pctx = { 0 };
	struct net_device *dev;
	u32 i;

	if (unlikely(!skb || !state || !state->net))
		return NF_ACCEPT;

	dev = state->in ? state->in : state->out;
	pctx.skb        = skb;
	pctx.ifindex    = dev ? dev->ifindex : 0;
	pctx.netns_inum = state->net->ns.inum;
	pctx.protocol   = skb->protocol;
	pctx.hook_point = (u8)slot->pkt_hook;
	pctx.pf         = state->pf;
	aegean_pkt_fill_ct(&pctx, skb);

	if (sp->is_l2)
		atomic64_inc(&stat_pkt_l2_hits);
	else
		atomic64_inc(&stat_pkt_l3_hits);

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];
			enum aegean_pkt_act act;

			if (!aegean_cb_tryget(cb))
				continue;
			if (!cb->pkt.on_pkt ||
			    !aegean_scope_matches_net(&cb->scope,
						      pctx.netns_inum,
						      skb->sk)) {
				aegean_cb_put(cb);
				continue;
			}

			aegean_slot_inc_calls(slot);
			act = cb->pkt.on_pkt(&pctx, cb->priv);
			aegean_cb_put(cb);

			if (act == AEGEAN_PKT_DROP) {
				rcu_read_unlock();
				atomic64_inc(&stat_pkt_drops);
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

static int pkt_pernet_init(struct net *net)
{
	struct aegean_pkt_slot_priv *sp;
	int err = 0;

	mutex_lock(&pkt_l3_mutex);
	list_for_each_entry(sp, &pkt_l3_slots, pernet_node) {
		err = nf_register_net_hook(net, &sp->l3_ops);
		if (err) {
			struct aegean_pkt_slot_priv *undo;

			list_for_each_entry(undo, &pkt_l3_slots, pernet_node) {
				if (undo == sp)
					break;
				nf_unregister_net_hook(net, &undo->l3_ops);
			}
			break;
		}
	}
	mutex_unlock(&pkt_l3_mutex);
	return err;
}

static void pkt_pernet_exit(struct net *net)
{
	struct aegean_pkt_slot_priv *sp;

	mutex_lock(&pkt_l3_mutex);
	list_for_each_entry(sp, &pkt_l3_slots, pernet_node)
		nf_unregister_net_hook(net, &sp->l3_ops);
	mutex_unlock(&pkt_l3_mutex);
}

static struct pernet_operations pkt_pernet_ops = {
	.init = pkt_pernet_init,
	.exit = pkt_pernet_exit,
};

static bool pkt_hook_is_l2(enum aegean_pkt_hook h)
{
	return h == AEGEAN_PKT_L2_INGRESS || h == AEGEAN_PKT_L2_EGRESS;
}

static int pkt_hook_to_nf(enum aegean_pkt_hook h, unsigned int *nf_hooknum)
{
	switch (h) {
	case AEGEAN_PKT_L2_INGRESS:
		*nf_hooknum = NF_NETDEV_INGRESS;
		return 0;
	case AEGEAN_PKT_L2_EGRESS:
		*nf_hooknum = NF_NETDEV_EGRESS;
		return 0;
	case AEGEAN_PKT_L3_PRE_ROUTING:
		*nf_hooknum = NF_INET_PRE_ROUTING;
		return 0;
	case AEGEAN_PKT_L3_LOCAL_IN:
		*nf_hooknum = NF_INET_LOCAL_IN;
		return 0;
	case AEGEAN_PKT_L3_FORWARD:
		*nf_hooknum = NF_INET_FORWARD;
		return 0;
	case AEGEAN_PKT_L3_LOCAL_OUT:
		*nf_hooknum = NF_INET_LOCAL_OUT;
		return 0;
	case AEGEAN_PKT_L3_POST_ROUTING:
		*nf_hooknum = NF_INET_POST_ROUTING;
		return 0;
	default:
		return -EINVAL;
	}
}

static u8 pkt_normalize_pf(u8 pf)
{
	if (pf == 0 || pf == AEGEAN_PKT_PF_IPV4)
		return NFPROTO_IPV4;
	if (pf == AEGEAN_PKT_PF_IPV6)
		return NFPROTO_IPV6;
	if (pf == AEGEAN_PKT_PF_INET)
		return NFPROTO_INET;
	return 0;
}

static int pkt_validate(const struct aegean_hook_desc *desc)
{
	unsigned int dummy;

	if (!desc->pkt.on_pkt)
		return -EINVAL;
	if (pkt_hook_to_nf(desc->pkt.hook_point, &dummy) != 0)
		return -EINVAL;
	if (pkt_hook_is_l2(desc->pkt.hook_point)) {
		if (!desc->pkt.ifname || !desc->pkt.ifname[0] ||
		    strnlen(desc->pkt.ifname, IFNAMSIZ) >= IFNAMSIZ)
			return -EINVAL;
	} else {
		if (pkt_normalize_pf(desc->pkt.pf) == 0)
			return -EINVAL;
	}
	return 0;
}

static int pkt_init_cb(struct aegean_active_cb *cb,
		       const struct aegean_hook_desc *desc)
{
	cb->pkt.on_pkt = desc->pkt.on_pkt;
	return 0;
}

static int pkt_init_slot(struct aegean_slot *slot,
			 const struct aegean_hook_desc *desc)
{
	slot->pkt_hook     = desc->pkt.hook_point;
	slot->target_netns = desc->pkt.netns_inum;
	if (pkt_hook_is_l2(desc->pkt.hook_point)) {
		slot->pkt_pf = NFPROTO_NETDEV;
		strscpy(slot->ifname, desc->pkt.ifname, sizeof(slot->ifname));
	} else {
		slot->pkt_pf = pkt_normalize_pf(desc->pkt.pf);
	}
	return 0;
}

static bool pkt_target_matches(const struct aegean_slot *slot,
			       const struct aegean_hook_desc *desc)
{
	if (slot->pkt_hook != desc->pkt.hook_point)
		return false;
	if (pkt_hook_is_l2(slot->pkt_hook)) {
		return slot->target_netns == desc->pkt.netns_inum &&
		       desc->pkt.ifname &&
		       strcmp(slot->ifname, desc->pkt.ifname) == 0;
	}
	return slot->pkt_pf == pkt_normalize_pf(desc->pkt.pf);
}

static void pkt_format_target(const struct aegean_slot *slot,
			      struct seq_file *m)
{
	if (pkt_hook_is_l2(slot->pkt_hook))
		seq_printf(m, "dev=%-8s h=%u", slot->ifname, slot->pkt_hook);
	else
		seq_printf(m, "pf=%-3u h=%-4u", slot->pkt_pf, slot->pkt_hook);
}

static int pkt_attach(struct aegean_slot *slot)
{
	struct aegean_pkt_slot_priv *sp;
	unsigned int hooknum;
	int err;

	err = pkt_hook_to_nf(slot->pkt_hook, &hooknum);
	if (err)
		return err;

	sp = kzalloc(sizeof(*sp), GFP_KERNEL);
	if (!sp)
		return -ENOMEM;

	INIT_LIST_HEAD(&sp->pernet_node);
	sp->slot  = slot;
	sp->is_l2 = pkt_hook_is_l2(slot->pkt_hook);

	if (sp->is_l2) {
		struct net *net = aegean_get_net_by_inum(slot->target_netns);
		struct net_device *dev;

		if (!net) {
			kfree(sp);
			return -ENOENT;
		}
		dev = dev_get_by_name(net, slot->ifname);
		if (!dev) {
			put_net(net);
			kfree(sp);
			return -ENODEV;
		}

		sp->l2_net          = net;
		sp->l2_dev          = dev;
		sp->l2_ops.hook     = aegean_pkt_nf_cb;
		sp->l2_ops.priv     = sp;
		sp->l2_ops.pf       = NFPROTO_NETDEV;
		sp->l2_ops.hooknum  = hooknum;
		sp->l2_ops.dev      = dev;
		sp->l2_ops.priority = 0;

		err = nf_register_net_hook(net, &sp->l2_ops);
		if (err) {
			dev_put(dev);
			put_net(net);
			kfree(sp);
			return err;
		}
		slot->backend_priv = sp;
		return 0;
	}

	/* L3: register across all existing and future net namespaces */
	sp->l3_ops.hook     = aegean_pkt_nf_cb;
	sp->l3_ops.priv     = sp;
	sp->l3_ops.pf       = slot->pkt_pf;
	sp->l3_ops.hooknum  = hooknum;
	sp->l3_ops.priority = NF_IP_PRI_FIRST + 10;

	mutex_lock(&pkt_l3_mutex);
	{
		struct net *net;

		rtnl_lock();
		for_each_net(net) {
			err = nf_register_net_hook(net, &sp->l3_ops);
			if (err) {
				struct net *u;

				for_each_net(u) {
					if (u == net)
						break;
					nf_unregister_net_hook(u, &sp->l3_ops);
				}
				break;
			}
		}
		rtnl_unlock();
	}
	if (err) {
		mutex_unlock(&pkt_l3_mutex);
		kfree(sp);
		return err;
	}
	list_add_tail(&sp->pernet_node, &pkt_l3_slots);
	slot->backend_priv = sp;
	mutex_unlock(&pkt_l3_mutex);
	return 0;
}

static void pkt_detach(struct aegean_slot *slot)
{
	struct aegean_pkt_slot_priv *sp = slot->backend_priv;

	if (!sp)
		return;

	slot->backend_priv = NULL;

	if (sp->is_l2) {
		nf_unregister_net_hook(sp->l2_net, &sp->l2_ops);
		synchronize_rcu();
		dev_put(sp->l2_dev);
		put_net(sp->l2_net);
		kfree(sp);
		return;
	}

	mutex_lock(&pkt_l3_mutex);
	list_del_init(&sp->pernet_node);
	{
		struct net *net;

		rtnl_lock();
		for_each_net(net)
			nf_unregister_net_hook(net, &sp->l3_ops);
		rtnl_unlock();
	}
	mutex_unlock(&pkt_l3_mutex);

	synchronize_rcu();
	kfree(sp);
}

static void pkt_dump(struct seq_file *m)
{
	seq_puts(m, "[Packet (L2/L3) & Forwarding Backend]\n");
	seq_printf(m,
		   "  l2_hits=%-10lld l3_hits=%-10lld drops=%-8lld clones=%-8lld dev_redir=%-8lld cpu_redir=%lld\n",
		   atomic64_read(&stat_pkt_l2_hits),
		   atomic64_read(&stat_pkt_l3_hits),
		   atomic64_read(&stat_pkt_drops),
		   atomic64_read(&stat_clones),
		   atomic64_read(&stat_dev_redirects),
		   atomic64_read(&stat_cpu_redirects));
}

static const struct aegean_backend_ops pkt_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_PKT,
	.name           = "PKT",
	.validate       = pkt_validate,
	.init_cb        = pkt_init_cb,
	.init_slot      = pkt_init_slot,
	.target_matches = pkt_target_matches,
	.attach         = pkt_attach,
	.detach         = pkt_detach,
	.format_target  = pkt_format_target,
	.dump           = pkt_dump,
};

/* ==================== 4. AEGEAN_HOOK_LWT (Lightweight Tunnel) ==================== */

#define AEGEAN_LWT_DEFAULT_ENCAP	LWTUNNEL_ENCAP_RPL

struct aegean_lwt_priv {
	struct aegean_slot *slot;
	u16                 encap_type;
};

static struct aegean_slot __rcu *lwt_slots[LWTUNNEL_ENCAP_MAX + 1];
static DEFINE_MUTEX(lwt_mutex);
static atomic64_t stat_lwt_calls = ATOMIC64_INIT(0);

static int aegean_lwt_build_state(struct net *net, struct nlattr *nla,
				  unsigned int family, const void *cfg,
				  struct lwtunnel_state **ts,
				  struct netlink_ext_ack *extack)
{
	struct lwtunnel_state *newts;

	newts = lwtunnel_state_alloc(0);
	if (!newts)
		return -ENOMEM;

	newts->flags = LWTUNNEL_STATE_INPUT_REDIRECT |
		       LWTUNNEL_STATE_OUTPUT_REDIRECT |
		       LWTUNNEL_STATE_XMIT_REDIRECT;
	*ts = newts;
	return 0;
}

static int aegean_lwt_input(struct sk_buff *skb)
{
	struct lwtunnel_state *lwt = skb_dst(skb) ? skb_dst(skb)->lwtstate : NULL;
	struct aegean_slot *slot;
	int ret = 0;

	if (!lwt || lwt->type > LWTUNNEL_ENCAP_MAX)
		return 0;

	rcu_read_lock();
	slot = rcu_dereference(lwt_slots[lwt->type]);
	if (slot) {
		struct aegean_cb_chain *chain = aegean_slot_get_chain_rcu(slot);
		u32 i;

		if (chain) {
			for (i = 0; i < chain->count; i++) {
				struct aegean_active_cb *cb = chain->entries[i];

				if (!aegean_cb_tryget(cb))
					continue;
				if (cb->lwt.on_input) {
					aegean_slot_inc_calls(slot);
					atomic64_inc(&stat_lwt_calls);
					ret = cb->lwt.on_input(skb, cb->priv);
				}
				aegean_cb_put(cb);
				if (ret != 0)
					break;
			}
		}
	}
	rcu_read_unlock();
	return ret;
}

static int aegean_lwt_output(struct net *net, struct sock *sk, struct sk_buff *skb)
{
	struct lwtunnel_state *lwt = skb_dst(skb) ? skb_dst(skb)->lwtstate : NULL;
	struct aegean_slot *slot;
	int ret = 0;

	if (!lwt || lwt->type > LWTUNNEL_ENCAP_MAX)
		return 0;

	rcu_read_lock();
	slot = rcu_dereference(lwt_slots[lwt->type]);
	if (slot) {
		struct aegean_cb_chain *chain = aegean_slot_get_chain_rcu(slot);
		u32 i;

		if (chain) {
			for (i = 0; i < chain->count; i++) {
				struct aegean_active_cb *cb = chain->entries[i];

				if (!aegean_cb_tryget(cb))
					continue;
				if (cb->lwt.on_output) {
					aegean_slot_inc_calls(slot);
					atomic64_inc(&stat_lwt_calls);
					ret = cb->lwt.on_output(net, sk, skb,
								cb->priv);
				}
				aegean_cb_put(cb);
				if (ret != 0)
					break;
			}
		}
	}
	rcu_read_unlock();
	return ret;
}

static int aegean_lwt_xmit(struct sk_buff *skb)
{
	struct lwtunnel_state *lwt = skb_dst(skb) ? skb_dst(skb)->lwtstate : NULL;
	struct aegean_slot *slot;
	int ret = LWTUNNEL_XMIT_CONTINUE;

	if (!lwt || lwt->type > LWTUNNEL_ENCAP_MAX)
		return LWTUNNEL_XMIT_CONTINUE;

	rcu_read_lock();
	slot = rcu_dereference(lwt_slots[lwt->type]);
	if (slot) {
		struct aegean_cb_chain *chain = aegean_slot_get_chain_rcu(slot);
		u32 i;

		if (chain) {
			for (i = 0; i < chain->count; i++) {
				struct aegean_active_cb *cb = chain->entries[i];

				if (!aegean_cb_tryget(cb))
					continue;
				if (cb->lwt.on_xmit) {
					aegean_slot_inc_calls(slot);
					atomic64_inc(&stat_lwt_calls);
					ret = cb->lwt.on_xmit(skb, cb->priv);
				}
				aegean_cb_put(cb);
				if (ret != LWTUNNEL_XMIT_CONTINUE)
					break;
			}
		}
	}
	rcu_read_unlock();
	return ret;
}

static const struct lwtunnel_encap_ops aegean_lwt_ops = {
	.build_state = aegean_lwt_build_state,
	.input       = aegean_lwt_input,
	.output      = aegean_lwt_output,
	.xmit        = aegean_lwt_xmit,
	.owner       = THIS_MODULE,
};

static u16 lwt_resolve_encap(u16 encap)
{
	return encap ? encap : AEGEAN_LWT_DEFAULT_ENCAP;
}

static int lwt_validate(const struct aegean_hook_desc *desc)
{
	u16 encap = lwt_resolve_encap(desc->lwt.encap_type);

	/* Strictly forbid touching the eBPF lwtunnel encap slot */
	if (encap == LWTUNNEL_ENCAP_BPF || encap == LWTUNNEL_ENCAP_NONE ||
	    encap > LWTUNNEL_ENCAP_MAX)
		return -EINVAL;
	if (!desc->lwt.on_input && !desc->lwt.on_output && !desc->lwt.on_xmit)
		return -EINVAL;
	return 0;
}

static int lwt_init_cb(struct aegean_active_cb *cb,
		       const struct aegean_hook_desc *desc)
{
	cb->lwt.on_input  = desc->lwt.on_input;
	cb->lwt.on_output = desc->lwt.on_output;
	cb->lwt.on_xmit   = desc->lwt.on_xmit;
	return 0;
}

static int lwt_init_slot(struct aegean_slot *slot,
			 const struct aegean_hook_desc *desc)
{
	slot->lwt_encap_type = lwt_resolve_encap(desc->lwt.encap_type);
	return 0;
}

static bool lwt_target_matches(const struct aegean_slot *slot,
			       const struct aegean_hook_desc *desc)
{
	return slot->lwt_encap_type == lwt_resolve_encap(desc->lwt.encap_type);
}

static void lwt_format_target(const struct aegean_slot *slot,
			      struct seq_file *m)
{
	seq_printf(m, "encap=%-5u", slot->lwt_encap_type);
}

static int lwt_attach(struct aegean_slot *slot)
{
	u16 encap = slot->lwt_encap_type;
	int err;

	mutex_lock(&lwt_mutex);
	if (rcu_dereference_protected(lwt_slots[encap],
				      lockdep_is_held(&lwt_mutex))) {
		mutex_unlock(&lwt_mutex);
		return -EADDRINUSE;
	}

	rcu_assign_pointer(lwt_slots[encap], slot);
	err = lwtunnel_encap_add_ops(&aegean_lwt_ops, encap);
	if (err) {
		rcu_assign_pointer(lwt_slots[encap], NULL);
		mutex_unlock(&lwt_mutex);
		return err;
	}
	mutex_unlock(&lwt_mutex);
	return 0;
}

static void lwt_detach(struct aegean_slot *slot)
{
	u16 encap = slot->lwt_encap_type;

	mutex_lock(&lwt_mutex);
	lwtunnel_encap_del_ops(&aegean_lwt_ops, encap);
	rcu_assign_pointer(lwt_slots[encap], NULL);
	mutex_unlock(&lwt_mutex);
	synchronize_rcu();
}

static void lwt_dump(struct seq_file *m)
{
	seq_puts(m, "[LWTunnel Backend]\n");
	seq_printf(m, "  calls=%lld\n", atomic64_read(&stat_lwt_calls));
}

static const struct aegean_backend_ops lwt_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_LWT,
	.name           = "LWT",
	.validate       = lwt_validate,
	.init_cb        = lwt_init_cb,
	.init_slot      = lwt_init_slot,
	.target_matches = lwt_target_matches,
	.attach         = lwt_attach,
	.detach         = lwt_detach,
	.format_target  = lwt_format_target,
	.dump           = lwt_dump,
};

/* ==================== 5. AEGEAN_HOOK_RX_HANDLER (L2 Flow Dissector) ==================== */

struct aegean_rx_handler_priv {
	struct aegean_slot *slot;
	struct net         *net;
	struct net_device  *dev;
};

static atomic64_t stat_rx_handler_hits = ATOMIC64_INIT(0);

static rx_handler_result_t aegean_l2_rx_handler(struct sk_buff **pskb)
{
	struct sk_buff *skb = *pskb;
	struct aegean_rx_handler_priv *rp;
	struct aegean_cb_chain *chain;
	struct aegean_rx_handler_ctx ctx;
	u32 i;

	if (unlikely(!skb || !skb->dev))
		return RX_HANDLER_PASS;

	rp = rcu_dereference(skb->dev->rx_handler_data);
	if (unlikely(!rp || !rp->slot))
		return RX_HANDLER_PASS;

	ctx.skb        = skb;
	ctx.ifindex    = skb->dev->ifindex;
	ctx.netns_inum = dev_net(skb->dev)->ns.inum;
	ctx.protocol   = skb->protocol;

	atomic64_inc(&stat_rx_handler_hits);

	chain = aegean_slot_get_chain_rcu(rp->slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];
			enum aegean_pkt_act act;

			if (!aegean_cb_tryget(cb))
				continue;
			if (!cb->rx_handler.on_rx ||
			    !aegean_scope_matches_net(&cb->scope,
						      ctx.netns_inum,
						      skb->sk)) {
				aegean_cb_put(cb);
				continue;
			}

			aegean_slot_inc_calls(rp->slot);
			act = cb->rx_handler.on_rx(&ctx, cb->priv);
			aegean_cb_put(cb);

			if (act == AEGEAN_PKT_DROP) {
				kfree_skb(skb);
				return RX_HANDLER_CONSUMED;
			}
			if (act == AEGEAN_PKT_STOLEN)
				return RX_HANDLER_CONSUMED;
			if (act == AEGEAN_PKT_ACCEPT)
				return RX_HANDLER_PASS;
		}
	}
	return RX_HANDLER_PASS;
}

static int rx_handler_validate(const struct aegean_hook_desc *desc)
{
	if (!desc->rx_handler.on_rx || !desc->rx_handler.ifname ||
	    !desc->rx_handler.ifname[0] ||
	    strnlen(desc->rx_handler.ifname, IFNAMSIZ) >= IFNAMSIZ)
		return -EINVAL;
	return 0;
}

static int rx_handler_init_cb(struct aegean_active_cb *cb,
			      const struct aegean_hook_desc *desc)
{
	cb->rx_handler.on_rx = desc->rx_handler.on_rx;
	return 0;
}

static int rx_handler_init_slot(struct aegean_slot *slot,
				const struct aegean_hook_desc *desc)
{
	slot->target_netns = desc->rx_handler.netns_inum;
	strscpy(slot->ifname, desc->rx_handler.ifname, sizeof(slot->ifname));
	return 0;
}

static bool rx_handler_target_matches(const struct aegean_slot *slot,
				      const struct aegean_hook_desc *desc)
{
	return slot->target_netns == desc->rx_handler.netns_inum &&
	       desc->rx_handler.ifname &&
	       strcmp(slot->ifname, desc->rx_handler.ifname) == 0;
}

static void rx_handler_format_target(const struct aegean_slot *slot,
				     struct seq_file *m)
{
	seq_printf(m, "dev=%-8s", slot->ifname);
}

static int rx_handler_attach(struct aegean_slot *slot)
{
	struct aegean_rx_handler_priv *rp;
	struct net *net;
	struct net_device *dev;
	int err;

	net = aegean_get_net_by_inum(slot->target_netns);
	if (!net)
		return -ENOENT;

	dev = dev_get_by_name(net, slot->ifname);
	if (!dev) {
		put_net(net);
		return -ENODEV;
	}

	rp = kzalloc(sizeof(*rp), GFP_KERNEL);
	if (!rp) {
		dev_put(dev);
		put_net(net);
		return -ENOMEM;
	}

	rp->slot = slot;
	rp->net  = net;
	rp->dev  = dev;

	rtnl_lock();
	err = netdev_rx_handler_register(dev, aegean_l2_rx_handler, rp);
	rtnl_unlock();
	if (err) {
		dev_put(dev);
		put_net(net);
		kfree(rp);
		return err;
	}

	slot->backend_priv = rp;
	return 0;
}

static void rx_handler_detach(struct aegean_slot *slot)
{
	struct aegean_rx_handler_priv *rp = slot->backend_priv;

	if (!rp)
		return;

	slot->backend_priv = NULL;
	rtnl_lock();
	netdev_rx_handler_unregister(rp->dev);
	rtnl_unlock();
	synchronize_rcu();
	dev_put(rp->dev);
	put_net(rp->net);
	kfree(rp);
}

static void rx_handler_dump(struct seq_file *m)
{
	seq_puts(m, "[L2 RX Handler Backend]\n");
	seq_printf(m, "  hits=%lld\n", atomic64_read(&stat_rx_handler_hits));
}

static const struct aegean_backend_ops rx_handler_backend = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_RX_HANDLER,
	.name           = "RX_HANDLER",
	.validate       = rx_handler_validate,
	.init_cb        = rx_handler_init_cb,
	.init_slot      = rx_handler_init_slot,
	.target_matches = rx_handler_target_matches,
	.attach         = rx_handler_attach,
	.detach         = rx_handler_detach,
	.format_target  = rx_handler_format_target,
	.dump           = rx_handler_dump,
};

/* ==================== Init / Exit ==================== */

int aegean_net_pkt_init(void)
{
	int cpu, err;

	aegean_cpu_wq = alloc_workqueue("aegean_cpumap",
					WQ_HIGHPRI | WQ_PERCPU, 0);
	if (!aegean_cpu_wq)
		return -ENOMEM;

	aegean_cpu_queues = alloc_percpu(struct aegean_cpu_q);
	if (!aegean_cpu_queues) {
		destroy_workqueue(aegean_cpu_wq);
		aegean_cpu_wq = NULL;
		return -ENOMEM;
	}

	for_each_possible_cpu(cpu) {
		struct aegean_cpu_q *cq = per_cpu_ptr(aegean_cpu_queues, cpu);

		skb_queue_head_init(&cq->q);
		INIT_WORK(&cq->work, aegean_cpu_q_worker);
	}

	err = register_pernet_subsys(&pkt_pernet_ops);
	if (err)
		goto err_pernet;

	err = aegean_backend_register(&pkt_backend);
	if (err)
		goto err_pkt;

	err = aegean_backend_register(&lwt_backend);
	if (err)
		goto err_lwt;

	err = aegean_backend_register(&rx_handler_backend);
	if (err)
		goto err_rx;

	return 0;

err_rx:
	aegean_backend_unregister(AEGEAN_HOOK_LWT);
err_lwt:
	aegean_backend_unregister(AEGEAN_HOOK_PKT);
err_pkt:
	unregister_pernet_subsys(&pkt_pernet_ops);
err_pernet:
	free_percpu(aegean_cpu_queues);
	aegean_cpu_queues = NULL;
	destroy_workqueue(aegean_cpu_wq);
	aegean_cpu_wq = NULL;
	return err;
}

void aegean_net_pkt_exit(void)
{
	int cpu;

	aegean_backend_unregister(AEGEAN_HOOK_RX_HANDLER);
	aegean_backend_unregister(AEGEAN_HOOK_LWT);
	aegean_backend_unregister(AEGEAN_HOOK_PKT);
	unregister_pernet_subsys(&pkt_pernet_ops);

	if (aegean_cpu_wq) {
		flush_workqueue(aegean_cpu_wq);
		destroy_workqueue(aegean_cpu_wq);
		aegean_cpu_wq = NULL;
	}
	if (aegean_cpu_queues) {
		for_each_possible_cpu(cpu) {
			struct aegean_cpu_q *cq =
				per_cpu_ptr(aegean_cpu_queues, cpu);
			skb_queue_purge(&cq->q);
		}
		free_percpu(aegean_cpu_queues);
		aegean_cpu_queues = NULL;
	}
	rcu_barrier();
}
