// SPDX-License-Identifier: GPL-2.0
/*
 * AEGEAN_HOOK_SOCK_DGRAM: stock-kernel UDP interception.
 *
 * Existing bound sockets are scanned from init_net.ipv4.udp_table. Later
 * binds are captured with a kretprobe on udp_lib_get_port(). RX runs in
 * udp_sk->encap_rcv() before sk_receive_queue enqueue. Fast-path replies
 * reuse the incoming skb; 1-to-N fan-out allocates extra skbs.
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/hashtable.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/netfilter_netdev.h>
#include <linux/rculist.h>
#include <linux/refcount.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/udp.h>
#include <linux/uio.h>
#include <net/checksum.h>
#include <net/inet_sock.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/udp.h>

#include "internal.h"

#define AEGEAN_DGRAM_HASH_BITS		8
#define AEGEAN_DGRAM_TX_COPY_MAX	2048
#define AEGEAN_DGRAM_SCAN_MAX		256
#define AEGEAN_UDP_ENCAP_TYPE		0x6E

struct aegean_dgram_port {
	struct list_head    list;
	struct rcu_head     rcu;
	u16                 port;
	struct aegean_slot *slot;
};

struct aegean_dgram_sock {
	struct hlist_node   hnode;
	struct list_head    list;
	struct rcu_head     rcu;
	refcount_t          refcnt;
	struct sock        *sk;
	struct aegean_slot *slot;
	u16                 port;
	int               (*orig_encap_rcv)(struct sock *sk, struct sk_buff *skb);
	u8                  orig_encap_type;
	struct proto       *orig_prot;
	bool                detached;
};

struct aegean_bind_data {
	struct sock *sk;
	u16          snum;
};

static DEFINE_MUTEX(dgram_ctrl_mutex);
static LIST_HEAD(dgram_port_list);
static int dgram_port_users;

static DEFINE_SPINLOCK(dgram_table_lock);
static DEFINE_HASHTABLE(dgram_htable, AEGEAN_DGRAM_HASH_BITS);
static LIST_HEAD(dgram_all_list);

static DEFINE_SPINLOCK(dgram_prot_lock);
static struct proto aegean_udp_prot;
static bool aegean_udp_prot_ready;

struct aegean_dgram_pcpu_stats {
	u64 fast_replies;
	u64 drops;
	u64 passes;
	u64 emits;
};

static DEFINE_PER_CPU(struct aegean_dgram_pcpu_stats, dgram_pcpu_stats);
static atomic64_t stat_dgram_attached = ATOMIC64_INIT(0);
static atomic64_t stat_dgram_active = ATOMIC64_INIT(0);

static int  aegean_udp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size);
static void aegean_udp_close(struct sock *sk, long timeout);

static void aegean_dgram_sock_free_rcu(struct rcu_head *rcu)
{
	struct aegean_dgram_sock *ds =
		container_of(rcu, struct aegean_dgram_sock, rcu);

	if (ds->sk)
		sock_put(ds->sk);
	kfree(ds);
}

static inline bool aegean_dgram_get_unless_zero(struct aegean_dgram_sock *ds)
{
	return refcount_inc_not_zero(&ds->refcnt);
}

static inline void aegean_dgram_put(struct aegean_dgram_sock *ds)
{
	if (refcount_dec_and_test(&ds->refcnt))
		call_rcu(&ds->rcu, aegean_dgram_sock_free_rcu);
}

static struct aegean_dgram_sock *aegean_dgram_lookup_rcu(const struct sock *sk)
{
	struct aegean_dgram_sock *ds;

	hash_for_each_possible_rcu(dgram_htable, ds, hnode, (unsigned long)sk) {
		if (ds->sk == sk)
			return ds;
	}
	return NULL;
}

static struct aegean_slot *aegean_dgram_port_lookup_rcu(u16 port)
{
	struct aegean_dgram_port *pe;

	list_for_each_entry_rcu(pe, &dgram_port_list, list) {
		if (pe->port == port)
			return pe->slot;
	}
	return NULL;
}

static struct proto *aegean_dgram_get_override_prot(struct sock *sk)
{
	unsigned long flags;

	if (sk->sk_family != AF_INET || sk->sk_prot != &udp_prot)
		return NULL;

	if (unlikely(!READ_ONCE(aegean_udp_prot_ready))) {
		spin_lock_irqsave(&dgram_prot_lock, flags);
		if (!aegean_udp_prot_ready) {
			aegean_udp_prot = *sk->sk_prot;
			aegean_udp_prot.sendmsg = aegean_udp_sendmsg;
			aegean_udp_prot.close = aegean_udp_close;
			smp_wmb();
			WRITE_ONCE(aegean_udp_prot_ready, true);
		}
		spin_unlock_irqrestore(&dgram_prot_lock, flags);
	}
	return &aegean_udp_prot;
}

static inline void aegean_dgram_xmit_skb(struct sk_buff *skb,
					 bool has_rxq, u16 rxq)
{
	struct net_device *dev = skb->dev;

	if (likely(has_rxq && dev->type == ARPHRD_ETHER &&
		   rxq < READ_ONCE(dev->real_num_tx_queues))) {
		int rc = __dev_direct_xmit(skb, rxq);

		if (unlikely(rc == NETDEV_TX_BUSY))
			dev_queue_xmit(skb);
		return;
	}
	dev_queue_xmit(skb);
}

static int aegean_dgram_reply_inplace(struct sk_buff *skb,
				      const void *reply_buf, size_t reply_len)
{
	struct net_device *dev = skb->dev;
	const struct iphdr *orig_iph;
	size_t l2_len, ip_hdr_len, l2_l3_len, orig_payload_len, new_total;
	bool has_rxq;
	u16 rxq = 0;
	int delta;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *uh;
	u8 tmp_mac[ETH_ALEN];
	__be32 tmp_ip;
	__be16 tmp_port;

	if (unlikely(!dev ||
		     (dev->type != ARPHRD_ETHER && dev->type != ARPHRD_LOOPBACK)))
		return 1;

	if (unlikely(!skb_mac_header_was_set(skb) ||
		     skb_network_header(skb) <= skb_mac_header(skb) ||
		     skb->data <= skb_network_header(skb)))
		return 1;

	orig_iph = ip_hdr(skb);
	if (unlikely(orig_iph->version != 4 || orig_iph->ihl < 5))
		return 1;

	l2_len = (size_t)(skb_network_header(skb) - skb_mac_header(skb));
	ip_hdr_len = (size_t)orig_iph->ihl * 4;
	l2_l3_len = (size_t)(skb->data - skb_mac_header(skb));

	if (unlikely(l2_len < ETH_HLEN || l2_l3_len != l2_len + ip_hdr_len))
		return 1;

	if (unlikely(ip_hdr_len + sizeof(struct udphdr) + reply_len > dev->mtu))
		return 1;

	if (unlikely(skb_shared(skb)))
		return 1;

	orig_payload_len = skb->len - sizeof(struct udphdr);
	delta = (int)reply_len - (int)orig_payload_len;
	new_total = l2_l3_len + sizeof(struct udphdr) + reply_len;

	if (delta > 0) {
		int need = delta - skb_tailroom(skb);

		if (need > 0 || skb_cloned(skb)) {
			if (unlikely(pskb_expand_head(skb, 0,
						      need > 0 ? need : 0,
						      GFP_ATOMIC)))
				return 1;
		}
	} else if (unlikely(skb_cloned(skb))) {
		if (unlikely(pskb_expand_head(skb, 0, 0, GFP_ATOMIC)))
			return 1;
	}

	/*
	 * Keep skb_dst. Loopback RX reuses the input dst; dropping it forces
	 * ip_route_input(), which rejects 127.0.0.0/8 unless route_localnet=1.
	 */
	skb_dst_force(skb);
	skb_orphan(skb);
	nf_reset_ct(skb);

	__skb_push(skb, l2_l3_len);
	if (delta > 0)
		skb_put(skb, delta);
	else if (delta < 0)
		skb_trim(skb, new_total);

	eth = (struct ethhdr *)skb->data;
	memcpy(tmp_mac, eth->h_source, ETH_ALEN);
	memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
	memcpy(eth->h_dest, tmp_mac, ETH_ALEN);

	iph = (struct iphdr *)(skb->data + l2_len);
	tmp_ip = iph->saddr;
	iph->saddr = iph->daddr;
	iph->daddr = tmp_ip;
	iph->tot_len = htons((u16)(ip_hdr_len + sizeof(*uh) + reply_len));
	iph->frag_off = htons(IP_DF);
	iph->ttl = 64;
	iph->check = 0;
	iph->check = ip_fast_csum((const unsigned char *)iph, iph->ihl);

	uh = (struct udphdr *)((u8 *)iph + ip_hdr_len);
	tmp_port = uh->source;
	uh->source = uh->dest;
	uh->dest = tmp_port;
	uh->len = htons((u16)(sizeof(*uh) + reply_len));
	uh->check = 0;

	memcpy(uh + 1, reply_buf, reply_len);

	skb_reset_mac_header(skb);
	skb_set_network_header(skb, l2_len);
	skb_set_transport_header(skb, l2_len + ip_hdr_len);
	skb->protocol = htons(ETH_P_IP);
	skb->pkt_type = PACKET_OUTGOING;
	skb->ip_summed = CHECKSUM_NONE;
	nf_skip_egress(skb, true);
	has_rxq = skb_rx_queue_recorded(skb);
	if (has_rxq)
		rxq = skb_get_rx_queue(skb);

	aegean_dgram_xmit_skb(skb, has_rxq, rxq);
	return 0;
}

int aegean_dgram_emit_parts(struct aegean_dgram_ctx *dctx,
			    const void *hdr, size_t hdr_len,
			    const void *body, size_t body_len)
{
	struct sk_buff *orig, *nskb;
	struct net_device *dev;
	const struct iphdr *orig_iph;
	const struct udphdr *orig_uh;
	const struct ethhdr *orig_eth;
	size_t l2_len, ip_hdr_len, l2_l3_len, len, total_len;
	struct ethhdr *eth;
	struct iphdr *iph;
	struct udphdr *uh;
	u8 *dst;

	len = hdr_len + body_len;
	if (unlikely(!dctx || !dctx->raw_ctx || len == 0))
		return -EINVAL;

	orig = dctx->raw_ctx;
	dev = orig->dev;
	if (unlikely(!dev ||
		     (dev->type != ARPHRD_ETHER && dev->type != ARPHRD_LOOPBACK)))
		return -EOPNOTSUPP;

	if (unlikely(!skb_mac_header_was_set(orig) ||
		     skb_network_header(orig) <= skb_mac_header(orig) ||
		     orig->data <= skb_network_header(orig)))
		return -EINVAL;

	orig_iph = ip_hdr(orig);
	if (unlikely(orig_iph->version != 4 || orig_iph->ihl < 5))
		return -EINVAL;

	l2_len = (size_t)(skb_network_header(orig) - skb_mac_header(orig));
	ip_hdr_len = (size_t)orig_iph->ihl * 4;
	l2_l3_len = (size_t)(orig->data - skb_mac_header(orig));

	if (unlikely(l2_len < ETH_HLEN || l2_l3_len != l2_len + ip_hdr_len))
		return -EINVAL;

	if (unlikely(ip_hdr_len + sizeof(struct udphdr) + len > dev->mtu))
		return -EMSGSIZE;

	total_len = l2_l3_len + sizeof(struct udphdr) + len;
	nskb = alloc_skb(LL_MAX_HEADER + total_len, GFP_ATOMIC);
	if (unlikely(!nskb))
		return -ENOMEM;

	skb_reserve(nskb, LL_MAX_HEADER);
	skb_put(nskb, total_len);
	memcpy(nskb->data, skb_mac_header(orig), l2_l3_len);

	orig_eth = (const struct ethhdr *)skb_mac_header(orig);
	eth = (struct ethhdr *)nskb->data;
	memcpy(eth->h_source, orig_eth->h_dest, ETH_ALEN);
	memcpy(eth->h_dest, orig_eth->h_source, ETH_ALEN);

	iph = (struct iphdr *)(nskb->data + l2_len);
	iph->saddr = orig_iph->daddr;
	iph->daddr = orig_iph->saddr;
	iph->tot_len = htons((u16)(ip_hdr_len + sizeof(*uh) + len));
	iph->frag_off = htons(IP_DF);
	iph->ttl = 64;
	iph->check = 0;
	iph->check = ip_fast_csum((const unsigned char *)iph, iph->ihl);

	orig_uh = (const struct udphdr *)orig->data;
	uh = (struct udphdr *)((u8 *)iph + ip_hdr_len);
	uh->source = orig_uh->dest;
	uh->dest = orig_uh->source;
	uh->len = htons((u16)(sizeof(*uh) + len));
	uh->check = 0;

	dst = (u8 *)(uh + 1);
	if (hdr_len) {
		memcpy(dst, hdr, hdr_len);
		dst += hdr_len;
	}
	if (body_len)
		memcpy(dst, body, body_len);

	nskb->dev = dev;
	skb_dst_copy(nskb, orig);
	skb_reset_mac_header(nskb);
	skb_set_network_header(nskb, l2_len);
	skb_set_transport_header(nskb, l2_len + ip_hdr_len);
	nskb->protocol = htons(ETH_P_IP);
	nskb->pkt_type = PACKET_OUTGOING;
	nskb->ip_summed = CHECKSUM_NONE;
	nf_skip_egress(nskb, true);
	{
		bool has_rxq = skb_rx_queue_recorded(orig);
		u16 rxq = has_rxq ? skb_get_rx_queue(orig) : 0;

		aegean_dgram_xmit_skb(nskb, has_rxq, rxq);
	}
	this_cpu_inc(dgram_pcpu_stats.emits);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_dgram_emit_parts);

int aegean_dgram_emit(struct aegean_dgram_ctx *dctx, const void *buf, size_t len)
{
	return aegean_dgram_emit_parts(dctx, buf, len, NULL, 0);
}
EXPORT_SYMBOL_GPL(aegean_dgram_emit);

static int aegean_dgram_encap_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct aegean_dgram_sock *ds;
	struct aegean_slot *slot;
	struct aegean_cb_chain *chain;
	struct aegean_dgram_ctx dctx;
	const struct iphdr *iph;
	const struct udphdr *uh;
	const u8 *payload;
	size_t payload_len;
	u32 i;

	rcu_read_lock();
	ds = aegean_dgram_lookup_rcu(sk);
	if (unlikely(!ds || READ_ONCE(ds->detached))) {
		rcu_read_unlock();
		return 1;
	}

	slot = ds->slot;
	chain = aegean_slot_get_chain_rcu(slot);
	if (unlikely(!chain || chain->count == 0)) {
		rcu_read_unlock();
		return 1;
	}

	if (unlikely(skb->len < sizeof(struct udphdr))) {
		rcu_read_unlock();
		return 1;
	}

	if (unlikely(skb_is_nonlinear(skb) && skb_linearize(skb))) {
		rcu_read_unlock();
		return 1;
	}

	iph = ip_hdr(skb);
	uh = (const struct udphdr *)skb->data;

	dctx.saddr = iph->saddr;
	dctx.sport = uh->source;
	dctx.daddr = iph->daddr;
	dctx.dport = uh->dest;
	dctx.raw_ctx = skb;
	dctx.netns_inum = sock_net(sk)->ns.inum;

	payload = (const u8 *)(uh + 1);
	payload_len = skb->len - sizeof(*uh);

	for (i = 0; i < chain->count; i++) {
		struct aegean_active_cb *cb = chain->entries[i];
		struct aegean_dgram_verdict verdict = { 0 };
		enum aegean_dgram_act act;

		if (!aegean_cb_tryget(cb))
			continue;
		if (!cb->dgram.on_rx ||
		    !aegean_scope_matches_sock(&cb->scope, sk)) {
			aegean_cb_put(cb);
			continue;
		}

		aegean_slot_inc_calls(slot);
		act = cb->dgram.on_rx(&dctx, payload, payload_len,
				      &verdict, cb->priv);

		switch (act) {
		case AEGEAN_DGRAM_REPLY:
			if (likely(verdict.reply_buf &&
				   verdict.reply_len > 0 &&
				   aegean_dgram_reply_inplace(skb,
							      verdict.reply_buf,
							      verdict.reply_len) == 0)) {
				aegean_cb_put(cb);
				rcu_read_unlock();
				this_cpu_inc(dgram_pcpu_stats.fast_replies);
				return 0;
			}
			aegean_cb_put(cb);
			rcu_read_unlock();
			this_cpu_inc(dgram_pcpu_stats.passes);
			return 1;

		case AEGEAN_DGRAM_DROP:
			aegean_cb_put(cb);
			rcu_read_unlock();
			this_cpu_inc(dgram_pcpu_stats.drops);
			consume_skb(skb);
			return 0;

		case AEGEAN_DGRAM_PASS:
		default:
			aegean_cb_put(cb);
			break;
		}
	}

	rcu_read_unlock();
	this_cpu_inc(dgram_pcpu_stats.passes);
	return 1;
}

static void aegean_dgram_detach_sock(struct aegean_dgram_sock *ds)
{
	struct sock *sk = ds->sk;
	struct udp_sock *up = udp_sk(sk);
	unsigned long flags;
	bool did_detach = false;

	spin_lock_irqsave(&dgram_table_lock, flags);
	if (!ds->detached) {
		ds->detached = true;
		did_detach = true;

		if (READ_ONCE(up->encap_rcv) == aegean_dgram_encap_rcv) {
			WRITE_ONCE(up->encap_type, ds->orig_encap_type);
			WRITE_ONCE(up->encap_rcv, ds->orig_encap_rcv);
		}
		if (READ_ONCE(sk->sk_prot) == &aegean_udp_prot)
			WRITE_ONCE(sk->sk_prot, ds->orig_prot);

		hash_del_rcu(&ds->hnode);
		list_del_init(&ds->list);
	}
	spin_unlock_irqrestore(&dgram_table_lock, flags);

	if (did_detach) {
		atomic64_dec(&stat_dgram_active);
		aegean_dgram_put(ds);
	}
}

static int aegean_udp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
{
	struct aegean_dgram_sock *ds = NULL;
	struct proto *orig_prot = sk->sk_prot_creator;
	u8 small_buf[512];
	u8 *tx_buf = NULL;
	size_t copied = 0;
	bool want_tx = false;
	int ret;

	rcu_read_lock();
	ds = aegean_dgram_lookup_rcu(sk);
	if (ds && !READ_ONCE(ds->detached) && aegean_dgram_get_unless_zero(ds)) {
		struct aegean_cb_chain *chain =
			aegean_slot_get_chain_rcu(ds->slot);
		u32 i;

		orig_prot = ds->orig_prot;
		if (chain) {
			for (i = 0; i < chain->count; i++) {
				struct aegean_active_cb *cb = chain->entries[i];

				if (cb && cb->dgram.on_tx &&
				    aegean_scope_matches_sock(&cb->scope, sk)) {
					want_tx = true;
					break;
				}
			}
		}
	} else {
		ds = NULL;
	}
	rcu_read_unlock();

	if (ds && want_tx && size > 0) {
		struct iov_iter iter_copy = msg->msg_iter;
		size_t to_copy = min_t(size_t, size, AEGEAN_DGRAM_TX_COPY_MAX);

		if (to_copy <= sizeof(small_buf))
			tx_buf = small_buf;
		else
			tx_buf = kmalloc(to_copy, GFP_KERNEL);

		if (tx_buf)
			copied = copy_from_iter(tx_buf, to_copy, &iter_copy);
	}

	ret = orig_prot->sendmsg(sk, msg, size);

	if (ds) {
		if (ret > 0 && copied > 0 && tx_buf) {
			struct aegean_cb_chain *chain;
			struct aegean_dgram_ctx dctx = { 0 };
			struct inet_sock *inet = inet_sk(sk);
			u32 i;

			dctx.saddr = inet->inet_saddr;
			dctx.sport = inet->inet_sport;
			dctx.netns_inum = sock_net(sk)->ns.inum;
			if (msg->msg_name &&
			    msg->msg_namelen >= sizeof(struct sockaddr_in)) {
				const struct sockaddr_in *sin = msg->msg_name;

				dctx.daddr = sin->sin_addr.s_addr;
				dctx.dport = sin->sin_port;
			} else {
				dctx.daddr = inet->inet_daddr;
				dctx.dport = inet->inet_dport;
			}

			rcu_read_lock();
			chain = aegean_slot_get_chain_rcu(ds->slot);
			if (chain) {
				for (i = 0; i < chain->count; i++) {
					struct aegean_active_cb *cb =
						chain->entries[i];

					if (!aegean_cb_tryget(cb))
						continue;
					if (cb->dgram.on_tx &&
					    aegean_scope_matches_sock(&cb->scope,
								      sk))
						cb->dgram.on_tx(&dctx, tx_buf,
								copied,
								cb->priv);
					aegean_cb_put(cb);
				}
			}
			rcu_read_unlock();
		}
		aegean_dgram_put(ds);
	}

	if (tx_buf && tx_buf != small_buf)
		kfree(tx_buf);

	return ret;
}

static void aegean_udp_close(struct sock *sk, long timeout)
{
	struct aegean_dgram_sock *ds = NULL;
	struct proto *orig_prot = sk->sk_prot_creator;

	rcu_read_lock();
	ds = aegean_dgram_lookup_rcu(sk);
	if (ds && aegean_dgram_get_unless_zero(ds))
		orig_prot = ds->orig_prot;
	else
		ds = NULL;
	rcu_read_unlock();

	if (ds) {
		aegean_dgram_detach_sock(ds);
		aegean_dgram_put(ds);
	}

	orig_prot->close(sk, timeout);
}

static void aegean_dgram_attach_sock(struct sock *sk, struct aegean_slot *slot,
				     u16 port, gfp_t gfp)
{
	struct aegean_dgram_sock *ds;
	struct udp_sock *up = udp_sk(sk);
	struct proto *new_prot;
	unsigned long flags;

	new_prot = aegean_dgram_get_override_prot(sk);
	if (!new_prot)
		return;

	ds = kzalloc(sizeof(*ds), gfp);
	if (!ds)
		return;

	refcount_set(&ds->refcnt, 1);
	INIT_LIST_HEAD(&ds->list);
	sock_hold(sk);
	ds->sk = sk;
	ds->slot = slot;
	ds->port = port;
	ds->orig_prot = sk->sk_prot;

	spin_lock_irqsave(&dgram_table_lock, flags);
	if (unlikely(aegean_dgram_lookup_rcu(sk) ||
		     READ_ONCE(up->encap_type) != 0)) {
		spin_unlock_irqrestore(&dgram_table_lock, flags);
		sock_put(sk);
		kfree(ds);
		return;
	}

	ds->orig_encap_rcv = READ_ONCE(up->encap_rcv);
	ds->orig_encap_type = READ_ONCE(up->encap_type);

	hash_add_rcu(dgram_htable, &ds->hnode, (unsigned long)sk);
	list_add_tail(&ds->list, &dgram_all_list);

	WRITE_ONCE(up->encap_rcv, aegean_dgram_encap_rcv);
	smp_wmb();
	WRITE_ONCE(up->encap_type, AEGEAN_UDP_ENCAP_TYPE);
	WRITE_ONCE(sk->sk_prot, new_prot);
	spin_unlock_irqrestore(&dgram_table_lock, flags);

	atomic64_inc(&stat_dgram_attached);
	atomic64_inc(&stat_dgram_active);
}

static int aegean_dgram_scan_existing(struct aegean_slot *slot, u16 port)
{
	struct sock **socks;
	struct net *net;
	int i, n = 0;

	socks = kcalloc(AEGEAN_DGRAM_SCAN_MAX, sizeof(*socks), GFP_KERNEL);
	if (!socks)
		return -ENOMEM;

	rcu_read_lock();
	for_each_net_rcu(net) {
		struct udp_table *udptable = net->ipv4.udp_table;
		struct udp_hslot *hslot;
		struct sock *sk;

		if (!udptable)
			continue;

		hslot = udp_hashslot(udptable, net, port);
		sk_for_each_rcu(sk, &hslot->head) {
			if (sk->sk_family != AF_INET)
				continue;
			if (inet_sk(sk)->inet_num != port)
				continue;
			if (n >= AEGEAN_DGRAM_SCAN_MAX)
				break;
			if (refcount_inc_not_zero(&sk->sk_refcnt))
				socks[n++] = sk;
		}
		if (n >= AEGEAN_DGRAM_SCAN_MAX)
			break;
	}
	rcu_read_unlock();

	for (i = 0; i < n; i++) {
		aegean_dgram_attach_sock(socks[i], slot, port, GFP_KERNEL);
		sock_put(socks[i]);
	}

	kfree(socks);
	return n;
}

static int aegean_udp_bind_entry(struct kretprobe_instance *ri,
				 struct pt_regs *regs)
{
	struct aegean_bind_data *data = (struct aegean_bind_data *)ri->data;

	data->sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	data->snum = (u16)regs_get_kernel_argument(regs, 1);
	return 0;
}

static int aegean_udp_bind_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct aegean_bind_data *data = (struct aegean_bind_data *)ri->data;
	struct aegean_slot *slot;
	int ret = (int)regs_return_value(regs);

	if (ret != 0 || !data->sk || data->snum == 0)
		return 0;

	rcu_read_lock();
	slot = aegean_dgram_port_lookup_rcu(data->snum);
	if (slot)
		aegean_dgram_attach_sock(data->sk, slot, data->snum, GFP_ATOMIC);
	rcu_read_unlock();
	return 0;
}

static struct kretprobe aegean_udp_bind_krp = {
	.kp.symbol_name = "udp_lib_get_port",
	.entry_handler  = aegean_udp_bind_entry,
	.handler        = aegean_udp_bind_ret,
	.data_size      = sizeof(struct aegean_bind_data),
	.maxactive      = 64,
};

static void aegean_dgram_detach_port_socks(u16 port)
{
	for (;;) {
		struct aegean_dgram_sock *target = NULL;
		struct aegean_dgram_sock *ds;
		unsigned long flags;

		spin_lock_irqsave(&dgram_table_lock, flags);
		list_for_each_entry(ds, &dgram_all_list, list) {
			if (ds->port == port && aegean_dgram_get_unless_zero(ds)) {
				target = ds;
				break;
			}
		}
		spin_unlock_irqrestore(&dgram_table_lock, flags);

		if (!target)
			break;

		aegean_dgram_detach_sock(target);
		aegean_dgram_put(target);
	}
}

static int aegean_dgram_attach(struct aegean_slot *slot)
{
	struct aegean_dgram_port *pe;
	u16 port = slot->port;
	int attached, err;

	mutex_lock(&dgram_ctrl_mutex);

	list_for_each_entry(pe, &dgram_port_list, list) {
		if (pe->port == port) {
			mutex_unlock(&dgram_ctrl_mutex);
			return -EADDRINUSE;
		}
	}

	pe = kzalloc(sizeof(*pe), GFP_KERNEL);
	if (!pe) {
		mutex_unlock(&dgram_ctrl_mutex);
		return -ENOMEM;
	}

	if (dgram_port_users == 0) {
		udp_encap_enable();

		memset(&aegean_udp_bind_krp, 0, sizeof(aegean_udp_bind_krp));
		aegean_udp_bind_krp.kp.symbol_name = "udp_lib_get_port";
		aegean_udp_bind_krp.entry_handler = aegean_udp_bind_entry;
		aegean_udp_bind_krp.handler = aegean_udp_bind_ret;
		aegean_udp_bind_krp.data_size = sizeof(struct aegean_bind_data);
		aegean_udp_bind_krp.maxactive = 64;
		err = register_kretprobe(&aegean_udp_bind_krp);
		if (err) {
			udp_encap_disable();
			kfree(pe);
			mutex_unlock(&dgram_ctrl_mutex);
			pr_err("register_kretprobe(udp_lib_get_port) failed: %d\n",
			       err);
			return err;
		}
	}
	dgram_port_users++;

	pe->port = port;
	pe->slot = slot;
	list_add_tail_rcu(&pe->list, &dgram_port_list);
	slot->backend_priv = pe;

	mutex_unlock(&dgram_ctrl_mutex);

	attached = aegean_dgram_scan_existing(slot, port);
	pr_info("dgram hook attached to UDP port %u (existing sockets=%d)\n",
		port, attached >= 0 ? attached : 0);
	return 0;
}

static void aegean_dgram_detach(struct aegean_slot *slot)
{
	struct aegean_dgram_port *pe = slot->backend_priv;
	bool disable_encap = false;
	u16 port;

	if (!pe)
		return;

	mutex_lock(&dgram_ctrl_mutex);
	port = pe->port;
	list_del_rcu(&pe->list);
	slot->backend_priv = NULL;

	dgram_port_users--;
	if (dgram_port_users == 0) {
		unregister_kretprobe(&aegean_udp_bind_krp);
		disable_encap = true;
	}
	mutex_unlock(&dgram_ctrl_mutex);

	synchronize_rcu();
	aegean_dgram_detach_port_socks(port);
	synchronize_rcu();
	kfree_rcu(pe, rcu);

	if (disable_encap)
		udp_encap_disable();

	pr_info("dgram hook detached from UDP port %u\n", port);
}

static int aegean_dgram_validate(const struct aegean_hook_desc *desc)
{
	if (desc->dgram.port == 0 || !desc->dgram.on_rx)
		return -EINVAL;
	return 0;
}

static int aegean_dgram_init_cb(struct aegean_active_cb *cb,
				const struct aegean_hook_desc *desc)
{
	cb->dgram.on_rx = desc->dgram.on_rx;
	cb->dgram.on_tx = desc->dgram.on_tx;
	return 0;
}

static int aegean_dgram_init_slot(struct aegean_slot *slot,
				  const struct aegean_hook_desc *desc)
{
	slot->port = desc->dgram.port;
	return 0;
}

static bool aegean_dgram_target_matches(const struct aegean_slot *slot,
					const struct aegean_hook_desc *desc)
{
	return slot->port == desc->dgram.port;
}

static void aegean_dgram_format_target(const struct aegean_slot *slot,
				       struct seq_file *m)
{
	seq_printf(m, "port=%-6u", slot->port);
}

static void aegean_dgram_dump(struct seq_file *m)
{
	u64 fast_replies = 0, drops = 0, passes = 0, emits = 0;
	int cpu;

	for_each_possible_cpu(cpu) {
		const struct aegean_dgram_pcpu_stats *s =
			per_cpu_ptr(&dgram_pcpu_stats, cpu);

		fast_replies += READ_ONCE(s->fast_replies);
		drops        += READ_ONCE(s->drops);
		passes       += READ_ONCE(s->passes);
		emits        += READ_ONCE(s->emits);
	}

	seq_puts(m, "[UDP Dgram Backend]\n");
	seq_printf(m,
		   "  attached_total=%-8lld active_socks=%-6lld fast_replies=%-10llu drops=%-8llu passes=%-8llu emits=%llu\n",
		   atomic64_read(&stat_dgram_attached),
		   atomic64_read(&stat_dgram_active),
		   fast_replies, drops, passes, emits);
}

static const struct aegean_backend_ops aegean_dgram_backend_ops = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_SOCK_DGRAM,
	.name           = "SOCK_DGRAM",
	.validate       = aegean_dgram_validate,
	.init_cb        = aegean_dgram_init_cb,
	.init_slot      = aegean_dgram_init_slot,
	.target_matches = aegean_dgram_target_matches,
	.attach         = aegean_dgram_attach,
	.detach         = aegean_dgram_detach,
	.format_target  = aegean_dgram_format_target,
	.dump           = aegean_dgram_dump,
};

int aegean_dgram_init(void)
{
	return aegean_backend_register(&aegean_dgram_backend_ops);
}

void aegean_dgram_exit(void)
{
	aegean_backend_unregister(AEGEAN_HOOK_SOCK_DGRAM);
	rcu_barrier();
}
