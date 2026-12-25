// SPDX-License-Identifier: GPL-2.0
/*
 * AEGEAN_HOOK_SOCK_STREAM: stock-kernel TCP interception.
 *
 * A kretprobe on inet_csk_accept attaches to new connections on registered
 * ports. on_rx peeks sk_receive_queue without advancing copied_seq. Consume
 * and reply run in a high-priority worker under lock_sock(), then drain any
 * remaining pipelined bytes. PASSTHROUGH wakes userspace and holds later
 * bytes until sendmsg completes so replies stay in request order.
 *
 * If the socket later installs kernel TLS, the ULP replaces sk_prot and
 * sk_data_ready. The stream backend re-hooks those sockets, peeks decrypted
 * plaintext with MSG_PEEK, and sends replies through the TLS prot so on_rx
 * still sees application bytes after the handshake.
 */
#define pr_fmt(fmt) "aegean: " fmt

#include <linux/atomic.h>
#include <linux/hashtable.h>
#include <linux/in.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/net.h>
#include <linux/percpu.h>
#include <linux/poll.h>
#include <linux/preempt.h>
#include <linux/rculist.h>
#include <linux/refcount.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/uio.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <net/inet_connection_sock.h>
#include <net/inet_sock.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/tls.h>

#include "internal.h"

#define AEGEAN_CONN_HASH_BITS		10
#define AEGEAN_STREAM_PEEK_MAX		8192
#define AEGEAN_STREAM_INLINE_REPLY	2048

struct aegean_port_entry {
	struct list_head    list;
	struct rcu_head     rcu;
	u16                 port;
	struct aegean_slot *slot;
};

struct aegean_conn {
	struct hlist_node        hnode;
	struct hlist_node        id_hnode;
	struct list_head         list;
	struct rcu_head          rcu;
	refcount_t               refcnt;

	struct sock             *sk;
	struct socket           *kern_sock;	/* Non-NULL for aegean_stream_connect_v4 */
	struct aegean_slot      *slot;
	u16                      port;

	void                   (*orig_data_ready)(struct sock *sk);
	struct proto            *orig_prot;
	struct proto            *tcp_prot;
	const struct proto_ops  *orig_ops;
	struct aegean_stream_ctx sctx;

	spinlock_t               lock;
	bool                     detached;
	bool                     work_queued;
	bool                     rx_busy;
	bool                     rx_more;
	bool                     ktls_rx_armed;
	u32                      pending_passthrough;

	bool                     has_pending_action;
	u32                      expected_seq;
	size_t                   consume_len;
	size_t                   reply_len;
	u8                      *reply_dyn;
	u8                       reply_inline[AEGEAN_STREAM_INLINE_REPLY];

	struct work_struct       work;
};

struct aegean_stream_send_req {
	struct work_struct work;
	struct aegean_conn *conn;
	size_t              len;
	u8                  data[];
};

static DEFINE_MUTEX(stream_ctrl_mutex);
static LIST_HEAD(port_list);
static int accept_probe_users;

static DEFINE_SPINLOCK(conn_table_lock);
static DEFINE_HASHTABLE(conn_htable, AEGEAN_CONN_HASH_BITS);
static DEFINE_HASHTABLE(conn_id_htable, AEGEAN_CONN_HASH_BITS);
static LIST_HEAD(conn_all_list);

static DEFINE_SPINLOCK(prot_init_lock);
static struct proto aegean_tcp_prot;
static struct proto aegean_tcpv6_prot;
static bool aegean_tcp_prot_ready;
static bool aegean_tcpv6_prot_ready;
static struct proto aegean_tls_prot;
static struct proto aegean_tlsv6_prot;
static bool aegean_tls_prot_ready;
static bool aegean_tlsv6_prot_ready;

static DEFINE_SPINLOCK(ops_init_lock);
static struct proto_ops aegean_inet_ops;
static struct proto_ops aegean_tls_ops;
static struct proto_ops aegean_inet6_ops;
static bool aegean_inet_ops_ready;
static bool aegean_tls_ops_ready;
static bool aegean_inet6_ops_ready;

static struct workqueue_struct *aegean_stream_wq;
static u8 * __percpu *aegean_rx_peek_bufs;

static atomic64_t aegean_conn_id_seq = ATOMIC64_INIT(0);
static atomic64_t stat_conns_attached = ATOMIC64_INIT(0);
static atomic64_t stat_conns_active = ATOMIC64_INIT(0);
static atomic64_t stat_fast_replies = ATOMIC64_INIT(0);
static atomic64_t stat_passthroughs = ATOMIC64_INIT(0);

static void aegean_sk_data_ready(struct sock *sk);
static void aegean_rehook_ulp(struct sock *sk);
static void aegean_wake_ready(struct aegean_conn *conn, struct sock *sk);
static void aegean_sock_wake(struct sock *sk);
static int  aegean_tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size);
static int  aegean_tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			       int flags);
static void aegean_tcp_close(struct sock *sk, long timeout);
static __poll_t aegean_tcp_poll(struct file *file, struct socket *sock,
				struct poll_table_struct *wait);

static bool aegean_conn_kernel_owns(struct aegean_conn *conn)
{
	return !READ_ONCE(conn->detached) &&
	       READ_ONCE(conn->pending_passthrough) == 0;
}

static void aegean_conn_free_rcu(struct rcu_head *rcu)
{
	struct aegean_conn *conn = container_of(rcu, struct aegean_conn, rcu);

	kfree(conn->reply_dyn);
	if (conn->sk)
		sock_put(conn->sk);
	kfree(conn);
}

static inline void aegean_conn_put(struct aegean_conn *conn)
{
	if (refcount_dec_and_test(&conn->refcnt))
		call_rcu(&conn->rcu, aegean_conn_free_rcu);
}

static inline bool aegean_conn_get_unless_zero(struct aegean_conn *conn)
{
	return refcount_inc_not_zero(&conn->refcnt);
}

static struct aegean_conn *aegean_conn_lookup_rcu(struct sock *sk)
{
	struct aegean_conn *conn;

	hash_for_each_possible_rcu(conn_htable, conn, hnode, (unsigned long)sk) {
		if (conn->sk == sk)
			return conn;
	}
	return NULL;
}

static struct aegean_conn *aegean_conn_lookup_id_rcu(u64 conn_id)
{
	struct aegean_conn *conn;

	hash_for_each_possible_rcu(conn_id_htable, conn, id_hnode,
				   (unsigned long)conn_id) {
		if (conn->sctx.conn_id == conn_id)
			return conn;
	}
	return NULL;
}

static struct aegean_slot *aegean_port_lookup_rcu(u16 port)
{
	struct aegean_port_entry *pe;

	list_for_each_entry_rcu(pe, &port_list, list) {
		if (pe->port == port)
			return pe->slot;
	}
	return NULL;
}

static size_t aegean_peek_rx_queue(struct sock *sk, u8 *dst, size_t max_len,
				   u32 *out_seq, bool *has_fin)
{
	struct tcp_sock *tp = tcp_sk(sk);
	u32 seq = READ_ONCE(tp->copied_seq);
	struct sk_buff *skb;
	size_t total = 0;

	*out_seq = seq;
	*has_fin = false;

	skb_queue_walk(&sk->sk_receive_queue, skb) {
		u32 skb_seq = TCP_SKB_CB(skb)->seq;
		u32 offset;
		size_t avail, chunk;

		if (unlikely(TCP_SKB_CB(skb)->tcp_flags & TCPHDR_SYN))
			skb_seq++;

		if (before(seq, skb_seq))
			break;

		offset = seq - skb_seq;
		if (offset < skb->len) {
			avail = skb->len - offset;
			chunk = min(avail, max_len - total);
			if (skb_copy_bits(skb, offset, dst + total, chunk) < 0)
				break;
			total += chunk;
			seq += chunk;
			if (total >= max_len)
				break;
		}

		if (TCP_SKB_CB(skb)->tcp_flags & TCPHDR_FIN) {
			*has_fin = true;
			break;
		}
	}

	return total;
}

static int aegean_conn_stash_reply_locked(struct aegean_conn *conn,
					  const void *buf, size_t len)
{
	kfree(conn->reply_dyn);
	conn->reply_dyn = NULL;
	conn->reply_len = 0;

	if (!len)
		return 0;
	if (!buf)
		return -EINVAL;

	if (len <= AEGEAN_STREAM_INLINE_REPLY) {
		memcpy(conn->reply_inline, buf, len);
	} else {
		conn->reply_dyn = kmalloc(len, GFP_ATOMIC);
		if (!conn->reply_dyn)
			return -ENOMEM;
		memcpy(conn->reply_dyn, buf, len);
	}

	conn->reply_len = len;
	return 0;
}

static int aegean_consume_actor(read_descriptor_t *desc, struct sk_buff *skb,
				unsigned int offset, size_t len)
{
	size_t take = min_t(size_t, desc->count, len);

	desc->count -= take;
	desc->written += take;
	return (int)take;
}

static int aegean_send_reply_locked(struct sock *sk, const u8 *buf, size_t len)
{
	size_t sent = 0;

	while (sent < len) {
		struct kvec iov = {
			.iov_base = (void *)(buf + sent),
			.iov_len  = len - sent,
		};
		struct msghdr msg = {
			.msg_flags = MSG_NOSIGNAL,
		};
		int ret;

		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &iov, 1, len - sent);
		ret = tcp_sendmsg_locked(sk, &msg, len - sent);
		if (ret <= 0)
			return ret;
		sent += ret;
	}
	return 0;
}

static bool aegean_sk_ktls_rx(const struct sock *sk)
{
	return tls_sw_has_ctx_rx(sk);
}

static bool aegean_sk_ktls_tx(const struct sock *sk)
{
	return tls_sw_has_ctx_tx(sk);
}

static int aegean_tls_recv(struct aegean_conn *conn, u8 *dst, size_t len,
			   int flags)
{
	struct kvec iov = {
		.iov_base = dst,
		.iov_len = len,
	};
	struct msghdr msg = {
		.msg_flags = flags | MSG_NOSIGNAL,
	};

	if (!conn->orig_prot || !conn->orig_prot->recvmsg)
		return -EINVAL;
	iov_iter_kvec(&msg.msg_iter, ITER_DEST, &iov, 1, len);
	return conn->orig_prot->recvmsg(conn->sk, &msg, len, flags);
}

static int aegean_send_reply_tls(struct aegean_conn *conn, const u8 *buf,
				 size_t len)
{
	size_t sent = 0;

	if (!conn->orig_prot || !conn->orig_prot->sendmsg)
		return -EINVAL;

	while (sent < len) {
		struct kvec iov = {
			.iov_base = (void *)(buf + sent),
			.iov_len = len - sent,
		};
		struct msghdr msg = {
			.msg_flags = MSG_NOSIGNAL | MSG_DONTWAIT,
		};
		int ret;

		iov_iter_kvec(&msg.msg_iter, ITER_SOURCE, &iov, 1, len - sent);
		ret = conn->orig_prot->sendmsg(conn->sk, &msg, len - sent);
		if (ret <= 0)
			return ret;
		sent += ret;
	}
	return 0;
}

static void aegean_conn_queue_work(struct aegean_conn *conn)
{
	unsigned long flags;
	bool queued = false;

	spin_lock_irqsave(&conn->lock, flags);
	if (!conn->detached && !conn->work_queued &&
	    aegean_conn_get_unless_zero(conn)) {
		conn->work_queued = true;
		queued = true;
	}
	spin_unlock_irqrestore(&conn->lock, flags);
	if (queued && aegean_stream_wq)
		queue_work_on(raw_smp_processor_id(), aegean_stream_wq,
			      &conn->work);
}

/*
 * Walk the slot's RCU priority chain for one stream RX peek.
 * Caller must hold local_bh_disable() and rcu_read_lock().
 * On CONSUME_REPLY / CONSUME_SILENT, *out_cb holds a live percpu_ref that
 * the caller MUST release with aegean_cb_put(*out_cb) after stashing reply_buf.
 */
static enum aegean_stream_act
aegean_stream_eval_chain(struct aegean_conn *conn,
			 const u8 *peek_buf, size_t peeked,
			 struct aegean_stream_verdict *verdict,
			 struct aegean_active_cb **out_cb,
			 bool *had_any_cb)
{
	struct aegean_cb_chain *chain = aegean_slot_get_chain_rcu(conn->slot);
	u32 i;

	*out_cb = NULL;
	*had_any_cb = false;
	if (unlikely(!chain || chain->count == 0))
		return AEGEAN_STREAM_PASSTHROUGH;

	for (i = 0; i < chain->count; i++) {
		struct aegean_active_cb *cb = chain->entries[i];
		enum aegean_stream_act act;

		if (!aegean_cb_tryget(cb))
			continue;
		if (!cb->stream.on_rx ||
		    !aegean_scope_matches_sock(&cb->scope, conn->sk)) {
			aegean_cb_put(cb);
			continue;
		}

		*had_any_cb = true;
		memset(verdict, 0, sizeof(*verdict));
		aegean_slot_inc_calls(conn->slot);
		act = cb->stream.on_rx(&conn->sctx, peek_buf, peeked,
				       verdict, cb->priv);

		if (act == AEGEAN_STREAM_PASSTHROUGH) {
			aegean_cb_put(cb);
			continue;
		}

		if (act == AEGEAN_STREAM_CONSUME_REPLY ||
		    act == AEGEAN_STREAM_CONSUME_SILENT) {
			*out_cb = cb;
			return act;
		}

		aegean_cb_put(cb);
		return AEGEAN_STREAM_NEED_MORE;
	}

	return AEGEAN_STREAM_PASSTHROUGH;
}

static void aegean_conn_worker_ktls(struct aegean_conn *conn)
{
	struct sock *sk = conn->sk;
	bool wake_user = false;
	u8 *peek_buf;
	u8 consume_buf[512];

	peek_buf = kmalloc(AEGEAN_STREAM_PEEK_MAX, GFP_KERNEL);
	if (!peek_buf) {
		unsigned long flags;

		spin_lock_irqsave(&conn->lock, flags);
		conn->work_queued = false;
		spin_unlock_irqrestore(&conn->lock, flags);
		aegean_conn_put(conn);
		return;
	}

	for (;;) {
		struct aegean_active_cb *cb = NULL;
		struct aegean_stream_verdict verdict;
		enum aegean_stream_act act;
		bool had_any_cb = false;
		unsigned long flags;
		int peeked;
		int n;

		spin_lock_irqsave(&conn->lock, flags);
		if (conn->detached) {
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			break;
		}
		if (conn->rx_busy) {
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			break;
		}
		spin_unlock_irqrestore(&conn->lock, flags);

		peeked = aegean_tls_recv(conn, peek_buf, AEGEAN_STREAM_PEEK_MAX,
					 MSG_PEEK | MSG_DONTWAIT);
		if (peeked <= 0) {
			spin_lock_irqsave(&conn->lock, flags);
			if (conn->rx_more && !conn->detached) {
				conn->rx_more = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				continue;
			}
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			if (sk->sk_state != TCP_ESTABLISHED ||
			    (sk->sk_shutdown & RCV_SHUTDOWN))
				wake_user = true;
			break;
		}

		local_bh_disable();
		rcu_read_lock();
		act = aegean_stream_eval_chain(conn, peek_buf, (size_t)peeked,
					       &verdict, &cb, &had_any_cb);

		if ((act == AEGEAN_STREAM_CONSUME_REPLY ||
		     act == AEGEAN_STREAM_CONSUME_SILENT) &&
		    verdict.consume_len > 0 &&
		    verdict.consume_len <= (size_t)peeked) {
			size_t left = verdict.consume_len;
			size_t reply_len = (act == AEGEAN_STREAM_CONSUME_REPLY) ?
					   verdict.reply_len : 0;
			u8 *reply_copy = NULL;
			int st = 0;

			if (reply_len > 0 && verdict.reply_buf) {
				reply_copy = kmemdup(verdict.reply_buf, reply_len,
						     GFP_ATOMIC);
				if (!reply_copy)
					st = -ENOMEM;
			}
			if (cb)
				aegean_cb_put(cb);
			rcu_read_unlock();
			local_bh_enable();

			if (st) {
				spin_lock_irqsave(&conn->lock, flags);
				conn->pending_passthrough++;
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				wake_user = true;
				kfree(reply_copy);
				break;
			}

			while (left > 0) {
				size_t chunk = min_t(size_t, left, sizeof(consume_buf));

				n = aegean_tls_recv(conn, consume_buf, chunk,
						    MSG_DONTWAIT);
				if (n <= 0)
					break;
				left -= (size_t)n;
			}
			if (left == 0 && reply_len > 0 && reply_copy) {
				aegean_send_reply_tls(conn, reply_copy, reply_len);
				atomic64_inc(&stat_fast_replies);
			}
			kfree(reply_copy);
			continue;
		}

		if (cb)
			aegean_cb_put(cb);
		rcu_read_unlock();
		local_bh_enable();

		if (act == AEGEAN_STREAM_NEED_MORE) {
			spin_lock_irqsave(&conn->lock, flags);
			if (conn->rx_more) {
				conn->rx_more = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				continue;
			}
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			if (sk->sk_shutdown & RCV_SHUTDOWN)
				wake_user = true;
			break;
		}

		spin_lock_irqsave(&conn->lock, flags);
		conn->pending_passthrough++;
		conn->work_queued = false;
		spin_unlock_irqrestore(&conn->lock, flags);
		if (had_any_cb)
			atomic64_inc(&stat_passthroughs);
		wake_user = true;
		break;
	}

	kfree(peek_buf);
	if (wake_user) {
		aegean_wake_ready(conn, sk);
		aegean_sock_wake(sk);
	}
	aegean_conn_put(conn);
}

static void aegean_conn_worker(struct work_struct *work)
{
	struct aegean_conn *conn = container_of(work, struct aegean_conn, work);
	struct sock *sk = conn->sk;
	bool wake_user = false;
	u8 *local_reply = NULL;
	size_t local_reply_cap = 0;

	aegean_rehook_ulp(sk);
	if (aegean_sk_ktls_rx(sk)) {
		aegean_conn_worker_ktls(conn);
		return;
	}

	lock_sock(sk);

	for (;;) {
		size_t consume_len = 0;
		size_t reply_len = 0;
		u32 expected_seq = 0;
		bool do_action = false;
		unsigned long flags;

		spin_lock_irqsave(&conn->lock, flags);
		if (conn->detached) {
			conn->work_queued = false;
			conn->has_pending_action = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			break;
		}

		if (conn->rx_busy) {
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			break;
		}

		if (conn->has_pending_action) {
			do_action = true;
			expected_seq = conn->expected_seq;
			consume_len = conn->consume_len;
			reply_len = conn->reply_len;
			conn->has_pending_action = false;

			if (reply_len > 0) {
				if (reply_len > local_reply_cap) {
					kfree(local_reply);
					local_reply = kmalloc(reply_len, GFP_ATOMIC);
					local_reply_cap = local_reply ? reply_len : 0;
				}
				if (local_reply) {
					const u8 *src = conn->reply_dyn ?
							conn->reply_dyn :
							conn->reply_inline;
					memcpy(local_reply, src, reply_len);
				} else {
					do_action = false;
					conn->pending_passthrough++;
					conn->work_queued = false;
					wake_user = true;
				}
			}
			kfree(conn->reply_dyn);
			conn->reply_dyn = NULL;
			conn->reply_len = 0;
		}
		spin_unlock_irqrestore(&conn->lock, flags);

		if (wake_user)
			break;

		if (do_action) {
			struct tcp_sock *tp = tcp_sk(sk);

			if (sk->sk_state != TCP_ESTABLISHED &&
			    sk->sk_state != TCP_CLOSE_WAIT) {
				spin_lock_irqsave(&conn->lock, flags);
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				wake_user = true;
				break;
			}

			if (READ_ONCE(tp->copied_seq) == expected_seq &&
			    consume_len > 0) {
				read_descriptor_t desc = {
					.count   = consume_len,
					.written = 0,
				};

				tcp_read_sock(sk, &desc, aegean_consume_actor);
				if (desc.written == consume_len &&
				    reply_len > 0 && local_reply) {
					aegean_send_reply_locked(sk, local_reply,
								 reply_len);
					atomic64_inc(&stat_fast_replies);
				}
			}
		}

		{
			struct aegean_active_cb *cb = NULL;
			struct aegean_stream_verdict verdict;
			enum aegean_stream_act act;
			bool had_any_cb = false;
			u8 *peek_buf;
			u32 cur_seq = 0;
			bool has_fin = false;
			size_t peeked;

			spin_lock_irqsave(&conn->lock, flags);
			if (conn->rx_busy) {
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				break;
			}
			spin_unlock_irqrestore(&conn->lock, flags);

			local_bh_disable();
			peek_buf = *this_cpu_ptr(aegean_rx_peek_bufs);
			peeked = aegean_peek_rx_queue(sk, peek_buf,
						      AEGEAN_STREAM_PEEK_MAX,
						      &cur_seq, &has_fin);
			if (peeked == 0) {
				local_bh_enable();
				spin_lock_irqsave(&conn->lock, flags);
				if (conn->rx_more && !conn->detached) {
					conn->rx_more = false;
					spin_unlock_irqrestore(&conn->lock, flags);
					continue;
				}
				conn->work_queued = false;
				spin_unlock_irqrestore(&conn->lock, flags);
				if (has_fin ||
				    sk->sk_state != TCP_ESTABLISHED ||
				    (sk->sk_shutdown & RCV_SHUTDOWN))
					wake_user = true;
				break;
			}

			rcu_read_lock();
			act = aegean_stream_eval_chain(conn, peek_buf, peeked,
						       &verdict, &cb,
						       &had_any_cb);

			if (act == AEGEAN_STREAM_CONSUME_SILENT &&
			    verdict.consume_len > 0 &&
			    verdict.consume_len <= peeked) {
				size_t clen = verdict.consume_len;
				struct tcp_sock *tp = tcp_sk(sk);

				if (cb)
					aegean_cb_put(cb);
				rcu_read_unlock();
				local_bh_enable();

				if (READ_ONCE(tp->copied_seq) == cur_seq) {
					read_descriptor_t desc = {
						.count   = clen,
						.written = 0,
					};

					tcp_read_sock(sk, &desc, aegean_consume_actor);
				}
				continue;
			}

			if (act == AEGEAN_STREAM_CONSUME_REPLY &&
			    verdict.consume_len > 0 &&
			    verdict.consume_len <= peeked) {
				int st;

				spin_lock_irqsave(&conn->lock, flags);
				st = aegean_conn_stash_reply_locked(conn,
								    verdict.reply_buf,
								    verdict.reply_len);
				if (st == 0) {
					conn->has_pending_action = true;
					conn->expected_seq = cur_seq;
					conn->consume_len = verdict.consume_len;
				} else {
					conn->pending_passthrough++;
					conn->work_queued = false;
					wake_user = true;
				}
				spin_unlock_irqrestore(&conn->lock, flags);

				if (cb)
					aegean_cb_put(cb);
				rcu_read_unlock();
				local_bh_enable();
				if (wake_user)
					break;
				continue;
			}

			if (cb)
				aegean_cb_put(cb);
			rcu_read_unlock();
			local_bh_enable();

			if (act == AEGEAN_STREAM_NEED_MORE) {
				bool retry = false;

				spin_lock_irqsave(&conn->lock, flags);
				if (conn->rx_more) {
					conn->rx_more = false;
					retry = true;
				} else {
					conn->work_queued = false;
				}
				spin_unlock_irqrestore(&conn->lock, flags);
				if (retry)
					continue;
				if (has_fin || (sk->sk_shutdown & RCV_SHUTDOWN))
					wake_user = true;
				break;
			}

			spin_lock_irqsave(&conn->lock, flags);
			conn->pending_passthrough++;
			conn->work_queued = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			if (had_any_cb)
				atomic64_inc(&stat_passthroughs);
			wake_user = true;
			break;
		}
	}

	release_sock(sk);
	kfree(local_reply);

	if (wake_user && conn->orig_data_ready)
		conn->orig_data_ready(sk);

	aegean_conn_put(conn);
}

static void aegean_sk_data_ready(struct sock *sk)
{
	struct aegean_conn *conn;
	struct aegean_active_cb *cb;
	struct aegean_stream_verdict verdict;
	enum aegean_stream_act act;
	void (*orig_ready)(struct sock *sk) = NULL;
	unsigned long flags;
	u8 *peek_buf;
	u32 cur_seq = 0;
	bool has_fin = false;
	size_t peeked;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (unlikely(!conn)) {
		void (*cur_fn)(struct sock *sk) = READ_ONCE(sk->sk_data_ready);

		rcu_read_unlock();
		if (cur_fn && cur_fn != aegean_sk_data_ready)
			cur_fn(sk);
		return;
	}

	orig_ready = conn->orig_data_ready;

	if (aegean_sk_ktls_rx(sk)) {
		spin_lock_irqsave(&conn->lock, flags);
		if (unlikely(conn->detached) || conn->pending_passthrough > 0) {
			spin_unlock_irqrestore(&conn->lock, flags);
			rcu_read_unlock();
			if (orig_ready)
				orig_ready(sk);
			return;
		}
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		aegean_conn_queue_work(conn);
		return;
	}

	spin_lock_irqsave(&conn->lock, flags);
	if (unlikely(conn->detached)) {
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if (conn->pending_passthrough > 0) {
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if (conn->work_queued || conn->rx_busy) {
		conn->rx_more = true;
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		return;
	}
	conn->rx_busy = true;
	spin_unlock_irqrestore(&conn->lock, flags);

	local_bh_disable();
	peek_buf = *this_cpu_ptr(aegean_rx_peek_bufs);
	peeked = aegean_peek_rx_queue(sk, peek_buf, AEGEAN_STREAM_PEEK_MAX,
				      &cur_seq, &has_fin);
	if (peeked == 0) {
		bool queued = false;

		local_bh_enable();
		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		if ((conn->rx_more || conn->has_pending_action) &&
		    !conn->detached && !conn->work_queued &&
		    aegean_conn_get_unless_zero(conn)) {
			conn->work_queued = true;
			queued = true;
		}
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (queued) {
			queue_work_on(raw_smp_processor_id(),
				      aegean_stream_wq, &conn->work);
			return;
		}
		if (orig_ready &&
		    (has_fin || sk->sk_state != TCP_ESTABLISHED ||
		     (sk->sk_shutdown & RCV_SHUTDOWN)))
			orig_ready(sk);
		return;
	}

	{
		bool had_any_cb = false;

		cb = NULL;
		act = aegean_stream_eval_chain(conn, peek_buf, peeked,
					       &verdict, &cb, &had_any_cb);
		if (!had_any_cb) {
			local_bh_enable();
			spin_lock_irqsave(&conn->lock, flags);
			conn->rx_busy = false;
			spin_unlock_irqrestore(&conn->lock, flags);
			rcu_read_unlock();
			if (orig_ready)
				orig_ready(sk);
			return;
		}
	}

	if ((act == AEGEAN_STREAM_CONSUME_REPLY ||
	     act == AEGEAN_STREAM_CONSUME_SILENT) &&
	    verdict.consume_len > 0 && verdict.consume_len <= peeked) {
		size_t rlen = (act == AEGEAN_STREAM_CONSUME_REPLY) ?
			      verdict.reply_len : 0;
		bool queued = false;
		bool handled = false;

		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		if (!conn->detached &&
		    aegean_conn_stash_reply_locked(conn, verdict.reply_buf,
						   rlen) == 0) {
			conn->has_pending_action = true;
			conn->expected_seq = cur_seq;
			conn->consume_len = verdict.consume_len;
			handled = true;
			if (!conn->work_queued &&
			    aegean_conn_get_unless_zero(conn)) {
				conn->work_queued = true;
				queued = true;
			} else {
				conn->rx_more = true;
			}
		}
		spin_unlock_irqrestore(&conn->lock, flags);

		if (cb)
			aegean_cb_put(cb);
		local_bh_enable();
		rcu_read_unlock();

		if (queued) {
			queue_work_on(raw_smp_processor_id(),
				      aegean_stream_wq, &conn->work);
			return;
		}
		if (handled)
			return;
		if (orig_ready)
			orig_ready(sk);
		return;
	}

	if (cb)
		aegean_cb_put(cb);
	local_bh_enable();

	if (act == AEGEAN_STREAM_NEED_MORE) {
		bool queued = false;

		spin_lock_irqsave(&conn->lock, flags);
		conn->rx_busy = false;
		if (conn->rx_more && !conn->detached && !conn->work_queued &&
		    aegean_conn_get_unless_zero(conn)) {
			conn->work_queued = true;
			queued = true;
		}
		spin_unlock_irqrestore(&conn->lock, flags);
		rcu_read_unlock();
		if (queued) {
			queue_work_on(raw_smp_processor_id(),
				      aegean_stream_wq, &conn->work);
			return;
		}
		if (orig_ready &&
		    (has_fin || (sk->sk_shutdown & RCV_SHUTDOWN)))
			orig_ready(sk);
		return;
	}

	spin_lock_irqsave(&conn->lock, flags);
	conn->rx_busy = false;
	if (!conn->detached)
		conn->pending_passthrough++;
	spin_unlock_irqrestore(&conn->lock, flags);
	atomic64_inc(&stat_passthroughs);

	rcu_read_unlock();
	if (orig_ready)
		orig_ready(sk);
}

static int aegean_tcp_sendmsg(struct sock *sk, struct msghdr *msg, size_t size)
{
	struct aegean_conn *conn = NULL;
	struct proto *orig_prot = sk->sk_prot_creator;
	u8 small_buf[512];
	u8 *tx_buf = NULL;
	size_t copied = 0;
	int ret;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (conn && aegean_conn_get_unless_zero(conn))
		orig_prot = conn->orig_prot;
	else
		conn = NULL;
	rcu_read_unlock();

	if (conn && size > 0 && !READ_ONCE(conn->detached)) {
		struct iov_iter iter_copy = msg->msg_iter;
		size_t to_copy = min_t(size_t, size, AEGEAN_STREAM_PEEK_MAX);

		if (to_copy <= sizeof(small_buf))
			tx_buf = small_buf;
		else
			tx_buf = kmalloc(to_copy, GFP_KERNEL);

		if (tx_buf)
			copied = copy_from_iter(tx_buf, to_copy, &iter_copy);
	}

	aegean_rehook_ulp(sk);
	if (conn && conn->orig_prot)
		orig_prot = conn->orig_prot;

	ret = orig_prot->sendmsg(sk, msg, size);

	if (conn) {
		if (ret > 0) {
			unsigned long flags;

			if (tx_buf && copied > 0) {
				struct aegean_cb_chain *chain;
				size_t n = min_t(size_t, (size_t)ret, copied);
				u32 i;

				rcu_read_lock();
				chain = aegean_slot_get_chain_rcu(conn->slot);
				if (chain) {
					for (i = 0; i < chain->count; i++) {
						struct aegean_active_cb *cb =
							chain->entries[i];

						if (!aegean_cb_tryget(cb))
							continue;
						if (cb->stream.on_tx &&
						    aegean_scope_matches_sock(&cb->scope,
									      sk))
							cb->stream.on_tx(&conn->sctx,
									 tx_buf,
									 n,
									 cb->priv);
						aegean_cb_put(cb);
					}
				}
				rcu_read_unlock();
			}

			spin_lock_irqsave(&conn->lock, flags);
			if (conn->pending_passthrough > 0)
				conn->pending_passthrough--;
			spin_unlock_irqrestore(&conn->lock, flags);

			if (aegean_sk_ktls_rx(sk) ||
			    !skb_queue_empty_lockless(&sk->sk_receive_queue))
				aegean_conn_queue_work(conn);
		}
		aegean_conn_put(conn);
	}

	if (tx_buf && tx_buf != small_buf)
		kfree(tx_buf);

	return ret;
}

static int aegean_tcp_recvmsg(struct sock *sk, struct msghdr *msg, size_t len,
			      int flags)
{
	struct aegean_conn *conn = NULL;
	int (*orig_recvmsg)(struct sock *sk, struct msghdr *msg, size_t len,
			    int flags) = sk->sk_prot_creator->recvmsg;
	int ret;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (conn && aegean_conn_get_unless_zero(conn))
		orig_recvmsg = conn->orig_prot->recvmsg;
	else
		conn = NULL;
	rcu_read_unlock();

	aegean_rehook_ulp(sk);
	if (conn && conn->orig_prot && conn->orig_prot->recvmsg)
		orig_recvmsg = conn->orig_prot->recvmsg;

	if (conn) {
		if (aegean_sk_ktls_rx(sk) && aegean_conn_kernel_owns(conn))
			aegean_conn_queue_work(conn);
		while (aegean_conn_kernel_owns(conn)) {
			if (sk->sk_err || (sk->sk_shutdown & RCV_SHUTDOWN) ||
			    sk->sk_state == TCP_CLOSE) {
				break;
			}
			if (flags & MSG_DONTWAIT) {
				aegean_conn_put(conn);
				return -EAGAIN;
			}
			if (signal_pending(current)) {
				aegean_conn_put(conn);
				return -ERESTARTSYS;
			}
			wait_event_interruptible(*sk_sleep(sk),
						 !aegean_conn_kernel_owns(conn) ||
						 sk->sk_err ||
						 (sk->sk_shutdown & RCV_SHUTDOWN) ||
						 sk->sk_state == TCP_CLOSE);
		}
	}

	ret = orig_recvmsg(sk, msg, len, flags);
	if (conn)
		aegean_conn_put(conn);
	return ret;
}

static __poll_t aegean_tcp_poll(struct file *file, struct socket *sock,
				struct poll_table_struct *wait)
{
	struct sock *sk = sock->sk;
	struct aegean_conn *conn;
	const struct proto_ops *orig_ops = sock->ops;
	__poll_t mask;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (conn && aegean_conn_get_unless_zero(conn))
		orig_ops = conn->orig_ops ?: sock->ops;
	else
		conn = NULL;
	rcu_read_unlock();

	aegean_rehook_ulp(sk);
	mask = orig_ops->poll(file, sock, wait);
	if (conn) {
		if (aegean_sk_ktls_rx(sk) && aegean_conn_kernel_owns(conn))
			aegean_conn_queue_work(conn);
		if (aegean_conn_kernel_owns(conn) &&
		    !(sk->sk_shutdown & RCV_SHUTDOWN) &&
		    sk->sk_state == TCP_ESTABLISHED)
			mask &= ~(EPOLLIN | EPOLLRDNORM | EPOLLPRI);
		/*
		 * kTLS poll starts from tcp_poll(). After MSG_PEEK the TCP
		 * queue is empty even though decrypted bytes sit on rx_list,
		 * so PASSTHROUGH must advertise EPOLLIN itself.
		 */
		if (aegean_sk_ktls_rx(sk) &&
		    READ_ONCE(conn->pending_passthrough) > 0 &&
		    !(sk->sk_shutdown & RCV_SHUTDOWN) &&
		    sk->sk_state == TCP_ESTABLISHED)
			mask |= EPOLLIN | EPOLLRDNORM;
		aegean_conn_put(conn);
	}
	return mask;
}

static const struct proto_ops *aegean_get_override_ops(struct sock *sk)
{
	unsigned long flags;
	struct socket *sock = sk->sk_socket;

	if (!sock || !sock->ops)
		return NULL;

	if (sk->sk_family == AF_INET) {
		if (unlikely(!READ_ONCE(aegean_inet_ops_ready))) {
			spin_lock_irqsave(&ops_init_lock, flags);
			if (!aegean_inet_ops_ready) {
				aegean_inet_ops = *sock->ops;
				aegean_inet_ops.poll = aegean_tcp_poll;
				smp_store_release(&aegean_inet_ops_ready, true);
			}
			spin_unlock_irqrestore(&ops_init_lock, flags);
		}
		return &aegean_inet_ops;
	}

	if (sk->sk_family == AF_INET6) {
		if (unlikely(!READ_ONCE(aegean_inet6_ops_ready))) {
			spin_lock_irqsave(&ops_init_lock, flags);
			if (!aegean_inet6_ops_ready) {
				aegean_inet6_ops = *sock->ops;
				aegean_inet6_ops.poll = aegean_tcp_poll;
				smp_store_release(&aegean_inet6_ops_ready, true);
			}
			spin_unlock_irqrestore(&ops_init_lock, flags);
		}
		return &aegean_inet6_ops;
	}

	return NULL;
}

static void aegean_stream_notify_close(struct aegean_conn *conn)
{
	struct aegean_cb_chain *chain;
	u32 i;

	rcu_read_lock();
	chain = aegean_slot_get_chain_rcu(conn->slot);
	if (chain) {
		for (i = 0; i < chain->count; i++) {
			struct aegean_active_cb *cb = chain->entries[i];

			if (!aegean_cb_tryget(cb))
				continue;
			if (cb->stream.on_close &&
			    aegean_scope_matches_sock(&cb->scope, conn->sk))
				cb->stream.on_close(&conn->sctx, cb->priv);
			aegean_cb_put(cb);
		}
	}
	rcu_read_unlock();
}

static void aegean_wake_ready(struct aegean_conn *conn, struct sock *sk)
{
	void (*ready)(struct sock *sk) = conn ? conn->orig_data_ready : NULL;

	if (ready && ready != aegean_sk_data_ready) {
		ready(sk);
		return;
	}
	aegean_sock_wake(sk);
}

static void aegean_sock_wake(struct sock *sk)
{
	struct socket_wq *wq;

	if (!sk)
		return;
	rcu_read_lock();
	wq = rcu_dereference(sk->sk_wq);
	if (wq)
		wake_up_interruptible_sync_poll(&wq->wait,
						EPOLLIN | EPOLLPRI |
						EPOLLRDNORM | EPOLLRDBAND);
	rcu_read_unlock();
}

static bool aegean_conn_detach(struct aegean_conn *conn)
{
	struct sock *sk = conn->sk;
	struct socket *ksock = NULL;
	unsigned long flags;

	spin_lock_irqsave(&conn_table_lock, flags);
	if (conn->detached) {
		spin_unlock_irqrestore(&conn_table_lock, flags);
		return false;
	}

	spin_lock(&conn->lock);
	conn->detached = true;
	spin_unlock(&conn->lock);

	ksock = conn->kern_sock;
	conn->kern_sock = NULL;

	hash_del_rcu(&conn->hnode);
	hash_del_rcu(&conn->id_hnode);
	list_del_init(&conn->list);
	spin_unlock_irqrestore(&conn_table_lock, flags);

	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_data_ready == aegean_sk_data_ready)
		sk->sk_data_ready = conn->orig_data_ready;
	write_unlock_bh(&sk->sk_callback_lock);

	if (conn->orig_prot && conn->orig_prot->close != aegean_tcp_close)
		WRITE_ONCE(sk->sk_prot, conn->orig_prot);
	else if (conn->tcp_prot)
		WRITE_ONCE(sk->sk_prot, conn->tcp_prot);
	if (sk->sk_socket && conn->orig_ops)
		WRITE_ONCE(sk->sk_socket->ops, conn->orig_ops);
	aegean_sock_wake(sk);

	cancel_work_sync(&conn->work);
	aegean_stream_notify_close(conn);

	if (ksock)
		sock_release(ksock);

	atomic64_dec(&stat_conns_active);
	aegean_conn_put(conn);
	return true;
}

static void aegean_tcp_close(struct sock *sk, long timeout)
{
	struct aegean_conn *conn = NULL;
	struct proto *orig_prot = sk->sk_prot_creator;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (conn && aegean_conn_get_unless_zero(conn))
		orig_prot = conn->orig_prot;
	else
		conn = NULL;
	rcu_read_unlock();

	if (conn) {
		if (!orig_prot || orig_prot->close == aegean_tcp_close)
			orig_prot = conn->tcp_prot;
		aegean_conn_detach(conn);
		aegean_conn_put(conn);
	}

	if (!orig_prot || orig_prot->close == aegean_tcp_close)
		orig_prot = sk->sk_prot_creator;
	if (orig_prot && orig_prot->close &&
	    orig_prot->close != aegean_tcp_close)
		orig_prot->close(sk, timeout);
}

static struct proto *aegean_get_override_prot(struct sock *sk)
{
	unsigned long flags;

	if (sk->sk_prot->sendmsg != tcp_sendmsg)
		return NULL;

	if (sk->sk_family == AF_INET) {
		if (unlikely(!READ_ONCE(aegean_tcp_prot_ready))) {
			spin_lock_irqsave(&prot_init_lock, flags);
			if (!aegean_tcp_prot_ready) {
				aegean_tcp_prot = *sk->sk_prot;
				aegean_tcp_prot.sendmsg = aegean_tcp_sendmsg;
				aegean_tcp_prot.recvmsg = aegean_tcp_recvmsg;
				aegean_tcp_prot.close = aegean_tcp_close;
				smp_store_release(&aegean_tcp_prot_ready, true);
			}
			spin_unlock_irqrestore(&prot_init_lock, flags);
		}
		return &aegean_tcp_prot;
	}

	if (sk->sk_family == AF_INET6) {
		if (unlikely(!READ_ONCE(aegean_tcpv6_prot_ready))) {
			spin_lock_irqsave(&prot_init_lock, flags);
			if (!aegean_tcpv6_prot_ready) {
				aegean_tcpv6_prot = *sk->sk_prot;
				aegean_tcpv6_prot.sendmsg = aegean_tcp_sendmsg;
				aegean_tcpv6_prot.recvmsg = aegean_tcp_recvmsg;
				aegean_tcpv6_prot.close = aegean_tcp_close;
				smp_store_release(&aegean_tcpv6_prot_ready, true);
			}
			spin_unlock_irqrestore(&prot_init_lock, flags);
		}
		return &aegean_tcpv6_prot;
	}

	return NULL;
}

static struct proto *aegean_get_tls_override_prot(struct sock *sk)
{
	unsigned long flags;

	if (!inet_csk_has_ulp(sk) || !sk->sk_prot)
		return NULL;
	if (sk->sk_prot->sendmsg == aegean_tcp_sendmsg)
		return sk->sk_prot;

	if (sk->sk_family == AF_INET) {
		if (unlikely(!READ_ONCE(aegean_tls_prot_ready))) {
			spin_lock_irqsave(&prot_init_lock, flags);
			if (!aegean_tls_prot_ready) {
				aegean_tls_prot = *sk->sk_prot;
				aegean_tls_prot.sendmsg = aegean_tcp_sendmsg;
				aegean_tls_prot.recvmsg = aegean_tcp_recvmsg;
				aegean_tls_prot.close = aegean_tcp_close;
				smp_store_release(&aegean_tls_prot_ready, true);
			}
			spin_unlock_irqrestore(&prot_init_lock, flags);
		}
		return &aegean_tls_prot;
	}

	if (sk->sk_family == AF_INET6) {
		if (unlikely(!READ_ONCE(aegean_tlsv6_prot_ready))) {
			spin_lock_irqsave(&prot_init_lock, flags);
			if (!aegean_tlsv6_prot_ready) {
				aegean_tlsv6_prot = *sk->sk_prot;
				aegean_tlsv6_prot.sendmsg = aegean_tcp_sendmsg;
				aegean_tlsv6_prot.recvmsg = aegean_tcp_recvmsg;
				aegean_tlsv6_prot.close = aegean_tcp_close;
				smp_store_release(&aegean_tlsv6_prot_ready, true);
			}
			spin_unlock_irqrestore(&prot_init_lock, flags);
		}
		return &aegean_tlsv6_prot;
	}

	return NULL;
}

static void aegean_rehook_ulp(struct sock *sk)
{
	struct aegean_conn *conn;
	struct proto *new_prot;

	if (!sk || !inet_csk_has_ulp(sk))
		return;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (!conn || READ_ONCE(conn->detached)) {
		rcu_read_unlock();
		return;
	}

	new_prot = aegean_get_tls_override_prot(sk);
	if (!new_prot) {
		rcu_read_unlock();
		return;
	}

	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_prot != new_prot &&
	    sk->sk_prot->close != aegean_tcp_close) {
		conn->orig_prot = sk->sk_prot;
		WRITE_ONCE(sk->sk_prot, new_prot);
	}
	if (sk->sk_socket) {
		if (sk->sk_socket->ops != &aegean_tls_ops)
			conn->orig_ops = sk->sk_socket->ops;
		if (unlikely(!READ_ONCE(aegean_tls_ops_ready))) {
			aegean_tls_ops = *sk->sk_socket->ops;
			aegean_tls_ops.poll = aegean_tcp_poll;
			smp_store_release(&aegean_tls_ops_ready, true);
		}
		WRITE_ONCE(sk->sk_socket->ops, &aegean_tls_ops);
	}
	if (sk->sk_data_ready != aegean_sk_data_ready &&
	    sk->sk_data_ready != conn->orig_data_ready)
		conn->orig_data_ready = sk->sk_data_ready;
	if (conn->orig_data_ready == aegean_sk_data_ready)
		conn->orig_data_ready = NULL;
	sk->sk_data_ready = aegean_sk_data_ready;
	write_unlock_bh(&sk->sk_callback_lock);

	/*
	 * Handshake PASSTHROUGH can leave pending_passthrough > 0 because
	 * TLS ULP install replaces sk_prot before the matching sendmsg.
	 * After kTLS RX is up, the kernel must own the plaintext stream again.
	 */
	if (aegean_sk_ktls_rx(sk) && !READ_ONCE(conn->ktls_rx_armed)) {
		unsigned long flags;

		spin_lock_irqsave(&conn->lock, flags);
		conn->ktls_rx_armed = true;
		conn->pending_passthrough = 0;
		spin_unlock_irqrestore(&conn->lock, flags);
	}
	rcu_read_unlock();
}

static void aegean_prepare_tls_rx(struct sock *sk)
{
	struct aegean_conn *conn;

	if (!sk)
		return;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (!conn || READ_ONCE(conn->detached)) {
		rcu_read_unlock();
		return;
	}

	/*
	 * tls_sw_strparser_arm() saves the current sk_data_ready. If that is
	 * our hook, TLS later calls back into us and never wakes Redis.
	 */
	write_lock_bh(&sk->sk_callback_lock);
	if (sk->sk_data_ready == aegean_sk_data_ready &&
	    conn->orig_data_ready &&
	    conn->orig_data_ready != aegean_sk_data_ready)
		sk->sk_data_ready = conn->orig_data_ready;
	write_unlock_bh(&sk->sk_callback_lock);
	rcu_read_unlock();
}

static void aegean_prepare_tls_init(struct sock *sk)
{
	struct aegean_conn *conn;

	if (!sk)
		return;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (!conn || READ_ONCE(conn->detached) || !conn->tcp_prot) {
		rcu_read_unlock();
		return;
	}

	/*
	 * tls_build_proto() copies the current sk_prot, and tls_ctx_create()
	 * saves it as ctx->sk_proto. If that prot is our hook, TLS close later
	 * calls aegean_tcp_close, which would call TLS close again.
	 */
	write_lock_bh(&sk->sk_callback_lock);
	WRITE_ONCE(sk->sk_prot, conn->tcp_prot);
	write_unlock_bh(&sk->sk_callback_lock);
	rcu_read_unlock();
}

static int aegean_accept_ret_handler(struct kretprobe_instance *ri,
				     struct pt_regs *regs)
{
	struct sock *newsk = (struct sock *)regs_return_value(regs);
	struct aegean_slot *slot;
	struct aegean_conn *conn;
	struct proto *new_prot;
	const struct proto_ops *new_ops;
	unsigned long flags;
	u16 local_port;

	if (!newsk || IS_ERR(newsk))
		return 0;

	if (newsk->sk_family != AF_INET && newsk->sk_family != AF_INET6)
		return 0;

	local_port = inet_sk(newsk)->inet_num;
	if (!local_port)
		return 0;

	rcu_read_lock();
	slot = aegean_port_lookup_rcu(local_port);
	if (!slot) {
		rcu_read_unlock();
		return 0;
	}

	new_prot = aegean_get_override_prot(newsk);
	if (!new_prot) {
		rcu_read_unlock();
		return 0;
	}
	new_ops = aegean_get_override_ops(newsk);

	conn = kzalloc(sizeof(*conn), GFP_ATOMIC);
	if (!conn) {
		rcu_read_unlock();
		return 0;
	}

	refcount_set(&conn->refcnt, 1);
	spin_lock_init(&conn->lock);
	INIT_LIST_HEAD(&conn->list);
	INIT_WORK(&conn->work, aegean_conn_worker);

	sock_hold(newsk);
	conn->sk = newsk;
	conn->slot = slot;
	conn->port = local_port;
	conn->orig_prot = newsk->sk_prot;
	conn->tcp_prot = newsk->sk_prot;
	conn->orig_ops = newsk->sk_socket ? newsk->sk_socket->ops : NULL;
	conn->sctx.conn_id = (u64)atomic64_inc_return(&aegean_conn_id_seq);
	conn->sctx.netns_inum = sock_net(newsk)->ns.inum;

	spin_lock_irqsave(&conn_table_lock, flags);
	if (unlikely(aegean_conn_lookup_rcu(newsk))) {
		spin_unlock_irqrestore(&conn_table_lock, flags);
		rcu_read_unlock();
		sock_put(newsk);
		kfree(conn);
		return 0;
	}

	write_lock(&newsk->sk_callback_lock);
	conn->orig_data_ready = newsk->sk_data_ready;
	hash_add_rcu(conn_htable, &conn->hnode, (unsigned long)newsk);
	hash_add_rcu(conn_id_htable, &conn->id_hnode,
		     (unsigned long)conn->sctx.conn_id);
	list_add_tail(&conn->list, &conn_all_list);
	newsk->sk_data_ready = aegean_sk_data_ready;
	WRITE_ONCE(newsk->sk_prot, new_prot);
	if (newsk->sk_socket && new_ops)
		WRITE_ONCE(newsk->sk_socket->ops, new_ops);
	write_unlock(&newsk->sk_callback_lock);

	spin_unlock_irqrestore(&conn_table_lock, flags);
	rcu_read_unlock();

	atomic64_inc(&stat_conns_attached);
	atomic64_inc(&stat_conns_active);

	if (!skb_queue_empty_lockless(&newsk->sk_receive_queue))
		aegean_conn_queue_work(conn);
	return 0;
}

static struct kretprobe aegean_accept_krp = {
	.kp.symbol_name = "inet_csk_accept",
	.handler        = aegean_accept_ret_handler,
	.maxactive      = 64,
};

struct aegean_tls_probe_data {
	struct sock *sk;
};

static int aegean_tls_probe_entry(struct kretprobe_instance *ri,
				  struct pt_regs *regs)
{
	struct aegean_tls_probe_data *data = (void *)ri->data;

	data->sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	return 0;
}

static int aegean_tls_init_entry(struct kprobe *kp, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs_get_kernel_argument(regs, 0);

	(void)kp;
	aegean_prepare_tls_init(sk);
	return 0;
}

static int aegean_tls_rx_entry(struct kprobe *kp, struct pt_regs *regs)
{
	(void)kp;
	aegean_prepare_tls_rx((struct sock *)regs_get_kernel_argument(regs, 0));
	return 0;
}

static int aegean_tls_close_entry(struct kprobe *kp, struct pt_regs *regs)
{
	struct sock *sk = (struct sock *)regs_get_kernel_argument(regs, 0);
	struct aegean_conn *conn = NULL;

	(void)kp;
	if (!sk)
		return 0;

	rcu_read_lock();
	conn = aegean_conn_lookup_rcu(sk);
	if (conn && aegean_conn_get_unless_zero(conn)) {
		/* keep ref */
	} else {
		conn = NULL;
	}
	rcu_read_unlock();

	if (conn) {
		aegean_conn_detach(conn);
		aegean_conn_put(conn);
	}
	return 0;
}

static int aegean_tls_init_ret(struct kretprobe_instance *ri,
			       struct pt_regs *regs)
{
	struct aegean_tls_probe_data *data = (void *)ri->data;

	if (data->sk && regs_return_value(regs) == 0)
		aegean_rehook_ulp(data->sk);
	return 0;
}

static int aegean_tls_rx_ret(struct kretprobe_instance *ri,
			     struct pt_regs *regs)
{
	struct aegean_tls_probe_data *data = (void *)ri->data;

	(void)regs;
	if (data->sk)
		aegean_rehook_ulp(data->sk);
	return 0;
}

static struct kprobe aegean_tls_init_kp = {
	.symbol_name = "tls_init",
	.pre_handler = aegean_tls_init_entry,
};

static struct kprobe aegean_tls_close_kp = {
	.symbol_name = "tls_sk_proto_close",
	.pre_handler = aegean_tls_close_entry,
};

static struct kprobe aegean_tls_rx_kp = {
	.symbol_name = "tls_sw_strparser_arm",
	.pre_handler = aegean_tls_rx_entry,
};

static struct kretprobe aegean_tls_init_krp = {
	.kp.symbol_name = "tls_init",
	.entry_handler  = aegean_tls_probe_entry,
	.handler        = aegean_tls_init_ret,
	.data_size      = sizeof(struct aegean_tls_probe_data),
	.maxactive      = 64,
};

static struct kretprobe aegean_tls_prot_krp = {
	.kp.symbol_name = "update_sk_prot",
	.entry_handler  = aegean_tls_probe_entry,
	.handler        = aegean_tls_rx_ret,
	.data_size      = sizeof(struct aegean_tls_probe_data),
	.maxactive      = 64,
};

static struct kretprobe aegean_tls_rx_krp = {
	.kp.symbol_name = "tls_sw_strparser_arm",
	.entry_handler  = aegean_tls_probe_entry,
	.handler        = aegean_tls_rx_ret,
	.data_size      = sizeof(struct aegean_tls_probe_data),
	.maxactive      = 64,
};

static bool aegean_tls_probes_ready;

static void aegean_tls_probes_register(void)
{
	if (aegean_tls_probes_ready)
		return;
	if (register_kprobe(&aegean_tls_init_kp))
		return;
	if (register_kprobe(&aegean_tls_close_kp)) {
		unregister_kprobe(&aegean_tls_init_kp);
		return;
	}
	if (register_kprobe(&aegean_tls_rx_kp)) {
		unregister_kprobe(&aegean_tls_close_kp);
		unregister_kprobe(&aegean_tls_init_kp);
		return;
	}
	if (register_kretprobe(&aegean_tls_init_krp)) {
		unregister_kprobe(&aegean_tls_rx_kp);
		unregister_kprobe(&aegean_tls_close_kp);
		unregister_kprobe(&aegean_tls_init_kp);
		return;
	}
	if (register_kretprobe(&aegean_tls_prot_krp)) {
		unregister_kretprobe(&aegean_tls_init_krp);
		unregister_kprobe(&aegean_tls_rx_kp);
		unregister_kprobe(&aegean_tls_close_kp);
		unregister_kprobe(&aegean_tls_init_kp);
		return;
	}
	if (register_kretprobe(&aegean_tls_rx_krp)) {
		unregister_kretprobe(&aegean_tls_prot_krp);
		unregister_kretprobe(&aegean_tls_init_krp);
		unregister_kprobe(&aegean_tls_rx_kp);
		unregister_kprobe(&aegean_tls_close_kp);
		unregister_kprobe(&aegean_tls_init_kp);
		return;
	}
	aegean_tls_probes_ready = true;
	pr_info("stream kTLS rehook probes registered\n");
}

static void aegean_tls_probes_unregister(void)
{
	if (!aegean_tls_probes_ready)
		return;
	unregister_kretprobe(&aegean_tls_rx_krp);
	unregister_kretprobe(&aegean_tls_prot_krp);
	unregister_kretprobe(&aegean_tls_init_krp);
	unregister_kprobe(&aegean_tls_rx_kp);
	unregister_kprobe(&aegean_tls_close_kp);
	unregister_kprobe(&aegean_tls_init_kp);
	aegean_tls_probes_ready = false;
}

static int aegean_tls_module_notify(struct notifier_block *nb,
				    unsigned long action, void *data)
{
	struct module *mod = data;

	if (action == MODULE_STATE_LIVE && mod &&
	    !strcmp(mod->name, "tls"))
		aegean_tls_probes_register();
	return NOTIFY_OK;
}

static struct notifier_block aegean_tls_mod_nb = {
	.notifier_call = aegean_tls_module_notify,
};

static void aegean_detach_conns_for_port(u16 port)
{
	for (;;) {
		struct aegean_conn *target = NULL;
		struct aegean_conn *c;
		unsigned long flags;

		spin_lock_irqsave(&conn_table_lock, flags);
		list_for_each_entry(c, &conn_all_list, list) {
			if (c->port == port && aegean_conn_get_unless_zero(c)) {
				target = c;
				break;
			}
		}
		spin_unlock_irqrestore(&conn_table_lock, flags);

		if (!target)
			break;

		aegean_conn_detach(target);
		aegean_conn_put(target);
	}
}

static int aegean_stream_attach(struct aegean_slot *slot)
{
	struct aegean_port_entry *pe;
	u16 port = slot->port;
	int err = 0;

	mutex_lock(&stream_ctrl_mutex);

	list_for_each_entry(pe, &port_list, list) {
		if (pe->port == port) {
			mutex_unlock(&stream_ctrl_mutex);
			return -EADDRINUSE;
		}
	}

	pe = kzalloc(sizeof(*pe), GFP_KERNEL);
	if (!pe) {
		mutex_unlock(&stream_ctrl_mutex);
		return -ENOMEM;
	}

	if (accept_probe_users == 0) {
		memset(&aegean_accept_krp, 0, sizeof(aegean_accept_krp));
		aegean_accept_krp.kp.symbol_name = "inet_csk_accept";
		aegean_accept_krp.handler = aegean_accept_ret_handler;
		aegean_accept_krp.maxactive = 64;
		err = register_kretprobe(&aegean_accept_krp);
		if (err) {
			kfree(pe);
			mutex_unlock(&stream_ctrl_mutex);
			pr_err("register_kretprobe(inet_csk_accept) failed: %d\n",
			       err);
			return err;
		}
	}
	accept_probe_users++;

	pe->port = port;
	pe->slot = slot;
	list_add_tail_rcu(&pe->list, &port_list);
	slot->backend_priv = pe;

	mutex_unlock(&stream_ctrl_mutex);
	pr_info("stream hook attached to TCP port %u\n", port);
	return 0;
}

static void aegean_stream_detach(struct aegean_slot *slot)
{
	struct aegean_port_entry *pe = slot->backend_priv;
	u16 port;

	if (!pe)
		return;

	mutex_lock(&stream_ctrl_mutex);
	port = pe->port;
	list_del_rcu(&pe->list);
	slot->backend_priv = NULL;

	accept_probe_users--;
	if (accept_probe_users == 0)
		unregister_kretprobe(&aegean_accept_krp);
	mutex_unlock(&stream_ctrl_mutex);

	synchronize_rcu();
	aegean_detach_conns_for_port(port);
	kfree_rcu(pe, rcu);

	pr_info("stream hook detached from TCP port %u\n", port);
}

static void aegean_stream_send_work_fn(struct work_struct *work)
{
	struct aegean_stream_send_req *req =
		container_of(work, struct aegean_stream_send_req, work);
	struct aegean_conn *conn = req->conn;
	struct sock *sk = conn->sk;

	if (!READ_ONCE(conn->detached)) {
		if (sk->sk_state == TCP_ESTABLISHED ||
		    sk->sk_state == TCP_CLOSE_WAIT) {
			if (aegean_sk_ktls_tx(sk)) {
				aegean_rehook_ulp(sk);
				aegean_send_reply_tls(conn, req->data, req->len);
			} else {
				lock_sock(sk);
				aegean_send_reply_locked(sk, req->data, req->len);
				release_sock(sk);
			}
		}
	}

	aegean_conn_put(conn);
	kfree(req);
}

int aegean_stream_send(u64 conn_id, const void *buf, size_t len)
{
	struct aegean_conn *conn = NULL;
	int ret = 0;

	if (!conn_id || !buf || len == 0)
		return -EINVAL;

	rcu_read_lock();
	conn = aegean_conn_lookup_id_rcu(conn_id);
	if (conn && !READ_ONCE(conn->detached) &&
	    aegean_conn_get_unless_zero(conn)) {
		/* got live conn ref */
	} else {
		conn = NULL;
	}
	rcu_read_unlock();

	if (!conn)
		return -ENOENT;

	if (!in_atomic() && !in_interrupt()) {
		struct sock *sk = conn->sk;

		if (READ_ONCE(conn->detached) ||
		    (sk->sk_state != TCP_ESTABLISHED &&
		     sk->sk_state != TCP_CLOSE_WAIT)) {
			ret = -EPIPE;
		} else if (aegean_sk_ktls_tx(sk)) {
			aegean_rehook_ulp(sk);
			ret = aegean_send_reply_tls(conn, buf, len);
		} else {
			lock_sock(sk);
			ret = aegean_send_reply_locked(sk, buf, len);
			release_sock(sk);
		}
		aegean_conn_put(conn);
		return ret;
	}

	/* Atomic / softirq path (e.g. from on_rx): dispatch high-pri send work */
	{
		struct aegean_stream_send_req *req;

		req = kmalloc(sizeof(*req) + len, GFP_ATOMIC);
		if (!req) {
			aegean_conn_put(conn);
			return -ENOMEM;
		}
		INIT_WORK(&req->work, aegean_stream_send_work_fn);
		req->conn = conn;
		req->len  = len;
		memcpy(req->data, buf, len);
		if (!aegean_stream_wq ||
		    !queue_work_on(raw_smp_processor_id(),
				   aegean_stream_wq, &req->work)) {
			aegean_conn_put(conn);
			kfree(req);
			return -ESHUTDOWN;
		}
	}
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_stream_send);

s64 aegean_stream_connect_v4(const char *slot_name, __be32 daddr, __be16 dport,
			     u32 netns_inum)
{
	struct aegean_slot *slot;
	struct net *net;
	struct socket *sock = NULL;
	struct sock *sk;
	struct aegean_conn *conn;
	struct proto *new_prot;
	const struct proto_ops *new_ops;
	struct sockaddr_in sin;
	unsigned long flags;
	u64 conn_id;
	int err;

	if (!slot_name || !slot_name[0] || !dport)
		return -EINVAL;

	slot = aegean_slot_get_by_name(slot_name, AEGEAN_HOOK_SOCK_STREAM);
	if (!slot)
		return -ENOENT;

	net = aegean_get_net_by_inum(netns_inum);
	if (!net) {
		aegean_slot_put(slot);
		return -ENOENT;
	}

	err = sock_create_kern(net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &sock);
	put_net(net);
	if (err) {
		aegean_slot_put(slot);
		return err;
	}

	memset(&sin, 0, sizeof(sin));
	sin.sin_family      = AF_INET;
	sin.sin_addr.s_addr = daddr;
	sin.sin_port        = dport;

	err = kernel_connect(sock, (struct sockaddr_unsized *)&sin,
			     sizeof(sin), 0);
	if (err) {
		sock_release(sock);
		aegean_slot_put(slot);
		return err;
	}

	sk = sock->sk;
	new_prot = aegean_get_override_prot(sk);
	new_ops  = aegean_get_override_ops(sk);
	if (!new_prot) {
		sock_release(sock);
		aegean_slot_put(slot);
		return -EOPNOTSUPP;
	}

	conn = kzalloc(sizeof(*conn), GFP_KERNEL);
	if (!conn) {
		sock_release(sock);
		aegean_slot_put(slot);
		return -ENOMEM;
	}

	refcount_set(&conn->refcnt, 1);
	spin_lock_init(&conn->lock);
	INIT_LIST_HEAD(&conn->list);
	INIT_WORK(&conn->work, aegean_conn_worker);

	sock_hold(sk);
	conn->sk = sk;
	conn->kern_sock = sock;
	conn->slot = slot;
	conn->port = slot->port;
	conn->orig_prot = sk->sk_prot;
	conn->tcp_prot = sk->sk_prot;
	conn->orig_ops = sock->ops;
	conn_id = (u64)atomic64_inc_return(&aegean_conn_id_seq);
	conn->sctx.conn_id = conn_id;
	conn->sctx.netns_inum = sock_net(sk)->ns.inum;

	spin_lock_irqsave(&conn_table_lock, flags);
	write_lock(&sk->sk_callback_lock);
	conn->orig_data_ready = sk->sk_data_ready;
	hash_add_rcu(conn_htable, &conn->hnode, (unsigned long)sk);
	hash_add_rcu(conn_id_htable, &conn->id_hnode, (unsigned long)conn_id);
	list_add_tail(&conn->list, &conn_all_list);
	sk->sk_data_ready = aegean_sk_data_ready;
	WRITE_ONCE(sk->sk_prot, new_prot);
	if (new_ops)
		WRITE_ONCE(sock->ops, new_ops);
	write_unlock(&sk->sk_callback_lock);
	spin_unlock_irqrestore(&conn_table_lock, flags);

	atomic64_inc(&stat_conns_attached);
	atomic64_inc(&stat_conns_active);
	aegean_slot_put(slot);

	if (!skb_queue_empty_lockless(&sk->sk_receive_queue))
		aegean_conn_queue_work(conn);

	return (s64)conn_id;
}
EXPORT_SYMBOL_GPL(aegean_stream_connect_v4);

int aegean_stream_close_conn(u64 conn_id)
{
	struct aegean_conn *conn = NULL;

	if (!conn_id)
		return -EINVAL;

	rcu_read_lock();
	conn = aegean_conn_lookup_id_rcu(conn_id);
	if (conn && !aegean_conn_get_unless_zero(conn))
		conn = NULL;
	rcu_read_unlock();

	if (!conn)
		return -ENOENT;

	aegean_conn_detach(conn);
	aegean_conn_put(conn);
	return 0;
}
EXPORT_SYMBOL_GPL(aegean_stream_close_conn);

static int aegean_stream_validate(const struct aegean_hook_desc *desc)
{
	if (desc->stream.port == 0 || !desc->stream.on_rx)
		return -EINVAL;
	return 0;
}

static int aegean_stream_init_cb(struct aegean_active_cb *cb,
				 const struct aegean_hook_desc *desc)
{
	cb->stream.on_rx    = desc->stream.on_rx;
	cb->stream.on_tx    = desc->stream.on_tx;
	cb->stream.on_close = desc->stream.on_close;
	return 0;
}

static int aegean_stream_init_slot(struct aegean_slot *slot,
				   const struct aegean_hook_desc *desc)
{
	slot->port = desc->stream.port;
	return 0;
}

static bool aegean_stream_target_matches(const struct aegean_slot *slot,
					 const struct aegean_hook_desc *desc)
{
	return slot->port == desc->stream.port;
}

static void aegean_stream_format_target(const struct aegean_slot *slot,
					struct seq_file *m)
{
	seq_printf(m, "port=%-6u", slot->port);
}

static void aegean_stream_dump(struct seq_file *m)
{
	seq_puts(m, "[TCP Stream Backend]\n");
	seq_printf(m,
		   "  attached_total=%-8lld active_conns=%-6lld fast_replies=%-10lld passthroughs=%lld\n",
		   atomic64_read(&stat_conns_attached),
		   atomic64_read(&stat_conns_active),
		   atomic64_read(&stat_fast_replies),
		   atomic64_read(&stat_passthroughs));
}

static const struct aegean_backend_ops aegean_stream_backend_ops = {
	.owner          = THIS_MODULE,
	.type           = AEGEAN_HOOK_SOCK_STREAM,
	.name           = "SOCK_STREAM",
	.validate       = aegean_stream_validate,
	.init_cb        = aegean_stream_init_cb,
	.init_slot      = aegean_stream_init_slot,
	.target_matches = aegean_stream_target_matches,
	.attach         = aegean_stream_attach,
	.detach         = aegean_stream_detach,
	.format_target  = aegean_stream_format_target,
	.dump           = aegean_stream_dump,
};

int aegean_stream_init(void)
{
	int cpu, err;

	aegean_stream_wq = alloc_workqueue("aegean_stream",
					   WQ_HIGHPRI | WQ_PERCPU, 0);
	if (!aegean_stream_wq)
		return -ENOMEM;

	aegean_rx_peek_bufs = alloc_percpu(u8 *);
	if (!aegean_rx_peek_bufs) {
		destroy_workqueue(aegean_stream_wq);
		aegean_stream_wq = NULL;
		return -ENOMEM;
	}

	for_each_possible_cpu(cpu) {
		u8 *buf = kmalloc_node(AEGEAN_STREAM_PEEK_MAX, GFP_KERNEL,
				       cpu_to_node(cpu));
		if (!buf) {
			err = -ENOMEM;
			goto err_oom;
		}
		*per_cpu_ptr(aegean_rx_peek_bufs, cpu) = buf;
	}

	err = aegean_backend_register(&aegean_stream_backend_ops);
	if (err)
		goto err_oom;

	aegean_tls_probes_register();
	register_module_notifier(&aegean_tls_mod_nb);
	return 0;

err_oom:
	for_each_possible_cpu(cpu) {
		u8 *buf = *per_cpu_ptr(aegean_rx_peek_bufs, cpu);

		kfree(buf);
		*per_cpu_ptr(aegean_rx_peek_bufs, cpu) = NULL;
	}
	free_percpu(aegean_rx_peek_bufs);
	aegean_rx_peek_bufs = NULL;
	destroy_workqueue(aegean_stream_wq);
	aegean_stream_wq = NULL;
	return err;
}

void aegean_stream_exit(void)
{
	int cpu;

	unregister_module_notifier(&aegean_tls_mod_nb);
	aegean_tls_probes_unregister();
	aegean_backend_unregister(AEGEAN_HOOK_SOCK_STREAM);

	for (;;) {
		struct aegean_conn *target = NULL;
		unsigned long flags;

		spin_lock_irqsave(&conn_table_lock, flags);
		if (!list_empty(&conn_all_list)) {
			target = list_first_entry(&conn_all_list,
						  struct aegean_conn, list);
			if (!aegean_conn_get_unless_zero(target))
				target = NULL;
		}
		spin_unlock_irqrestore(&conn_table_lock, flags);

		if (!target)
			break;

		aegean_conn_detach(target);
		aegean_conn_put(target);
	}

	if (aegean_stream_wq) {
		flush_workqueue(aegean_stream_wq);
		destroy_workqueue(aegean_stream_wq);
		aegean_stream_wq = NULL;
	}

	rcu_barrier();

	if (aegean_rx_peek_bufs) {
		for_each_possible_cpu(cpu)
			kfree(*per_cpu_ptr(aegean_rx_peek_bufs, cpu));
		free_percpu(aegean_rx_peek_bufs);
		aegean_rx_peek_bufs = NULL;
	}
}
