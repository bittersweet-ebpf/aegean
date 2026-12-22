# 模块契约：`sock_ext`（`SOCK_OPS` / `SOCK_FILTER` / `REUSEPORT`）

## 1. 能力范围与拦截点

`sock_ext` 提供三类面向套接字生命周期、入站过滤与多队列分流的原生扩展钩子（全部支持多策略 RCU 优先级链、`scope` 过滤与全部 `netns`）：

- **`AEGEAN_HOOK_SOCK_OPS`**（对标 `BPF_PROG_TYPE_SOCK_OPS`）：通过 `tcp_set_state()` kprobe 拦截所有 TCP 状态迁移（建连、ESTABLISHED、FIN/CLOSE 等），直接暴露 `struct sock *sk` 供读取或动态调优 `tcp_sock` 参数（无字段白名单限制）。
- **`AEGEAN_HOOK_SOCK_FILTER`**（对标 `BPF_PROG_TYPE_SOCKET_FILTER`）：通过 `register_pernet_subsys` 在所有现有及新建 `netns` 上挂载 `NFPROTO_INET` `NF_INET_LOCAL_IN`，按协议号与目标端口对入站报文做 `ACCEPT` / `DROP` / `STOLEN` 过滤。
- **`AEGEAN_HOOK_REUSEPORT`**（对标 `BPF_PROG_TYPE_SK_REUSEPORT`）：在 `NFPROTO_IPV4` `NF_INET_LOCAL_IN` 阶段按绑定顺序读取 `SO_REUSEPORT` 组内全部 UDP socket（`sk->sk_reuseport_cb->socks[]`），通过 `on_select` 返回下标并借原生 `inet_steal_sock()`（`sock_efree`）精准投递，零拷贝、全原生协议栈语义。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
/* 1. SOCK_OPS */
struct aegean_sock_ops_ctx {
    struct sock *sk;
    int old_state, new_state;     /* TCP_* 状态 */
    u16 family;                   /* AF_INET / AF_INET6 */
    __be32 saddr, daddr;          /* 网络序 IPv4 */
    __be16 sport, dport;          /* 网络序端口 */
    u32 srtt_us, snd_cwnd, netns_inum;
};
typedef void (*aegean_sock_ops_fn)(struct aegean_sock_ops_ctx *ctx, void *priv);

/* 2. SOCK_FILTER */
struct aegean_sock_filter_ctx {
    struct sk_buff *skb;
    u8 pf, l4_proto;
    __be32 saddr, daddr;          /* 网络序 */
    __be16 sport, dport;          /* 网络序 */
    u32 netns_inum;
};
typedef enum aegean_pkt_act (*aegean_sock_filter_fn)(
    struct aegean_sock_filter_ctx *ctx, void *priv);

/* 3. REUSEPORT */
struct aegean_reuseport_ctx {
    struct sk_buff *skb;
    __be32 saddr, daddr;
    __be16 sport, dport;
    u32 netns_inum, sock_count;   /* 组内可用 socket 数量（按绑定顺序排列） */
};
/* 返回 [0, sock_count - 1] 指定投递目标；返回 < 0 表示交给链中下一策略或默认哈希 */
typedef int (*aegean_reuseport_fn)(struct aegean_reuseport_ctx *ctx, void *priv);
```

- 注册字段 `desc.sock_ops.port`、`desc.sock_filter.port`、`desc.reuseport.port` 均为**主机字节序**；`SOCK_OPS` 与 `SOCK_FILTER` 的 `port == 0` 表示匹配全部端口，`SOCK_FILTER` 的 `l4_proto == 0` 表示匹配全部传输层协议。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 钩子回调 | 执行上下文 | 是否允许睡眠 | 并发模型 |
| :--- | :--- | :---: | :--- |
| **`SOCK_OPS` (`on_state`)** | `kprobe`（softirq 或进程上下文）+ `rcu_read_lock()` | **严禁睡眠** | 多 CPU 并发，仅 `GFP_ATOMIC` / `spin_lock_bh` / atomic |
| **`SOCK_FILTER` (`on_pkt`)** | Netfilter `LOCAL_IN`（softirq）+ `rcu_read_lock()` | **严禁睡眠** | 多 CPU 并发 |
| **`REUSEPORT` (`on_select`)** | Netfilter `LOCAL_IN`（softirq）+ `rcu_read_lock()` | **严禁睡眠** | 多 CPU 并发 |

---

## 4. 内存所有权与生命周期

- 回调入参 `ctx`、`ctx->skb`、`ctx->sk` 仅在当次回调期间有效，禁止缓存指针。
- `SOCK_FILTER` 返回 `AEGEAN_PKT_STOLEN` 时，调用方**完全接管 `skb` 所有权**（须负责转发或 `kfree_skb`）；返回 `DROP` 时由内核释放。
- `REUSEPORT` 同一 UDP 端口仅允许绑定 1 个槽位（可同 `slot_name` 挂多策略链或热替换），不同 `slot_name` 返回 `-EADDRINUSE`。

---

## 5. 硬限制、错误码与常见反模式

- `REUSEPORT` 单组最多索引 **`64`** 个 `SO_REUSEPORT` socket，且当前仅针对 **IPv4 UDP**。
- **常见反模式**：
  - **❌ 在 `SOCK_OPS` 回调里调用 `lock_sock(sk)`**：`tcp_set_state()` 可能已在持有 socket 锁或 softirq 中被调用，再次 `lock_sock()` 会直接死锁！
  - **❌ 在 `SOCK_FILTER` 返回 `AEGEAN_PKT_DROP` 前自行 `kfree_skb(skb)`**：内核收到 `NF_DROP` 会再次释放导致 Double-Free；自释放应返回 `AEGEAN_PKT_STOLEN`。

---

## 6. 观测与调试

- `/sys/kernel/debug/aegean/status` 查看 `[SOCK_OPS Backend]`（`events`）、`[SOCK_FILTER Backend]`（`hits`、`drops`）与 `[REUSEPORT Backend]`（`steered`）。

---

## 7. 最小代码骨架

```c
struct aegean_hook_desc d = {
    .slot_name = "my_udp_filter",
    .type      = AEGEAN_HOOK_SOCK_FILTER,
    .sock_filter = {
        .port     = 11211,        /* 主机序，0 表示全部端口 */
        .l4_proto = IPPROTO_UDP,  /* 0 表示全部协议 */
        .on_pkt   = my_filter_cb,
    },
};
h = aegean_hook_register(&d);
```
