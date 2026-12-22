# 模块契约：`dgram`（`AEGEAN_HOOK_SOCK_DGRAM`）

## 1. 能力范围与拦截点

`dgram` 提供面向 **IPv4 UDP 套接字** 的零改内核快速路径拦截与 `1-to-N` 多包扇出能力：

- **入站拦截点（RX）**：通过 `udp_sk->encap_rcv()` 在报文进入 `sk_receive_queue` **之前**拦截；返回 `REPLY` 或 `DROP` 时完全旁路用户态，原地复用 `skb` 回包（优先 `__dev_direct_xmit` 直发原 RX 队列）。
- **套接字发现**：
  - 注册时自动遍历**所有网络命名空间（`for_each_net_rcu`）**的 `net->ipv4.udp_table` 挂载已绑定目标端口的现有 socket（最多 256 个）；
  - 后续在任意 `netns` 新绑定的 socket 通过 `udp_lib_get_port()` 的 `kretprobe` 自动挂载。
- **出站观测点（TX，可选）**：包装 `sk->sk_prot->sendmsg`，在用户态 `sendmsg()` 成功后异步旁路通知 `on_tx`。
- **当前不支持的范围**：
  - 仅支持 **IPv4（`AF_INET`）**，跳过已设置 `encap_type != 0` 的隧道 socket（如 VXLAN/Geneve）。
  - `AEGEAN_DGRAM_REPLY` 与 `aegean_dgram_emit*()` 仅支持以太网（`ARPHRD_ETHER`）与环回设备（`ARPHRD_LOOPBACK`）。
  - 同一 UDP 端口通过同一个 `slot_name` 支持**最多 16 个多策略优先级链**（详见 [slot.md](slot.md)）；不同 `slot_name` 绑定同一端口返回 `-EADDRINUSE`。
  - 支持条目级 `scope` 过滤（`AEGEAN_SCOPE_F_NETNS` / `AEGEAN_SCOPE_F_CGROUP`），且 `dctx->netns_inum` 实时透出当前 socket 的 `netns` inode；返回 `AEGEAN_DGRAM_PASS` 时继续执行链中下一个策略，返回 `REPLY`/`DROP` 立即短路。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
enum aegean_dgram_act {
    AEGEAN_DGRAM_PASS = 0,   /* 放行：原样送达用户态 UDP socket */
    AEGEAN_DGRAM_REPLY,      /* 消费入站包，并原地构造回包发送 reply_buf */
    AEGEAN_DGRAM_DROP,       /* 消费并静默丢弃入站包，不送达用户态 */
};

struct aegean_dgram_verdict {
    const void *reply_buf;   /* 回包载荷指针；可用 per-CPU 静态缓冲 */
    size_t      reply_len;   /* 回包载荷长度（须 > 0 且不超 MTU） */
};

struct aegean_dgram_ctx {
    __be32 saddr;            /* 网络序！on_rx=对端IP，on_tx=本端IP */
    __be16 sport;            /* 网络序！on_rx=对端端口，on_tx=本端端口 */
    __be32 daddr;            /* 网络序！on_rx=本端IP，on_tx=对端IP */
    __be16 dport;            /* 网络序！on_rx=本端端口，on_tx=对端端口 */
    void  *raw_ctx;          /* 机制层不透明上下文；仅在 on_rx 中非 NULL */
};

/* 在 on_rx() 中额外发送 1 个 UDP 报文给当前对端（用于 1-to-N 扇出） */
int aegean_dgram_emit(struct aegean_dgram_ctx *dctx, const void *buf, size_t len);
int aegean_dgram_emit_parts(struct aegean_dgram_ctx *dctx,
                            const void *hdr, size_t hdr_len,
                            const void *body, size_t body_len);
```

- **字节序提醒**：注册描述符 `desc.dgram.port` 为 **主机字节序（`u16`）**；回调 `dctx->saddr/daddr/sport/dport` 均为 **网络字节序（`__be32`/`__be16`）**。
- **1-to-N 扇出用法**：在 `on_rx()` 内可调用 0 至多次 `aegean_dgram_emit()` / `aegean_dgram_emit_parts()`，最后返回 `AEGEAN_DGRAM_REPLY`（发最后一包并复用入站 `skb`）或 `AEGEAN_DGRAM_DROP`（已发完全部响应）。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 回调 | 执行上下文 | 是否允许睡眠 | 允许的分配与锁 | 并发模型 |
| :--- | :--- | :---: | :--- | :--- |
| **`on_rx`** | `softirq`（BH 已关）+ `rcu_read_lock()` | **严禁睡眠** | 仅 `GFP_ATOMIC`；`spin_lock` / `spin_lock_bh` / 无锁 / per-CPU | 同一端口可在多 CPU 上并发执行 |
| **`on_tx`** | 进程上下文（`sendmsg`），但**全程持有 `rcu_read_lock()`** | **严禁睡眠** | 仅 `GFP_ATOMIC`；`spin_lock_bh` / 无锁 / atomic | 多线程并发调用，且可与 `on_rx` 并发 |

- **FPU / SIMD**：可在 `on_rx` 内按内核规范使用 `kernel_fpu_begin()` / `kernel_fpu_end()`（仅在无嵌套且短路径时使用）。
- **栈空间**：内核栈有限，禁止在回调内声明大局部数组（建议单帧 < 256B），大临时缓冲请用 `DEFINE_PER_CPU(...)`。

---

## 4. 内存所有权、生命周期与热替换

- **入参 `buf` 与 `dctx`**：仅在当次回调执行期间有效，**禁止缓存指针到回调之外**。机制层保证传给 `on_rx` 的 `buf` 是线性内存（已自动 `skb_linearize`）。
- **`verdict->reply_buf` 的生命周期（关键）**：
  - `aegean.ko` 是在 `on_rx()` **返回之后**、离开 softirq 之前调用 `aegean_dgram_reply_inplace()` 拷贝 `reply_buf`。
  - **✅ 安全**：指向 `DEFINE_PER_CPU(...)` 静态缓冲、持久化 `aegean_mem` 或只读静态常量。
  - **❌ 危险**：指向 `on_rx()` 内部的局部栈变量（`on_rx` 返回时栈帧已失效，会导致悬垂读/数据损坏）。
- **`aegean_dgram_emit*()` 缓冲**：函数返回前已完成同步拷贝，调用方可在返回后立即复用或释放 `hdr`/`body`。
- **热替换与卸载**：
  - 同 `slot_name` + 同 `port` 再次 `aegean_hook_register()` 可原子热替换，旧句柄随后 `aegean_hook_unregister(old_h)`。
  - 卸载顺序：`aegean_hook_unregister(h)`（等待在途回调排空并还原 `encap_rcv`/`sk_prot`）→ 释放 `priv` → `aegean_mem_put()`。

---

## 5. 硬限制、错误码与常见反模式

### 硬限制与回退行为
- **MTU 限制**：`ip_hdr_len + sizeof(struct udphdr) + reply_len` 不得超过 `dev->mtu`。
  - `AEGEAN_DGRAM_REPLY` 若超 MTU、`reply_buf == NULL`、`reply_len == 0` 或 `skb_shared(skb)`，会**自动降级为 `AEGEAN_DGRAM_PASS`**（原包交回用户态）。
  - `aegean_dgram_emit*()` 超 MTU 返回 `-EMSGSIZE`，内存不足返回 `-ENOMEM`，非法参数返回 `-EINVAL`，不支持设备返回 `-EOPNOTSUPP`。
- **TX 截断上限**：`on_tx` 最多拷贝前 **`2048` 字节**（`AEGEAN_DGRAM_TX_COPY_MAX`），超出部分不传入。
- **已有 socket 扫描上限**：注册时最多自动挂载同一端口上已存在的 **`256`** 个 socket。
- **`aegean_hook_register()` 常见错误码（`PTR_ERR`）**：`-EINVAL`（`port == 0` 或 `on_rx == NULL`）、`-ENAMETOOLONG`（`slot_name >= 64` 字节）、`-EEXIST`（同 `slot_name` 但 `type`/`port` 不匹配）、`-EADDRINUSE`（端口已被其他 `slot_name` 占用）、`-ENOMEM`。

### 常见反模式

```c
/* ❌ BAD: 返回 on_rx 局部栈缓冲，on_rx 返回后指针悬垂 */
static enum aegean_dgram_act bad_rx(struct aegean_dgram_ctx *dctx,
                                    const u8 *buf, size_t len,
                                    struct aegean_dgram_verdict *v, void *priv)
{
    char local[16] = "PONG";
    v->reply_buf = local;   /* UB! */
    v->reply_len = 4;
    return AEGEAN_DGRAM_REPLY;
}

/* ✅ GOOD: 使用 per-CPU 静态缓冲或持久内存 */
static DEFINE_PER_CPU(char[64], reply_scratch);
static enum aegean_dgram_act good_rx(struct aegean_dgram_ctx *dctx,
                                     const u8 *buf, size_t len,
                                     struct aegean_dgram_verdict *v, void *priv)
{
    char *out = this_cpu_ptr(reply_scratch);
    memcpy(out, "PONG", 4);
    v->reply_buf = out;
    v->reply_len = 4;
    return AEGEAN_DGRAM_REPLY;
}
```

- **❌ 不要在 `on_tx` 中调用 `aegean_dgram_emit*()`**：`on_tx` 中 `dctx->raw_ctx == NULL`，必然返回 `-EINVAL`。
- **❌ 不要在 `on_tx` 中调用 `mutex_lock()` 或 `GFP_KERNEL`**：虽然处于进程上下文，但机制层持有 `rcu_read_lock()`，睡眠会触发调度告警甚至死锁。

---

## 6. 观测与调试

- **运行状态**：执行 `sudo cat /sys/kernel/debug/aegean/status`（或 `make status`）：
  - `[Slots]`：查看槽位 `calls`（总回调次数）与 `swaps`（热替换次数）；
  - `[UDP Dgram Backend]`：`attached_total`（累计挂载 socket 数）、`active_socks`（当前活跃 socket 数）、`fast_replies`（原地回包数）、`drops`、`passes`、`emits`（`emit*` 额外发包数）。
- **内核日志**：`dmesg | grep "aegean:"`，关注 `dgram hook attached to UDP port ... (existing sockets=...)` 与 `dgram hook detached`。

---

## 7. 最小代码骨架

完整可运行参考见 `tests/selftest.c`（包含 `REPLY`、`DROP`、`MULTI` 扇出与热替换）。

```c
#include <linux/module.h>
#include <linux/percpu.h>
#include "aegean.h"

static struct aegean_handle *g_handle;
static DEFINE_PER_CPU(char[64], g_scratch);

static enum aegean_dgram_act
my_rx(struct aegean_dgram_ctx *dctx, const u8 *buf, size_t len,
      struct aegean_dgram_verdict *verdict, void *priv)
{
    if (len == 4 && memcmp(buf, "PING", 4) == 0) {
        char *out = this_cpu_ptr(g_scratch);
        memcpy(out, "PONG", 4);
        verdict->reply_buf = out;
        verdict->reply_len = 4;
        return AEGEAN_DGRAM_REPLY;
    }
    return AEGEAN_DGRAM_PASS;
}

static int __init my_init(void)
{
    struct aegean_hook_desc desc = {
        .slot_name = "my_udp_offload",
        .type = AEGEAN_HOOK_SOCK_DGRAM,
        .dgram = {
            .port  = 11211,     /* 主机字节序 */
            .on_rx = my_rx,
            .on_tx = NULL,
        },
    };
    g_handle = aegean_hook_register(&desc);
    return IS_ERR(g_handle) ? PTR_ERR(g_handle) : 0;
}

static void __exit my_exit(void)
{
    aegean_hook_unregister(g_handle);
}

module_init(my_init);
module_exit(my_exit);
MODULE_LICENSE("GPL");
```
