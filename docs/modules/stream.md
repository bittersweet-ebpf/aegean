# 模块契约：`stream`（`AEGEAN_HOOK_SOCK_STREAM`）

## 1. 能力范围与拦截点

`stream` 提供面向 **TCP 字节流（IPv4 与 IPv6）** 的无损 Peek、拆包等待、内核快速消费/回包、以及严格保序的 Pipelining 透传机制：

- **连接挂载点**：通过 `inet_csk_accept()` 的 `kretprobe` 捕获监听目标端口上的**新建立连接**，接管其 `sk_data_ready`、`sk_prot`（`sendmsg`/`recvmsg`/`close`）和 `sk_socket->ops`（`poll`）。
- **kernel TLS（kTLS）**：握手完成后套接字安装 TLS ULP 时，机制层重新挂钩 `sk_prot` / `sk_data_ready`。此后 `on_rx` 看到的是 kTLS 解密后的明文；`CONSUME_REPLY` 经 TLS `sendmsg` 回包，由内核重新加密。握手阶段仍按 TCP 字节流透传。
- **无损 Peek 与保序机制**：
  - 普通 TCP：`on_rx` 读取 `sk_receive_queue` 中未读有序字节但**不推进 `copied_seq`**；
  - kTLS RX：worker 用 `MSG_PEEK` 读取解密后的应用字节，不把密文记录交给插件；
  - 返回 `CONSUME_REPLY` / `CONSUME_SILENT` 后，由高优先级 per-CPU worker（`WQ_HIGHPRI | WQ_PERCPU`）消费请求并回包，然后**立即继续 Peek 剩余已到达的 pipelined 请求**；普通 TCP 在 `lock_sock(sk)` 下走 `tcp_read_sock()` / `tcp_sendmsg_locked()`，kTLS 走 TLS `recvmsg` / `sendmsg`；
  - 返回 `PASSTHROUGH` 时唤醒用户态 `poll`/`recvmsg`，并在用户态完成对应 `sendmsg()` 前保持对后续报文的透传控制，保证请求-响应严格按序；
  - 内核持有连接期间（无待处理透传），用户态 `poll` 会屏蔽 `EPOLLIN`/`EPOLLRDNORM`/`EPOLLPRI`，`recvmsg` 会等待或返回 `-EAGAIN`。
- **当前不支持的范围**：
  - **仅挂载注册后新 `accept()` 的连接**（以及经 `aegean_stream_connect_v4()` 主动建立的出站连接），不会回溯接管注册前已建立的旧 TCP 连接。
  - 同一 TCP 端口通过同一个 `slot_name` 支持**最多 16 个多策略优先级链**（详见 [slot.md](slot.md)）；不同 `slot_name` 绑定同一端口返回 `-EADDRINUSE`。
  - 支持跨连接转发/镜像（`aegean_stream_send()`）、内核主动建连（`aegean_stream_connect_v4()`）、断连回调（`on_close`）与多 `netns` 隔离（`sctx->netns_inum` + `scope` 过滤）；返回 `AEGEAN_STREAM_PASSTHROUGH` 时继续执行链中下一个策略，返回 `CONSUME_*`/`NEED_MORE` 立即短路。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
enum aegean_stream_act {
    AEGEAN_STREAM_NEED_MORE = 0,   /* 半包：不消费，等待更多字节到达 */
    AEGEAN_STREAM_PASSTHROUGH,     /* 透传给用户态，直至用户态 sendmsg 完成 */
    AEGEAN_STREAM_CONSUME_REPLY,   /* 消费 consume_len 字节并回复 reply_buf */
    AEGEAN_STREAM_CONSUME_SILENT,  /* 消费 consume_len 字节，不回复 */
};

struct aegean_stream_verdict {
    size_t      consume_len;       /* 消费字节数：须满足 0 < consume_len <= len */
    const void *reply_buf;         /* 回包载荷；CONSUME_REPLY 时由 aegean.ko 同步拷贝 */
    size_t      reply_len;         /* 回包字节数（可为 0） */
};

struct aegean_stream_ctx {
    u64   conn_id;                 /* 单调递增的全局唯一连接 ID（从 1 开始） */
    void *conn_priv;               /* 插件私有字段，初始为 NULL */
    u32   netns_inum;              /* 当前连接所属网络命名空间 inode */
};

/* 跨连接转发 & 1-to-N 镜像发送（softirq on_rx 内与进程上下文均可调用！） */
int aegean_stream_send(u64 conn_id, const void *buf, size_t len);

/* 内核主动建立 IPv4 TCP 出站连接并挂入指定 stream 槽位（返回 conn_id > 0 或 -errno；进程上下文） */
s64 aegean_stream_connect_v4(const char *slot_name, __be32 daddr, __be16 dport,
                             u32 netns_inum);
int aegean_stream_close_conn(u64 conn_id);
```

- **断连回调 `desc.stream.on_close(sctx, priv)`**（可选）：在连接关闭或槽位卸载分离连接时触发（进程上下文、持有 `rcu_read_lock()`，严禁睡眠），可用于安全释放挂在 `sctx->conn_priv` 上的每连接状态。

- **字节序提醒**：`desc.stream.port` 为 **主机字节序（`u16`，非 0）**。
- **批量合并消费**：若 `buf` 中已包含多个 pipelined 请求，插件可一次解析多个请求，将 `consume_len` 设为整批长度并将合并后的响应放入 `reply_buf` 一次性返回，显著降低 worker 往返次数。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 回调 | 执行上下文 | 是否允许睡眠 | 允许的分配与锁 | 并发模型 |
| :--- | :--- | :---: | :--- | :--- |
| **`on_rx`** | `sk_data_ready`（softirq）或 `aegean_stream_wq`（kworker），**两条路径均持有 `local_bh_disable()` + `rcu_read_lock()`** | **严禁睡眠** | 仅 `GFP_ATOMIC`；`spin_lock` / `spin_lock_bh` / 无锁 / per-CPU | **单连接严格串行**（`rx_busy`/`work_queued` 保证）；不同连接跨 CPU 并发 |
| **`on_tx`** | 进程上下文（`sendmsg`），但**全程持有 `rcu_read_lock()`** | **严禁睡眠** | 仅 `GFP_ATOMIC`；`spin_lock_bh` / 无锁 / atomic | 多连接并发，且可与其他连接 `on_rx` 并发 |

- **单连接串行保证**：同一个 `sctx`（同一连接）绝不会在两个 CPU 上同时进入 `on_rx`，因此插件读写该连接专属状态时无需额外锁（但访问全局共享缓存/表仍须加锁或无锁并发控制）。

---

## 4. 内存所有权、生命周期与热替换

- **入参 `buf`**：指向机制层 per-CPU Peek 缓冲，**仅在当次 `on_rx` / `on_tx` 返回前有效**，禁止保存指针。
- **`verdict->reply_buf` 的生命周期（关键）**：
  - `aegean.ko` 在 `on_rx()` 返回后、仍处于同一 CPU `local_bh_disable()` 保护下立刻拷贝 `reply_buf`（`<= 2048B` 拷入连接内联缓冲，`> 2048B` 使用 `GFP_ATOMIC` 动态分配后拷贝）。
  - **✅ 安全**：使用 `DEFINE_PER_CPU(...)` 静态缓冲、持久 `aegean_mem` 或静态常量。
  - **❌ 危险**：返回 `on_rx()` 内部的局部栈变量（`on_rx` 返回后栈帧已销毁）。
- **`sctx->conn_priv` 生命周期**：
  - 可在 `desc.stream.on_close` 回调中确定性释放每连接分配的私有资源（如 `aegean_slab_free` / `kfree`），注意 `on_close` 持有 `rcu_read_lock()` 严禁睡眠。
- **`aegean_stream_send()` 发送行为**：
  - 在进程上下文调用时直接在 `lock_sock(sk)` 下同步发送；在 `on_rx` 等 softirq/原子上下文调用时，自动拷贝载荷并派发到高优先级 per-CPU 工作队列异步发送，可无阻塞实现跨连接转发与 `1→N` 镜像。
- **热替换与不断流卸载**：
  - 同 `slot_name` + 同 `port` 再次 `aegean_hook_register()` 可原子切换到新回调，**已有活跃连接无感知切换，不断流**；随后调用 `aegean_hook_unregister(old_h)`。
  - 注销活跃槽位时，`aegean.ko` 自动还原所有活跃连接的原生 `sk_data_ready`/`sk_prot`/`ops`，唤醒用户态并排空 workqueue 与 `percpu_ref`，**`rmmod` 不会卡死已建连的 TCP 连接**。

---

## 5. 硬限制、错误码与常见反模式

### 硬限制与边界行为
- **单次 Peek 上限：`8192` 字节**（`AEGEAN_STREAM_PEEK_MAX`）。
  - 若单条应用层消息超过 8192 字节，返回 `NEED_MORE` **永远不会**得到超过 8192 字节的数据——此时必须检测并主动返回 `AEGEAN_STREAM_PASSTHROUGH` 交由用户态处理！
- **内联回包快速阈值：`2048` 字节**（`AEGEAN_STREAM_INLINE_REPLY`）。`<= 2048B` 零动态分配；`> 2048B` 触发 `kmalloc(..., GFP_ATOMIC)`，分配失败时自动降级为 `PASSTHROUGH`。
- **非法 `consume_len` 回退**：返回 `CONSUME_REPLY` / `CONSUME_SILENT` 但 `consume_len == 0` 或 `consume_len > len` 时，机制层会**静默降级为 `AEGEAN_STREAM_PASSTHROUGH`**。
- **TX 观测截断上限：`8192` 字节**；每次用户态 `sendmsg()` 成功（`ret > 0`）会触发一次 `on_tx` 并将 `pending_passthrough` 减 1。
- **Pipelining 透传前提**：`PASSTHROUGH` 假设用户态会对透传请求调用至少一次 `sendmsg()` 响应。若协议存在用户态永不回包的单向透传帧，`pending_passthrough` 不会归零，该连接后续请求将一直直达用户态。
- **`aegean_hook_register()` 错误码**：`-EINVAL`、`-ENAMETOOLONG`、`-EEXIST`、`-EADDRINUSE`、`-ENOMEM`。

### 常见反模式

```c
/* ❌ BAD: 单帧超过 8192B 仍返回 NEED_MORE，导致连接永远卡住 */
if (!found_delimiter)
    return AEGEAN_STREAM_NEED_MORE;

/* ✅ GOOD: 达到 Peek 上限仍未找到完整帧时，透传给用户态 */
if (!found_delimiter) {
    if (len >= 8192)
        return AEGEAN_STREAM_PASSTHROUGH;
    return AEGEAN_STREAM_NEED_MORE;
}
```

- **❌ 不要在 `on_rx` 返回局部栈变量作为 `verdict->reply_buf`**（请使用 `DEFINE_PER_CPU` 缓冲）。
- **❌ 不要在 `on_rx` 或 `on_tx` 中睡眠**（两条路径均在 `rcu_read_lock()` 内）。

---

## 6. 观测与调试

- **运行状态**：`sudo cat /sys/kernel/debug/aegean/status`（或 `make status`）：
  - `[Slots]`：`calls`、`swaps`；
  - `[TCP Stream Backend]`：`attached_total`（累计挂载连接数）、`active_conns`（当前活跃连接数）、`fast_replies`（内核回包次数）、`passthroughs`（透传给用户态次数）。
- **内核日志**：`dmesg | grep "aegean:"`，关注 `stream hook attached/detached to TCP port ...` 以及 `register_kretprobe(inet_csk_accept) failed`。

---

## 7. 最小代码骨架

完整可运行参考见 `tests/selftest.c`（包含 `NEED_MORE` 拆包、`CONSUME_REPLY`、`CONSUME_SILENT`、`PASSTHROUGH` 与热替换压测）。

```c
#include <linux/module.h>
#include <linux/percpu.h>
#include <linux/string.h>
#include "aegean.h"

static struct aegean_handle *g_handle;
static DEFINE_PER_CPU(char[64], g_reply);

static enum aegean_stream_act
my_rx(struct aegean_stream_ctx *sctx, const u8 *buf, size_t len,
      struct aegean_stream_verdict *verdict, void *priv)
{
    const u8 *nl = memchr(buf, '\n', len);
    size_t line_len;

    if (!nl)
        return (len >= 8192) ? AEGEAN_STREAM_PASSTHROUGH
                             : AEGEAN_STREAM_NEED_MORE;

    line_len = (size_t)(nl - buf) + 1;
    if (line_len == 5 && memcmp(buf, "PING\n", 5) == 0) {
        char *out = this_cpu_ptr(g_reply);
        memcpy(out, "PONG\n", 5);
        verdict->consume_len = line_len;
        verdict->reply_buf   = out;
        verdict->reply_len   = 5;
        return AEGEAN_STREAM_CONSUME_REPLY;
    }
    return AEGEAN_STREAM_PASSTHROUGH;
}

static int __init my_init(void)
{
    struct aegean_hook_desc desc = {
        .slot_name = "my_tcp_offload",
        .type = AEGEAN_HOOK_SOCK_STREAM,
        .stream = {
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
