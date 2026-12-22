# 模块契约：`ringbuf`（双向零拷贝无锁跨态环形缓冲）

## 1. 能力范围与定位

`ringbuf` 提供内核与用户态之间的**零拷贝共享页环形事件流**，同时支持双向通信与 `poll`/`epoll` 事件唤醒，统一对标并替代 `BPF_MAP_TYPE_RINGBUF`、`PERF_EVENT_ARRAY` 与 `USER_RINGBUF`：

- **`AEGEAN_RB_K2U`（Kernel → User）**：多核内核生产者（softirq/进程）提交变长记录，用户态通过 `/dev/aegean_ctl` 打开 FD 后 `mmap` + `epoll_wait(EPOLLIN)` 零拷贝消费。
- **`AEGEAN_RB_U2K`（User → Kernel）**：用户态写入变长记录并推进 `prod_pos`，内核插件调用 `aegean_rb_consume()` 消费并唤醒用户态 `EPOLLOUT`。
- **回绕零拆包**：当尾部剩余空间不足时自动写入 `AEGEAN_RB_REC_PAD` 填充记录并回绕到偏移 `0`，确保每条有效载荷在内存中**始终连续**，无需拆包拷贝。

---

## 2. 公开 API 与共享内存布局

内核头文件：`#include "aegean.h"`；用户态共享布局头文件：`#include "aegean_uapi.h"`

```c
/* 内核态 API */
struct aegean_ringbuf *aegean_rb_create(const char *name, u32 data_size,
                                        u32 direction);
int  aegean_rb_submit(struct aegean_ringbuf *rb, const void *data, u32 len,
                      u32 flags);
typedef void (*aegean_rb_consume_fn)(const void *data, u32 len, void *ctx);
int  aegean_rb_consume(struct aegean_ringbuf *rb, aegean_rb_consume_fn fn,
                       void *ctx, u32 max_records);
void aegean_rb_destroy(struct aegean_ringbuf *rb);
```

- **`data_size`**：须为 **2 的幂**，范围 `[PAGE_SIZE, 64MB]`。映射总大小 `map_size = PAGE_SIZE + data_size`：
  - 偏移 `0`（第 0 页）：`struct aegean_rb_hdr`（元数据在偏移 `0`，`prod_pos`/`drops` 在偏移 `64`，`cons_pos` 在偏移 `128`，按 64B 缓存行隔离）；
  - 偏移 `PAGE_SIZE` 起：数据区，每条记录由 8B `struct aegean_rb_rec_hdr { u32 len; u32 flags; }` + 载荷组成，总长度按 8 字节对齐 `ALIGN(8 + len, 8)`。
- **提交唤醒标志（`aegean_rb_submit`）**：
  - `AEGEAN_RB_F_AUTO_WAKEUP (0)`：仅当提交前环为空时唤醒 `epoll`（默认，低唤醒开销）；
  - `AEGEAN_RB_F_FORCE_WAKEUP (1)`：强制唤醒等待者；
  - `AEGEAN_RB_F_NO_WAKEUP (2)`：抑制唤醒，用于批量提交后再由最后一包触发唤醒。
- **用户态接入**：`ioctl(ctl_fd, AEGEAN_CTL_OPEN_RINGBUF, &req)` 获取 `fd` 与 `map_size` → `mmap(NULL, map_size, PROT_READ|PROT_WRITE, MAP_SHARED, fd, 0)` → 使用 `epoll` 等待 `EPOLLIN`（K2U）或 `EPOLLOUT`（U2K）。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 接口 | 执行上下文 | 是否允许睡眠 | 并发模型 |
| :--- | :--- | :---: | :--- |
| **`aegean_rb_create` / `destroy`** | **仅进程上下文** | **会睡眠** | 机制层串行安全 |
| **`aegean_rb_submit`** | **任意上下文**（softirq / 进程） | **严禁睡眠** | 多核多生产者安全（内部 `spin_lock_irqsave` + release store） |
| **`aegean_rb_consume`** | **任意上下文**（softirq / 进程） | **严禁睡眠** | 内部持 `cons_lock`（`spin_lock_irqsave`），**`consume_fn` 回调内严禁睡眠** |

---

## 4. 内存所有权与生命周期

- 底层采用 `vmalloc_user(PAGE_SIZE + data_size)` 分配并由 `refcount_t` 引用计数托管。
- 每个已打开的用户态 `rb_fd` 均持有一个引用计数：即使插件先调用 `aegean_rb_destroy()` 卸载，内存也会等到最后一个用户态 `rb_fd` 关闭后才释放（并立即向 `poll`/`epoll` 发送 `EPOLLHUP`），**彻底杜绝跨态 UAF**。
- `aegean_rb_submit()` 同步拷贝 `data`，返回后调用方可立即复用或释放原缓冲。

---

## 5. 硬限制、错误码与常见反模式

- 常见错误码：
  - `aegean_rb_create()`（`PTR_ERR`）：`-EINVAL`（非 2 的幂/超范围/方向非法）、`-EEXIST`（重名）、`-ENAMETOOLONG`、`-ENOMEM`。
  - `aegean_rb_submit()`：`-ENOSPC`（环满，自动递增 `hdr->drops`）、`-EMSGSIZE`（单条超 `data_size - 8`）、`-EINVAL`（方向非 `K2U` 或 `len == 0`）。
  - `aegean_rb_consume()`：成功返回消费条数（`>= 0`）；若检测到用户态 `prod_pos` 越界/损坏返回 `-EPROTO`。
- **常见反模式**：
  - **❌ 用户态忘记跳过 `AEGEAN_RB_REC_PAD` 记录**：看到 `rec_flags & AEGEAN_RB_REC_PAD` 时必须跳过载荷，仅把 `cons_pos` 推进 `ALIGN(8 + rec_len, 8)`。
  - **❌ 在 `aegean_rb_consume()` 的 `fn` 回调里睡眠**：机制层在持 `spin_lock_irqsave` 期间调用 `fn`，禁止睡眠。
  - **❌ 跨方向混用 API**：`AEGEAN_RB_K2U` 只能调 `submit`，`AEGEAN_RB_U2K` 只能调 `consume`。

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status` 中的 `[Zero-Copy RingBufs]` 段：展示 `dir`、`size`、`pending`（未消费字节数）、`submits`、`consumes`、`drops`。
- 用户态可通过 `aegeanctl status` 查看活跃 `ringbufs` 数量。

---

## 7. 最小代码骨架

完整 K2U（2500 条回绕 + `epoll`）与 U2K 双向测试见 `tests/selftest.c` 与 `tests/selftest.py`。

```c
static struct aegean_ringbuf *g_rb;

/* module_init */
g_rb = aegean_rb_create("my_events", 65536, AEGEAN_RB_K2U);
if (IS_ERR(g_rb))
    return PTR_ERR(g_rb);

/* softirq / on_rx */
struct my_evt evt = { .ts = ktime_get_ns(), .val = 42 };
aegean_rb_submit(g_rb, &evt, sizeof(evt), AEGEAN_RB_F_AUTO_WAKEUP);

/* module_exit（先注销 hook，再销毁 ringbuf） */
aegean_rb_destroy(g_rb);
```
