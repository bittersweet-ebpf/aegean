# 模块契约：`ctl` 与 `iter`（`/dev/aegean_ctl` 控制面、FD 自动摘钩、迭代器与 `aegeanctl`）

## 1. 能力范围与定位

本模块提供 Aegean 的统一用户态控制面、进程退出自动清理语义与内核对象导出框架：

- **`/dev/aegean_ctl`（`miscdevice`，权限 `0600`）**：
  - **FD 绑定自动摘钩（`AEGEAN_CTL_BIND_LINK`）**：对标 `bpf_link` FD——用户态守护进程获取匿名 FD 后，一旦关闭 FD 或进程崩溃/`kill -9`，内核在 `file->release()` 中**自动摘除对应槽位条目**并排空在途回调；
  - **用户态同步触发控制面（`AEGEAN_CTL_CALL`）**：对标 `BPF_PROG_TYPE_SYSCALL`，允许插件注册可睡眠内核控制函数供用户态按名调用；
  - **零拷贝句柄打开**：`AEGEAN_CTL_OPEN_MEM`（打开 `aegean_mem` 的 `mmap` FD）与 `AEGEAN_CTL_OPEN_RINGBUF`（打开 `aegean_ringbuf` 的 `mmap` + `epoll` FD）；
  - **全局枚举与运维**：`AEGEAN_CTL_GET_INFO`、`AEGEAN_CTL_LIST_SLOTS`、`AEGEAN_CTL_DETACH_SLOT`。
- **`aegean_iter`（`/proc/aegean/iter/<name>`）**：基于内核原生 `seq_file` 统一对标 16 类 `bpf_iter`，内置 `/proc/aegean/iter/slots` 与 `/proc/aegean/iter/tasks`，支持插件自定义迭代器。
- **`tools/aegeanctl.py`**：零外部依赖用户态 CLI（对标 `bpftool`）。

---

## 2. 公开 API 与 UAPI 契约

内核头文件：`#include "aegean.h"`；用户态头文件：`#include "aegean_uapi.h"`

```c
/* 1. 注册 SYSCALL 风格可睡眠控制回调（用户态通过 AEGEAN_CTL_CALL 触发） */
typedef int (*aegean_ctl_fn)(const void *in_buf, size_t in_len,
                             void *out_buf, size_t *out_len,
                             void *priv);
struct aegean_ctl_handle *aegean_ctl_register(const char *name,
                                              aegean_ctl_fn fn, void *priv);
void aegean_ctl_unregister(struct aegean_ctl_handle *h);

/* 2. 注册 /proc/aegean/iter/<name> 迭代器 */
struct aegean_iter_ops {
    void *(*start)(struct seq_file *m, loff_t *pos, void *priv);
    void *(*next)(struct seq_file *m, void *v, loff_t *pos, void *priv);
    void  (*stop)(struct seq_file *m, void *v, void *priv);
    int   (*show)(struct seq_file *m, void *v, void *priv);
};
struct aegean_iter_handle *
aegean_iter_register(const char *name, const struct aegean_iter_ops *ops,
                     void *priv);
struct aegean_iter_handle *
aegean_iter_register_single(const char *name,
                            int (*show)(struct seq_file *m, void *priv),
                            void *priv);
void aegean_iter_unregister(struct aegean_iter_handle *h);
```

### `aegeanctl` CLI 速查
```bash
sudo python3 tools/aegeanctl.py status [-v]
sudo python3 tools/aegeanctl.py slots
sudo python3 tools/aegeanctl.py detach <slot_name> [entry_name]
sudo python3 tools/aegeanctl.py link <slot_name> [entry_name]
sudo python3 tools/aegeanctl.py call <handler_name> [payload]
sudo python3 tools/aegeanctl.py iter list | read <iter_name>
sudo python3 tools/aegeanctl.py mem <mem_name> [--length 64]
```

---

## 3. 执行上下文与并发约束（核心安全契约）

| 回调 / 接口 | 执行上下文 | 是否允许睡眠 | 并发模型 |
| :--- | :--- | :---: | :--- |
| **`aegean_ctl_fn`** | 进程上下文（`ioctl` 路径），受 `percpu_ref` 保护 | **允许睡眠** | 多用户线程可并发调用，插件须自行保护共享状态 |
| **`aegean_iter_ops` / `single_show`** | 进程上下文（`read` `/proc` 路径），受 `percpu_ref` 保护 | **允许睡眠** | 多个读者可并发读取 |
| **`*_register` / `*_unregister`** | **仅进程上下文** | **会睡眠** | 注销时阻塞等待所有在途调用排空 |

---

## 4. 内存所有权与生命周期

- **FD 自动摘钩与插件卸载无冲突**：当用户态进程被 `kill -9` 导致 `AEGEAN_CTL_BIND_LINK` 自动摘除某条目时，内核仅将该条目从活跃链移除并标记 `superseded = true`、排空其回调与异步任务，**不提前释放插件持有的 `struct aegean_handle *`**；插件后续 `rmmod` 调用 `aegean_hook_unregister(h)` 时安全释放句柄，不会出现 Double-Free 或 UAF。
- **`aegean_ctl_fn` 的 `in_buf`/`out_buf`**：由 `aegean.ko` 拷贝自/至用户态并负责释放，回调只需将写入字节数赋给 `*out_len`（不超过入参容量）。
- **`aegean_iter_unregister()`**：先删除 `/proc` 入口，再通过 `percpu_ref` 等待所有正在读取该文件的进程退出后再返回。

---

## 5. 硬限制、错误码与常见反模式

- **`AEGEAN_CTL_CALL` 缓冲上限**：单次 `in_len` 与 `out_len` 上限均为 **`65536` 字节**（超出返回 `-EINVAL`）；大数据量跨态传输请使用 `aegean_mem`（`mmap`）或 `aegean_ringbuf`。
- **`aegean_iter` 名称限制**：长度 `< 64` 字节且禁止包含 `'/'` 或 `'.'`（非法返回 `-EINVAL`，重名返回 `-EEXIST`）。
- **常见反模式**：
  - **❌ 在 `aegean_ctl_fn` 中将 `*out_len` 写成大于入参容量的值**：机制层虽会截断，但越界写入 `out_buf` 本身会破坏内核堆内存，务必以入参 `*out_len` 为边界检查。
  - **❌ 在 `aegean_iter` 的 `single_show` 里长时间持自旋锁打印**：`seq_printf` 在缓冲扩容时可能睡眠，应避免持自旋锁执行大量 `seq_printf`。

---

## 6. 观测与调试

- `/sys/kernel/debug/aegean/status` 包含 `[Control Plane (/dev/aegean_ctl)]`（`active_fd_links`、各 `handler` 调用次数）与 `[Object Iterators (/proc/aegean/iter)]`。
- 直接 `cat /proc/aegean/iter/slots` 或 `cat /proc/aegean/iter/tasks` 即可验证内置迭代器。

---

## 7. 最小代码骨架

```c
static struct aegean_ctl_handle  *g_ctl;
static struct aegean_iter_handle *g_iter;

static int my_ctl_fn(const void *in, size_t in_len,
                     void *out, size_t *out_len, void *priv)
{
    int n = scnprintf(out, *out_len, "OK:%zu", in_len);
    *out_len = (size_t)n;
    return 0;
}

static int my_iter_show(struct seq_file *m, void *priv)
{
    seq_puts(m, "key=value\n");
    return 0;
}

/* module_init */
g_ctl  = aegean_ctl_register("my_ctl", my_ctl_fn, NULL);
g_iter = aegean_iter_register_single("my_stats", my_iter_show, NULL);

/* module_exit */
aegean_iter_unregister(g_iter);
aegean_ctl_unregister(g_ctl);
```
