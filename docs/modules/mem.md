# 模块契约：`mem`（命名持久化内存 `aegean_mem_*`）

## 1. 能力范围与定位

`mem` 为插件提供由 `aegean.ko` 托管的**命名、零初始化、跨插件重载持久化**的连续虚拟内存区域，用于在以下场景中保留热数据（如哈希缓存、路由表、统计计数器）：

- 插件在线热替换（新旧实例通过相同 `name` + `size` + `layout_ver` 共享同一块热内存）；
- 插件卸载重装（`rmmod ext && insmod ext`，只要 `aegean.ko` 未卸载，数据 100% 保留）；
- **跨态零拷贝共享内存（对标 `BPF_MAP_TYPE_ARENA`）**：底层改用 `vmalloc_user(PAGE_ALIGN(size))`，用户态可通过 `/dev/aegean_ctl` 的 `AEGEAN_CTL_OPEN_MEM` 获取匿名 FD 并直接 `mmap(MAP_SHARED)` 读写同一物理页（无需任何系统调用拷贝）。

**当前不支持的范围**：
- 属于虚拟连续内存（`vmalloc_user`），**不支持物理连续 / DMA**（不可对返回指针做 `virt_to_phys()`）。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
void *aegean_mem_acquire(const char *name, size_t size, u32 layout_ver,
                         bool *reused);
void  aegean_mem_put(void *addr);
int   aegean_mem_destroy(const char *name);
```

- **`aegean_mem_acquire(name, size, layout_ver, &reused)`**：
  - `name`：全局唯一区域名，非空且长度 `< 64` 字节（`AEGEAN_NAME_MAX`）；
  - `size`：字节数，须 `> 0`；
  - `layout_ver`：插件自定义的数据结构布局版本号（结构体字段变更时递增此值）；
  - `reused`：可选出参（可为 `NULL`）。若复用了已有同 `name`/`size`/`layout_ver` 区域则置 `true`（数据原样保留），新分配或重分配则置 `false`（全零初始化）；
  - **返回值**：成功返回内核虚拟地址，**失败返回 `NULL`（注意：不是 `ERR_PTR`！）**。
- **`aegean_mem_put(addr)`**：
  - 递减区域引用计数，**不会释放内存**（数据继续保留在 `aegean.ko` 中供下次复用）。传入 `NULL` 为安全空操作。
- **`aegean_mem_destroy(name)`**：
  - 显式销毁并释放指定内存区。仅当 `refcnt == 0` 时成功（须先调用 `aegean_mem_put()`）。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 操作 | 执行上下文 | 是否允许睡眠 | 并发模型 |
| :--- | :--- | :---: | :--- |
| **`aegean_mem_acquire/put/destroy`** | **仅限进程上下文**（内部持 `mutex_lock` 与 `vzalloc`） | **会睡眠** | 机制层内部串行安全 |
| **读写返回的内存区内容** | 任意上下文（softirq / kworker / 进程均可直接读写） | N/A | **由插件自行负责并发同步**（`atomic` / `spinlock` / `seqlock` / RCU） |

- **严禁在 `on_rx` / `on_tx` 等 Hook 回调中调用 `aegean_mem_*()`**；必须在 `module_init` 获取指针、`module_exit`（注销 Hook 之后）归还引用。

---

## 4. 内存所有权、版本演进与生命周期

- **所有权归 `aegean.ko`**：内存块随 `aegean.ko` 存活，直到显式调用 `aegean_mem_destroy(name)` 或 `rmmod aegean`（`aegean_mem_exit` 自动回收全部未销毁区域）。
- **用户态 `mmap` 引用保护**：用户态每通过 `AEGEAN_CTL_OPEN_MEM` 打开一个 FD，区域 `refcnt` 自动加 1，直到该 FD 关闭时减 1；因此用户态映射期间 `aegean_mem_destroy()` 会返回 `-EBUSY`，防止跨态 UAF。
- **布局变更行为（`size` 或 `layout_ver` 不匹配）**：
  - 当旧区域 **`refcnt == 0`**（无插件持有）：自动释放旧内存并按新 `size`/`layout_ver` 重新 `vzalloc` 归零分配，`*reused = false`；
  - 当旧区域 **`refcnt > 0`**（仍有插件持有，例如热替换期间新旧版本并存）：**拒绝重分配并返回 `NULL`**，防止踩坏仍在运行中的旧版本数据。
- **标准初始化与退出顺序**：
  - `init`：`aegean_mem_acquire()` → 若 `!reused` 初始化 magic/锁/表头 → `aegean_hook_register()`（注册失败时记得 `aegean_mem_put()`）；
  - `exit`：先 `aegean_hook_unregister()`（确保回调全部退出）→ 再 `aegean_mem_put()` → 按需 `aegean_mem_destroy()`。

---

## 5. 硬限制、错误码与常见反模式

### 返回值与错误码
- `aegean_mem_acquire()` 返回 `NULL` 的全部原因：
  1. `name` 为空或长度 `>= 64` 字节，或 `size == 0`；
  2. 同名区域已存在、`size`/`layout_ver` 不匹配且当前 `refcnt > 0`；
  3. `vzalloc()` 或元数据 `kzalloc()` 内存不足。
- `aegean_mem_destroy()` 返回值：
  - `0`：销毁成功；
  - `-EINVAL`：`name` 为空；
  - `-ENOENT`：区域不存在；
  - `-EBUSY`：当前 `refcnt > 0`（尚未配对调用 `aegean_mem_put()`）。

### 常见反模式

```c
/* ❌ BAD: 用 IS_ERR 检查 acquire 返回值（失败时实际返回 NULL，IS_ERR(NULL) 为假！） */
g_state = aegean_mem_acquire("my_cache", sizeof(*g_state), 1, &reused);
if (IS_ERR(g_state))   /* 漏判 NULL，后续解引用直接 panic! */
    return PTR_ERR(g_state);

/* ✅ GOOD: 用 !g_state 检查，并在 reused 时校验 magic */
g_state = aegean_mem_acquire("my_cache", sizeof(*g_state), 1, &reused);
if (!g_state)
    return -ENOMEM;
if (!reused) {
    g_state->magic = MY_MAGIC;
} else if (g_state->magic != MY_MAGIC) {
    aegean_mem_put(g_state);
    return -EIO;
}
```

- **❌ 不要在 `reused == true` 时重新 `memset(g_state, 0, ...)` 或重复初始化正在被热替换旧版本使用的锁**：这会破坏热状态或破坏正在持有的 `spinlock`。
- **❌ 不要把内核锁/链表指针跨不同 `layout_ver` 混用**：结构体任何字段增删或对齐变化，都必须递增 `layout_ver`。

---

## 6. 观测与调试

- **运行状态**：`sudo cat /sys/kernel/debug/aegean/status`（或 `make status`）：
  - `[Persistent Memory Regions]`：展示每个区域的 `name`、`size`、`ver`（`layout_ver`）、`refs`（当前引用计数）。
- **内核日志**：`dmesg | grep "aegean:"`，关注：
  - `mem '<name>' allocated / reallocated / destroyed`
  - `mem '<name>' layout/size mismatch while refcnt=...`
  - `mem '<name>' put with refcnt=0`（说明多调用了 `aegean_mem_put()`）。

---

## 7. 最小代码骨架

完整可运行参考见 `tests/selftest.c`（展示 magic 校验、`load_count` 跨重载累加与 `destroy_mem_on_exit` 参数）。

```c
#include <linux/atomic.h>
#include <linux/module.h>
#include "aegean.h"

#define MY_MEM_NAME  "my_cache_state"
#define MY_LAYOUT_V  1
#define MY_MAGIC     0xAE6EA40012345678ULL

struct my_state {
    u64        magic;
    atomic64_t hits;
};

static struct my_state *g_state;

static int __init my_init(void)
{
    bool reused = false;

    g_state = aegean_mem_acquire(MY_MEM_NAME, sizeof(*g_state),
                                 MY_LAYOUT_V, &reused);
    if (!g_state)
        return -ENOMEM;

    if (!reused) {
        g_state->magic = MY_MAGIC;
        atomic64_set(&g_state->hits, 0);
    } else if (g_state->magic != MY_MAGIC) {
        aegean_mem_put(g_state);
        return -EIO;
    }
    return 0;
}

static void __exit my_exit(void)
{
    /* 先注销所有引用 g_state 的 hook，再归还内存引用 */
    aegean_mem_put(g_state);
    /* 如需彻底清除状态：aegean_mem_destroy(MY_MEM_NAME); */
}

module_init(my_init);
module_exit(my_exit);
MODULE_LICENSE("GPL");
```
