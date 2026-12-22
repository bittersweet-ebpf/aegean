# 模块契约：`obj_storage`（通用对象本地存储 + 栈回溯辅助）

## 1. 能力范围与定位

`obj_storage` 基于内核原生 `rhashtable` 与自动对象析构钩子，为 4 类核心内核对象提供按指针索引的本地存储，统一对标 `BPF_MAP_TYPE_TASK_STORAGE`、`SK_STORAGE`、`INODE_STORAGE` 与 `CGRP_STORAGE`：

| 枚举类型 | Key 指针类型 | 自动清理挂钩点（零改内核） |
| :--- | :--- | :--- |
| **`AEGEAN_OBJ_TASK`** | `struct task_struct *` | `sched_process_free` tracepoint |
| **`AEGEAN_OBJ_SK`** | `struct sock *` | `__sk_destruct` kprobe（`container_of(rcu, sock, sk_rcu)`） |
| **`AEGEAN_OBJ_INODE`** | `struct inode *` | `destroy_inode` kprobe |
| **`AEGEAN_OBJ_CGRP`** | `struct cgroup *` | `cgroup_destroy_locked` kretprobe（`ret == 0`） |

析构钩子**按需懒挂载**（仅当创建某类第一个存储表时挂载，最后一个销毁时自动卸载）。同时本模块配套导出内核/用户态栈回溯辅助函数（对标 `BPF_MAP_TYPE_STACK_TRACE`）。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
/* 对象本地存储 */
typedef void (*aegean_obj_dtor_fn)(void *val, void *priv);

struct aegean_obj_storage *
aegean_obj_storage_create(const char *name, enum aegean_obj_type type,
                          size_t value_size, u32 max_entries,
                          aegean_obj_dtor_fn dtor, void *dtor_priv);
void *aegean_obj_storage_get(struct aegean_obj_storage *st,
                             const void *obj_ptr, bool create);
int   aegean_obj_storage_del(struct aegean_obj_storage *st,
                             const void *obj_ptr);
void  aegean_obj_storage_destroy(struct aegean_obj_storage *st);

/* 栈回溯辅助 */
u32 aegean_stack_trace_kernel(unsigned long *entries, u32 max_entries, u32 skip);
u32 aegean_stack_trace_user(unsigned long *entries, u32 max_entries);
```

- **`max_entries`**：最大条目上限；传 `0` 表示不设上限。
- **`create`**：`true` 时若条目不存在则用 `GFP_ATOMIC` 分配零初始化值并原子插入（多线程并发插入同一对象时保证只保留一份，返回同一指针）。
- **`dtor`**：可选析构回调，在对象自动销毁、`del` 或 `destroy` 释放条目值前触发。
- **`aegean_stack_trace_user()`**：通过 `copy_from_user_nofault()` 沿帧指针（FP）零缺页回溯当前任务用户态栈（无帧指针编译时仅返回当前 `IP`）。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 接口 / 回调 | 执行上下文 | 是否允许睡眠 | 必须遵守的锁约束 |
| :--- | :--- | :---: | :--- |
| **`create` / `destroy`** | **仅进程上下文** | **会睡眠** | `destroy` 内部调用 `synchronize_rcu()` + `rcu_barrier()` 排空所有 `dtor` |
| **`aegean_obj_storage_get()`** | **任意上下文**（softirq / 进程） | **严禁睡眠** | **调用方在解引用返回指针期间必须持有 `rcu_read_lock()`！** |
| **`aegean_obj_storage_del()`** | **任意上下文**（softirq / 进程） | **严禁睡眠** | 内部自带 `rcu_read_lock()`，通过 `call_rcu` 延迟释放 |
| **`dtor(val, priv)`** | **RCU 软中断回调**或 `destroy` 进程上下文 | **严禁睡眠** | 仅可执行原子操作 / `kfree` 等非睡眠清理 |
| **`aegean_stack_trace_*()`** | **任意上下文**（非 NMI） | **严禁睡眠** | 安全无锁 |

---

## 4. 内存所有权与生命周期

- 返回的 `void *val` 由 `aegean.ko` 拥有并在 RCU 宽限期后释放，**禁止跨 `rcu_read_unlock()` 缓存指针**，也禁止手动 `kfree(val)`。
- 多个并发回调读写同一对象的 `val` 内容时，插件须自行用原子操作或内嵌自旋锁同步。
- 卸载顺序：先注销所有使用 `st` 的 Hook/异步任务 → 再调用 `aegean_obj_storage_destroy(st)`（保证返回前所有残留 `dtor` 回调均已执行完毕，模块卸载绝不触发代码页 UAF）。

---

## 5. 硬限制、错误码与常见反模式

- `aegean_obj_storage_create()`（`PTR_ERR`）：`-EINVAL`、`-ENAMETOOLONG`、`-ENOMEM` 或底层 probe 注册错误。
- `aegean_obj_storage_get()` 返回 `NULL` 的原因：未找到（`create == false`）、达到 `max_entries`、`GFP_ATOMIC` 内存不足或表正在销毁。
- **常见反模式**：
  - **❌ 未持 `rcu_read_lock()` 直接调用并解引用 `aegean_obj_storage_get()`**：对象可能在另一核被析构并经 RCU 释放，导致 UAF。
  - **❌ 在 `dtor` 回调内调用 `mutex_lock()` 或睡眠函数**：自动清理走 `call_rcu` 软中断回调，睡眠会直接触发内核 panic。
  - **❌ 传入与 `type` 不匹配的指针**（例如往 `AEGEAN_OBJ_TASK` 里塞 `struct sock *`）：析构钩子无法匹配到该 Key，条目将不会被自动清理。

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status` 中的 `[Object Local Storages]` 段：展示 `type`、`val`、`entries`（当前存活数）与 `auto_purged`（析构钩子自动清理累计次数）。

---

## 7. 最小代码骨架

```c
static struct aegean_obj_storage *g_task_st;

/* module_init */
g_task_st = aegean_obj_storage_create("my_task_ctx", AEGEAN_OBJ_TASK,
                                      sizeof(u64), 4096, NULL, NULL);
if (IS_ERR(g_task_st))
    return PTR_ERR(g_task_st);

/* 任意回调（须在 rcu_read_lock 保护下） */
rcu_read_lock();
{
    u64 *cnt = aegean_obj_storage_get(g_task_st, current, true);
    if (cnt)
        WRITE_ONCE(*cnt, READ_ONCE(*cnt) + 1);
}
rcu_read_unlock();

/* module_exit（先注销所有 hook） */
aegean_obj_storage_destroy(g_task_st);
```
