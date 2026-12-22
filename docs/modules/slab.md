# 模块契约：`slab`（软中断安全 per-CPU 动态对象池）

## 1. 能力范围与定位

`slab` 为内核 offload 插件提供**固定上限、O(1) 确定性、软中断安全**的动态对象池，补齐 `aegean_mem` 固定布局无法动态分配对象的短板：

- **无锁 per-CPU 快路径**：通过 `local_irq_save()` 保护每 CPU 空闲链表，分配/释放不竞争全局锁、零跨核缓存行抖动，可在 `softirq` / `hardirq` / 进程上下文安全调用。
- **确定性内存上限**：创建时预分配 `max_objs` 个对齐槽位（`vzalloc` 后端），热路径永不触发内核页分配器，严格隔离插件内存占用。
- **越界/未对齐保护**：释放时自动校验指针范围与步长对齐。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
struct aegean_slab *aegean_slab_create(const char *name, size_t obj_size,
                                       u32 max_objs, u32 pcpu_cache);
void *aegean_slab_alloc(struct aegean_slab *slab);
void  aegean_slab_free(struct aegean_slab *slab, void *obj);
void  aegean_slab_destroy(struct aegean_slab *slab);
```

- **`obj_size`**：单对象字节数（内部自动向上对齐至 `max(sizeof(void *), ALIGN(obj_size, 8))`）。
- **`max_objs`**：全局最大对象数上限（`> 0`）。
- **`pcpu_cache`**：每 CPU 本地缓存容量（传 `0` 使用默认值 `32`，上限 `256`）；超限时按 `pcpu_cache / 2` 批量回流/补货。
- **返回值**：
  - `aegean_slab_create()` 失败返回 **`ERR_PTR(-errno)`**（用 `IS_ERR()` 检查）；
  - `aegean_slab_alloc()` 池满时返回 **`NULL`**（注意：返回对象**不保证清零**，复用的旧对象保留上次数据）。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 接口 | 执行上下文 | 是否允许睡眠 | 并发安全 |
| :--- | :--- | :---: | :--- |
| **`aegean_slab_create` / `destroy`** | **仅进程上下文** | **会睡眠** | 机制层串行安全 |
| **`aegean_slab_alloc` / `free`** | **任意上下文**（`softirq` / `hardirq` / 进程） | **严禁睡眠** | 多核并发安全（支持 A 核分配、B 核释放） |

---

## 4. 内存所有权与生命周期

- 底层使用 `vzalloc` 分配，**不可用于 DMA**（非物理连续）。
- 必须在所有使用该池的 Hook 注销、定时器/工作队列排空、且全部对象归还后再调用 `aegean_slab_destroy()`；若销毁时 `in_use != 0`，内核日志会打印告警。

---

## 5. 硬限制、错误码与常见反模式

- `aegean_slab_create()` 常见错误：`-EINVAL`（空名/`obj_size==0`/`max_objs==0`）、`-ENAMETOOLONG`（`>= 64` 字节）、`-ENOMEM`。
- **常见反模式**：
  - **❌ 假设 `aegean_slab_alloc()` 返回的对象是全零的**：仅首次从池中取出的对象为零，复用对象保留旧内容，插件必须自行初始化关键字段。
  - **❌ 重复释放同一对象（Double-Free）**：会破坏空闲链表导致后续返回重复指针。
  - **❌ 在 Hook 未注销时先调用 `aegean_slab_destroy()`**：会导致在途回调 UAF。

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status` 中的 `[Per-CPU Slabs]` 段：展示 `obj`、`max`、`in_use`、`allocs`、`fails`（池满返回 `NULL` 次数）。
- `dmesg | grep "aegean: slab"` 可查看创建、销毁及越界/未对齐释放告警。

---

## 7. 最小代码骨架

```c
static struct aegean_slab *g_slab;

/* module_init */
g_slab = aegean_slab_create("my_conn_pool", sizeof(struct my_obj), 4096, 32);
if (IS_ERR(g_slab))
    return PTR_ERR(g_slab);

/* softirq / on_rx */
struct my_obj *o = aegean_slab_alloc(g_slab);
if (o) {
    o->seq = 1; /* 显式初始化 */
    aegean_slab_free(g_slab, o);
}

/* module_exit（务必先注销 hook） */
aegean_slab_destroy(g_slab);
```
