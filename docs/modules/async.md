# 模块契约：`async`（托管定时器 `aegean_timer` 与工作队列 `aegean_work`）

## 1. 能力范围与定位

`async` 为插件提供由 `aegean.ko` 统一托管、支持绑定 Hook 生命周期自动排空的异步执行原语，对标并超越 eBPF 的 `bpf_timer` 与 `bpf_wq`：

- **`aegean_timer`**：基于高精度 `hrtimer`（`CLOCK_MONOTONIC`），支持两种运行模式：
  - **`AEGEAN_TIMER_F_SOFTIRQ`（默认）**：直接在 `hrtimer` softirq 中触发，超低延迟；
  - **`AEGEAN_TIMER_F_SLEEPABLE`**：到期后自动派发至可睡眠内核工作队列，**打破 `bpf_timer` 不能睡眠/不能主动发 TCP 包的限制**。
- **`aegean_work`**：封装普通（`AEGEAN_WQ_F_NORMAL`）与高优先级（`AEGEAN_WQ_F_HIGHPRI`）两个无绑定工作队列，支持从 softirq（如 `on_rx`）零阻塞调度可睡眠后台任务。
- **句柄绑定自动排空**：创建时传入 `owner = struct aegean_handle *`，在 `aegean_hook_unregister(owner)`（或该条目被热替换）时自动停表并等待在途回调完全退出，根除插件卸载 UAF。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
/* ==================== Managed Timer ==================== */
enum aegean_timer_act {
    AEGEAN_TIMER_NORESTART = 0,   /* 单次：触发后停止 */
    AEGEAN_TIMER_RESTART,         /* 周期：按 interval_ns 自动续期 */
};

#define AEGEAN_TIMER_F_SOFTIRQ    0x00U  /* 默认：hrtimer softirq 回调 */
#define AEGEAN_TIMER_F_SLEEPABLE  0x01U  /* 派发至可睡眠工作队列执行 */

typedef enum aegean_timer_act (*aegean_timer_fn)(struct aegean_timer *timer,
                                                 void *priv);

struct aegean_timer *aegean_timer_create(struct aegean_handle *owner,
                                         aegean_timer_fn fn,
                                         void *priv, u32 flags);
int  aegean_timer_start(struct aegean_timer *timer, u64 delay_ns,
                        u64 interval_ns);
void aegean_timer_stop(struct aegean_timer *timer);
void aegean_timer_destroy(struct aegean_timer *timer);

/* ==================== Managed Workqueue ==================== */
#define AEGEAN_WQ_F_NORMAL        0x00U  /* 普通可睡眠工作队列 */
#define AEGEAN_WQ_F_HIGHPRI       0x01U  /* 高优先级可睡眠工作队列 */

typedef void (*aegean_work_fn)(struct aegean_work *work, void *priv);

struct aegean_work *aegean_work_create(struct aegean_handle *owner,
                                       aegean_work_fn fn,
                                       void *priv, u32 flags);
int  aegean_work_schedule(struct aegean_work *work);
int  aegean_work_schedule_on(struct aegean_work *work, int cpu);
void aegean_work_flush(struct aegean_work *work);
void aegean_work_destroy(struct aegean_work *work);
```

- **时间单位**：`delay_ns` 与 `interval_ns` 均为**纳秒（`u64`）**。若回调返回 `AEGEAN_TIMER_RESTART` 但 `interval_ns == 0`，不会续期。
- **`owner` 参数**：可传有效的 `struct aegean_handle *`（绑定自动排空），也可传 `NULL`（独立模式，由插件在 `module_exit` 中自行调用 `*_destroy()`）。
- **错误返回**：`aegean_timer_create()` / `aegean_work_create()` 失败返回 **`ERR_PTR(-errno)`**，必须用 `IS_ERR()` 检查。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 接口 / 回调 | 执行上下文 | 是否允许睡眠 | 说明 |
| :--- | :--- | :---: | :--- |
| **`*_create` / `*_stop` / `*_flush` / `*_destroy`** | **仅进程上下文** | **会睡眠** | 内部调用 `kzalloc(GFP_KERNEL)`、`hrtimer_cancel`、`cancel_work_sync`、`flush_work` |
| **`aegean_timer_start()`** | 任意上下文（softirq / process） | **不睡眠** | 可直接在 `on_rx` 回调中启动或重置定时器 |
| **`aegean_work_schedule()` / `_on()`** | 任意上下文（softirq / process） | **不睡眠** | 可直接在 `on_rx` 回调中派发后台可睡眠任务 |
| **`timer_fn`（`SOFTIRQ` 模式）** | `hrtimer` softirq | **严禁睡眠** | 仅 `GFP_ATOMIC` / `spin_lock_bh` / atomic |
| **`timer_fn`（`SLEEPABLE` 模式）** | kworker 进程上下文 | **允许睡眠** | 可用 `mutex_lock`、`GFP_KERNEL`、`msleep`、内核发包 |
| **`work_fn`** | kworker 进程上下文 | **允许睡眠** | 同一 `aegean_work` 实例串行执行；不同实例可并发 |

---

## 4. 内存所有权、生命周期与热替换

- **双阶段安全语义（防 UAF 且防 Double-Free）**：
  - 当绑定了 `owner` 时，`aegean_hook_unregister(owner)`（或该条目被热替换）会**自动停止并等待**所有绑定 timer/work 排空，确保返回后绝不再触发任何回调；之后再调用 `aegean_timer_start()` / `aegean_work_schedule()` 会返回 `-ESHUTDOWN`。
  - **释放句柄指针**：`aegean_hook_unregister(owner)` 只负责停表排空，**不释放** `timer`/`work` 句柄本身；插件仍需调用 `aegean_timer_destroy(t)` / `aegean_work_destroy(w)` 释放句柄，且**无论在 `aegean_hook_unregister(owner)` 之前还是之后调用均完全安全**。
- **`priv` 生命周期**：务必在 `aegean_timer_destroy()` / `aegean_work_destroy()`（或 `aegean_hook_unregister(owner)`）返回之后再释放 `priv`。
- **模块退出前必须全部 destroy**：`aegean.ko` 卸载时会检查 `active_timers == 0` 与 `active_works == 0`，若有遗漏会触发 `WARN_ON`。

---

## 5. 硬限制、错误码与常见反模式

### 常见返回值与错误码
- `*_create()`（`PTR_ERR`）：`-EINVAL`（`fn == NULL`、非法 `flags` 或无效 `owner`）、`-ENOMEM`、`-ESHUTDOWN`（`owner` 已注销或正在排空）。
- `aegean_timer_start()`：`0` 成功；`-EINVAL` 无效句柄；`-ESHUTDOWN` 已被销毁或 `owner` 已注销。
- `aegean_work_schedule()` / `aegean_work_schedule_on()`：
  - `0`：本次新入队成功；
  - `1`：该 work 已在队列中等待执行（幂等合并，不算错误）；
  - `-ESHUTDOWN`：已被销毁或 `owner` 已注销；
  - `-EINVAL`：无效句柄或非法 `cpu`。

### 常见反模式

```c
/* ❌ BAD: 在 timer/work 回调内部调用 aegean_timer_destroy(timer) 或 aegean_work_destroy(work) */
static void bad_work_cb(struct aegean_work *w, void *priv)
{
    aegean_work_destroy(w); /* 内部 cancel_work_sync 会自死锁！ */
}

/* ✅ GOOD: 在回调内仅返回 NORESTART 结束调度，在 module_exit 或控制线程中 destroy */
static enum aegean_timer_act good_timer_cb(struct aegean_timer *t, void *priv)
{
    return AEGEAN_TIMER_NORESTART;
}
```

- **❌ 不要在 `SOFTIRQ` 定时器里睡眠**：需要 `mutex` / `GFP_KERNEL` / 阻塞 I/O 时，创建时必须传入 `AEGEAN_TIMER_F_SLEEPABLE`。
- **❌ 不要把 `aegean_work_schedule()` 返回 `1` 当作失败**：返回值 `< 0` 才是错误，`0` 与 `1` 均表示任务会被执行。

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status`（`make status`）中的 `[Managed Async]` 段：
  - `active_timers`（当前未 destroy 的定时器数）、`timer_fires`（累计触发次数）、`active_works`（当前未 destroy 的 work 数）、`work_runs`（累计执行次数）。
- 卸载插件后应确认 `active_timers=0` 且 `active_works=0`。

---

## 7. 最小代码骨架

完整排空验证参考见 `tests/selftest.c` 中的 `run_phase0_async_and_excl_checks()`。

```c
#include <linux/module.h>
#include "aegean.h"

static struct aegean_handle *g_hook;
static struct aegean_timer  *g_timer;
static struct aegean_work   *g_work;

static enum aegean_timer_act my_timer_cb(struct aegean_timer *t, void *priv)
{
    /* SLEEPABLE 模式：允许睡眠与持 mutex */
    return AEGEAN_TIMER_RESTART;
}

static void my_work_cb(struct aegean_work *w, void *priv)
{
    /* 从 on_rx 调度出来的可睡眠后台处理 */
}

static int __init my_init(void)
{
    /* 假设已先注册 g_hook */
    g_timer = aegean_timer_create(g_hook, my_timer_cb, NULL,
                                  AEGEAN_TIMER_F_SLEEPABLE);
    if (IS_ERR(g_timer))
        return PTR_ERR(g_timer);

    g_work = aegean_work_create(g_hook, my_work_cb, NULL, AEGEAN_WQ_F_NORMAL);
    if (IS_ERR(g_work)) {
        aegean_timer_destroy(g_timer);
        return PTR_ERR(g_work);
    }

    aegean_timer_start(g_timer, 10000000ULL, 10000000ULL); /* 10ms 周期 */
    aegean_work_schedule(g_work);
    return 0;
}

static void __exit my_exit(void)
{
    aegean_hook_unregister(g_hook);  /* 自动停表并排空 g_timer 与 g_work */
    aegean_timer_destroy(g_timer);   /* 释放句柄 */
    aegean_work_destroy(g_work);     /* 释放句柄 */
}
```
