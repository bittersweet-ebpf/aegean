# 模块契约：`fmod_ret` 与 `klp`（高风险隔离函数短路与活补丁边界）

## 1. 能力范围与定位

本模块（独立隔离在 `core/hook/klp.c`）提供比 eBPF `fmod_ret` 更强的同步函数返回值覆盖与完整内核活补丁安全封装：

- **`AEGEAN_HOOK_FMOD_RET`**（对标并超越 `TRACING` `fmod_ret`）：
  - 基于 `register_ftrace_function`（`FTRACE_OPS_FL_SAVE_REGS | FTRACE_OPS_FL_IPMODIFY | FTRACE_OPS_FL_RECURSION`）与纯 C `noinline notrace` 返回桩实现函数入口拦截与按需短路；
  - **严格超集**：不局限于 `ALLOW_ERROR_INJECTION` 白名单，支持对任意非 `notrace` 且不在黑名单内的内核/模块函数按条件直接返回自定义返回值（如 `-EPERM`），或放行执行原函数；
  - **可动态回退与热卸载**：调用 `aegean_hook_unregister()` 即刻恢复原函数 5 字节指令并排空在途调用，不会锁死 `rmmod`。
- **`aegean_klp_enable(struct klp_patch *patch)`**：对主线 `klp_enable_patch()` 的安全封装，强制校验所有待补丁符号通过黑名单后才允许启用（适用于显式声明 `MODULE_INFO(livepatch, "Y")` 的完整多函数活补丁插件）。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
struct aegean_fmod_ctx {
    unsigned long   ip;
    struct pt_regs *regs;
    unsigned long   args[6];      /* 目标函数前 6 个原始参数 */
    long            override_ret; /* do_override == true 时的返回值 */
    bool            do_override;  /* 置 true 短路原函数；保持 false 放行 */
};

typedef void (*aegean_fmod_fn)(struct aegean_fmod_ctx *ctx, void *priv);

/* 安全校验版 klp_enable_patch()（进程上下文） */
int aegean_klp_enable(struct klp_patch *patch);
```

- 在多策略链中，按优先级依次执行；**首个将 `ctx->do_override` 置为 `true` 的策略立即短路**并决定返回值，不再执行链中后续策略与原目标函数。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 接口 / 回调 | 执行上下文 | 是否允许睡眠 | 约束说明 |
| :--- | :--- | :---: | :--- |
| **`on_call`** | 目标函数所在任意上下文（`ftrace` 入口）+ `rcu_read_lock()` | **严禁睡眠** | 严禁调用目标函数本身（防自递归）；仅 `atomic` / `spin_lock_irqsave` / 非阻塞检查 |
| **`aegean_klp_enable()`** | **仅进程上下文** | **会睡眠** | 调用方模块须声明 `MODULE_INFO(livepatch, "Y")` |

---

## 4. 安全边界黑名单与生命周期

为防止自递归或破坏内核调度/锁核心，`core/hook/klp.c` 在注册阶段强制拒绝以下前缀符号与通配符（返回 **`-EPERM`**）：
- 禁止通配符与多函数列表（`*`、`?`、`,`）；
- 禁止前缀：`aegean_`、`ftrace_`、`__fentry__`、`klp_`、`rcu_`、`__rcu_`、`percpu_ref_`、`printk`、`_printk`、`vprintk`、`panic`、`schedule`、`__schedule`、`mutex_`、`_raw_spin_`、`queued_spin_`、`preempt_`。
- **卸载语义**：
  - `AEGEAN_HOOK_FMOD_RET`：随 `aegean_hook_unregister()` **立即还原原函数**，支持随时 `rmmod`；
  - `aegean_klp_enable()`：遵循 Linux livepatch 机制，启用后需向 `/sys/kernel/livepatch/<mod>/enabled` 写 `0` 并待过渡完成后方可 `rmmod`。

---

## 5. 硬限制、错误码与常见反模式

- 常见错误码（`PTR_ERR`）：`-EPERM`（命中安全黑名单或含通配符）、`-EINVAL`（空符号或回调）、`-EBUSY`（目标函数已有其他 `IPMODIFY` 挂载者，如另一个 livepatch）、`-ENOENT`（符号不在 ftrace 可追踪列表内，例如 `notrace` 或已内联）。
- **常见反模式**：
  - **❌ 对返回指针或要求清理引用计数的函数盲目短路返回整数错误码**：调用方可能把返回值当指针解引用（须返回 `ERR_PTR(-EPERM)` 或遵循原函数准确返回契约）。
  - **❌ 对 `void` 函数或已持有调用方传入锁且负责释放锁的函数短路**：会导致锁泄漏或死锁，短路前必须明确目标函数的锁与引用计数契约！

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status` 中的 `[Fmod_ret / Livepatch Backend]`：`fmod_calls`、`fmod_overrides`、`klp_enabled`。
- `dmesg | grep "aegean:"` 记录 `fmod_ret attached to '...'`、`fmod_ret cleanly reverted '...'` 及 `klp denied unsafe symbol '...'`。

---

## 7. 最小代码骨架

```c
static void deny_cb(struct aegean_fmod_ctx *ctx, void *priv)
{
    if (ctx->args[0] == 42) {
        ctx->override_ret = -EACCES;
        ctx->do_override  = true;
    }
}

struct aegean_hook_desc d = {
    .slot_name = "my_fmod_guard",
    .type      = AEGEAN_HOOK_FMOD_RET,
    .fmod_ret  = {
        .symbol  = "my_target_func",
        .on_call = deny_cb,
    },
};
h = aegean_hook_register(&d);
/* 退出时调用 aegean_hook_unregister(h) 即刻干净还原 */
```
