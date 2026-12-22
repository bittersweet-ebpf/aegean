# 模块契约：`slot`（多策略优先级链、Scope 过滤与原子热替换）

## 1. 能力范围与定位

`slot` 是所有 Aegean Hook 后端共享的编排与生命周期底座，对标并超越 eBPF 的 `mprog`/`TCX` 多程序链与 `EXT`/`freplace` 热替换：

- **同槽位多策略优先级链**：允许最多 `16` 个独立策略（不同 `entry_name`）按优先级挂在同一个 `slot_name` 上协同工作，底层仅挂接一次内核钩子，热路径通过不可变 RCU 快照数组无锁遍历。
- **按条目独立热替换**：对同一 `slot_name` + 同一 `entry_name` 再次注册，原子切换回调并通过 `percpu_ref` 排空旧回调与绑定异步任务，不影响同槽位其他策略。
- **统一 Scope 作用域过滤**：按条目维度可选按 `netns_inum` 或 `cgroup v2 ID` 过滤，未命中作用域的条目会被自动跳过。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
/* Scope 过滤标志（0 = 全局不过滤） */
#define AEGEAN_SCOPE_F_NETNS   0x01U   /* 匹配目标 net->ns.inum */
#define AEGEAN_SCOPE_F_CGROUP  0x02U   /* 匹配目标 cgroup v2 ID */

struct aegean_scope {
    u32 flags;        /* AEGEAN_SCOPE_F_* 位掩码 */
    u32 netns_inum;   /* 设 AEGEAN_SCOPE_F_NETNS 时须非 0 */
    u64 cgroup_id;    /* 设 AEGEAN_SCOPE_F_CGROUP 时须非 0 */
};

u32 aegean_current_netns_inum(void);
u64 aegean_current_cgroup_id(void);

/* 注册标志 */
#define AEGEAN_HOOK_F_REPLACE  0x00U   /* 默认：同 entry_name 原子热替换 */
#define AEGEAN_HOOK_F_EXCL     0x01U   /* 同 entry_name 已存在则返回 -EEXIST */

#define AEGEAN_PRIO_DEFAULT    0
#define AEGEAN_SLOT_MAX_CHAIN  16
```

`struct aegean_hook_desc` 新增编排字段（全零初始化即完全兼容旧单策略行为）：

- **`entry_name`**：槽位内策略标识（最大 63 字节）。为 `NULL` 时默认等于 `slot_name`。
- **`priority`**：`s32` 优先级，**数值越小越先执行**；优先级相同时按注册先后顺序执行。
- **`flags`**：`AEGEAN_HOOK_F_REPLACE`（默认）或 `AEGEAN_HOOK_F_EXCL`。
- **`scope`**：条目级作用域过滤条件。

### 链式短路语义
- **`dgram` 链**：返回 `AEGEAN_DGRAM_PASS` 时继续执行下一优先级策略；返回 `AEGEAN_DGRAM_REPLY` 或 `AEGEAN_DGRAM_DROP` 时**立即短路**并执行裁决；全部透传才送达用户态。`on_tx` 通知链上全部匹配作用域的观测者。
- **`stream` 链**：返回 `AEGEAN_STREAM_PASSTHROUGH` 时继续执行下一优先级策略；返回 `CONSUME_REPLY`、`CONSUME_SILENT` 或 `NEED_MORE` 时**立即短路**（保证拆包边界不被低优先级策略误解析）；全部透传才唤醒用户态。`on_tx` 通知链上全部匹配作用域的观测者。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 接口 | 执行上下文 | 是否允许睡眠 | 并发安全 |
| :--- | :--- | :---: | :--- |
| **`aegean_hook_register()`** | **仅进程上下文**（持 `slot_mutex`、可能 `synchronize_rcu` / 排空） | **会睡眠** | 机制层串行安全 |
| **`aegean_hook_unregister()`** | **仅进程上下文**（持 `slot_mutex`、`synchronize_rcu`、等待 `percpu_ref` 与绑定 timer/wq 排空） | **会睡眠** | 机制层串行安全 |
| **`aegean_current_netns_inum()` / `aegean_current_cgroup_id()`** | 进程上下文或 RCU 读侧（内部自包 `rcu_read_lock`） | **不睡眠** | 线程安全 |
| **热路径链遍历** | 由各后端决定（`rcu_read_lock` 无锁读取不可变数组） | **严禁睡眠** | 无锁多核并发 |

---

## 4. 内存所有权、生命周期与热替换

- **句柄所有权**：每次成功调用 `aegean_hook_register()` 都会返回一个独立 `struct aegean_handle *`，**无论是否发生热替换，每个返回句柄都必须且仅能调用一次 `aegean_hook_unregister()`**。
- **同槽位部分卸载**：注销链中的某一个条目仅移除该条目并排空其自身在途回调与绑定 timer/work；只要链中仍有剩余条目（`chain > 0`），底层内核钩子保持挂载不中断；直到最后一个条目注销后，后端才执行 `detach`。
- **热替换标准步骤**：
  1. 用相同 `slot_name` + 相同 `entry_name`（可更新 `on_rx`/`on_tx`/`priv`/`priority`/`scope`）调用 `new_h = aegean_hook_register(&new_desc)`；
  2. `aegean_hook_register()` 返回时，旧回调已不可见且所有在途旧回调与绑定 timer/work 均已排空；
  3. 调用 `aegean_hook_unregister(old_h)` 释放旧句柄（不会影响 `new_h`）。

---

## 5. 硬限制、错误码与常见反模式

- **单槽位链长上限**：`AEGEAN_SLOT_MAX_CHAIN = 16`，超出返回 `-ENOSPC`。
- **名称长度上限**：`slot_name` 与 `entry_name` 均须非空且 `< 64` 字节，超长返回 `-ENAMETOOLONG`。
- **常见错误码（`PTR_ERR`）**：
  - `-EINVAL`：非法参数、未知 `flags`、`scope.flags` 置位但对应 `netns_inum`/`cgroup_id` 为 `0`；
  - `-EOPNOTSUPP`：未注册的 `hook_type`；
  - `-EEXIST`：同 `slot_name` 目标（`type`/`port`）不匹配，或带 `AEGEAN_HOOK_F_EXCL` 时 `entry_name` 已存在；
  - `-ENOSPC`：槽位链长已达 16；
  - `-ENOMEM`：内核内存不足。

### 常见反模式

```c
/* ❌ BAD: 想在同一槽位挂两个策略，但两者都没填 entry_name，导致第二个把第一个热替换掉 */
h1 = aegean_hook_register(&desc1); /* entry_name=NULL -> 默认等于 slot_name */
h2 = aegean_hook_register(&desc2); /* 覆盖了 h1！ */

/* ✅ GOOD: 显式设置不同的 entry_name 和 priority */
desc1.entry_name = "acl";   desc1.priority = 10;
desc2.entry_name = "cache"; desc2.priority = 20;
h1 = aegean_hook_register(&desc1);
h2 = aegean_hook_register(&desc2);
```

- **❌ 热替换后忘记 `aegean_hook_unregister(old_h)`**：会泄漏旧句柄与槽位引用计数，导致 `aegean.ko` 无法干净卸载。

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status`（`make status`）中的 `[Slots]` 段：
  - 每个槽位展示 `type`、目标（如 `port=`）、`chain=<条目数>`、`calls`、`swaps`；
  - 槽位下方逐行展示每个条目：`-> entry=<name> prio=<prio> scope=<flags> [netns=...] [cgrp=...]`。
- `dmesg | grep "aegean:"` 会打印 `registered slot`、`appended entry`、`hot-replaced slot`、`removed entry`、`unregistered slot`。

---

## 7. 最小代码骨架

完整测试参考见 `tests/selftest.c`（`test_phase0=1` 路径）。

```c
struct aegean_hook_desc high = {
    .slot_name  = "svc_udp",
    .entry_name = "high_acl",
    .priority   = 10,
    .flags      = AEGEAN_HOOK_F_EXCL,
    .scope = {
        .flags      = AEGEAN_SCOPE_F_NETNS,
        .netns_inum = aegean_current_netns_inum(),
    },
    .type  = AEGEAN_HOOK_SOCK_DGRAM,
    .dgram = { .port = 11211, .on_rx = acl_rx },
};
struct aegean_hook_desc low = {
    .slot_name  = "svc_udp",
    .entry_name = "low_cache",
    .priority   = 20,
    .type  = AEGEAN_HOOK_SOCK_DGRAM,
    .dgram = { .port = 11211, .on_rx = cache_rx },
};

h_high = aegean_hook_register(&high);
h_low  = aegean_hook_register(&low);
/* 退出时分别注销（顺序不限） */
aegean_hook_unregister(h_high);
aegean_hook_unregister(h_low);
```
