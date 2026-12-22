# 模块契约：`trace`（全谱系追踪与剖析：Tracepoint / Ftrace / Kprobe / Perf / Uprobe）

## 1. 能力范围与拦截点

`trace` 提供零改内核、零 eBPF 依赖的全谱系内核与用户态插桩和性能剖析能力（均支持多策略 RCU 优先级链、原子热替换与按进程 `scope` 过滤）：

- **`AEGEAN_HOOK_TRACEPOINT`**（对标 `TRACEPOINT` / `RAW_TRACEPOINT` / `RAW_TRACEPOINT_WRITABLE`）：按名称动态解析并挂载内核任意静态 tracepoint（`for_each_kernel_tracepoint` + `tracepoint_probe_register`），直接传递原始寄存器参数指针，无格式化拷贝税。
- **`AEGEAN_HOOK_FTRACE`**（对标 `TRACING` `fentry` 与 `TRACING_MULTI`）：基于 `register_ftrace_function` + `ftrace_set_filter`，支持单函数名（`"vfs_read"`）、通配符（`"vfs_*"`）以及逗号分隔的多函数列表（`"vfs_read,vfs_write"`）。
- **`AEGEAN_HOOK_KPROBE`**（对标 `KPROBE` / `KRETPROBE`）：支持任意内核符号入口/偏移插桩（`on_entry`）与函数返回插桩（`on_ret`，带 `retval`）。
- **`AEGEAN_HOOK_PERF`**（对标 `PERF_EVENT`）：基于 `perf_event_create_kernel_counter` 在指定 CPU 或全在线 CPU（`cpu = -1`）建立软件/硬件 PMU 采样，在溢出回调中可直接调用 `aegean_rb_submit()` 零拷贝流式输出给用户态。
- **`AEGEAN_HOOK_UPROBE`**（对标 `UPROBE` / `URETPROBE`）+ **`tools/aegean_utrace.h`**：内核侧通过 `uprobe_register()` 挂载任意未修改 ELF 文件偏移的入口与返回；对自研用户态程序，还可引入 `tools/aegean_utrace.h` 直接向 `mmap` 的 `aegean_ringbuf`（`U2K`）零陷入发射纳秒级追踪事件。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`（用户态零拷贝跳板：`#include "aegean_utrace.h"`）

```c
/* 1. Tracepoint（前 5 个原始寄存器参数，不读栈槽） */
struct aegean_tp_ctx {
    const char *tp_name;
    unsigned long args[5];
    u32 cpu, pid;
};

/* 2. Ftrace fentry / multi-function */
struct aegean_ftrace_ctx {
    unsigned long ip, parent_ip;
    struct pt_regs *regs;
    unsigned long args[6];
    u32 cpu, pid;
};

/* 3. Kprobe / Kretprobe */
struct aegean_kprobe_ctx {
    unsigned long ip;
    struct pt_regs *regs;
    unsigned long args[6]; /* is_ret == false 时有效 */
    long retval;           /* is_ret == true  时有效 */
    bool is_ret;
    u32 cpu, pid;
};

/* 4. Perf Event PMU / SW 采样 */
struct aegean_perf_ctx {
    struct pt_regs *regs;
    u64 ip, sample_period;
    u32 cpu, pid, tgid;
};

/* 5. Uprobe / Uretprobe */
struct aegean_uprobe_ctx {
    struct pt_regs *regs;
    unsigned long ip, offset;
    long retval;           /* is_ret == true 时有效 */
    bool is_ret;
    u32 pid, tgid;
};
```

- `desc.kprobe.on_ret != NULL` 时自动启用 `kretprobe` 模式（要求 `offset == 0`）；仅设 `on_entry` 时使用 `kprobe`（支持非零 `offset`）。
- `desc.uprobe.offset` 为目标函数在 ELF 文件中的**文件偏移**（非运行时虚拟地址，可通过 `readelf -sW` 与 `PT_LOAD` 换算）。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 回调 | 执行上下文 | 是否允许睡眠 | 允许使用的同步与辅助 |
| :--- | :--- | :---: | :--- |
| **`TRACEPOINT` / `FTRACE` / `KPROBE`** | 任意上下文（进程 / softirq / hardirq）+ `rcu_read_lock()` | **严禁睡眠** | 仅 `atomic` / `spin_lock_irqsave` / `aegean_rb_submit` / `aegean_slab_alloc` / `aegean_obj_storage_get` |
| **`PERF` (`on_sample`)** | **NMI / hardirq** + `rcu_read_lock()` | **严禁睡眠** | 优先无锁 `atomic` / per-CPU / `aegean_rb_submit`（硬件 PMU 可能跑在 NMI） |
| **`UPROBE` (`on_entry`/`on_ret`)** | 进程陷阱上下文 + `rcu_read_lock()` | **严禁睡眠** | 仅 `GFP_ATOMIC` / `spin_lock_bh` / `aegean_rb_submit` |

- **重要提醒**：`AEGEAN_HOOK_FTRACE` 回调已由内核 `FTRACE_OPS_FL_RECURSION` 自动做重入保护，**禁止**在插件回调里再次调用 `ftrace_test_recursion_trylock()`，否则会误判重入！

---

## 4. 内存所有权与生命周期

- 所有 `ctx` 及 `ctx->regs` 仅在当次回调期间有效，禁止缓存指针。
- `UPROBE` 挂载期间由机制层持有目标文件的 `struct path` 引用，卸载时自动执行 `uprobe_unregister_nosync()` + `uprobe_unregister_sync()` + `path_put()`，确保所有已进入断点的线程安全退出。
- `PERF` 卸载时自动停用并释放全部 per-CPU `struct perf_event *`。

---

## 5. 硬限制、错误码与常见反模式

- 符号名/过滤器/路径长度上限：`127` 字节（超长返回 `-ENAMETOOLONG`）。
- 常见错误码（`PTR_ERR`）：`-ENOENT`（tracepoint/符号/文件不存在）、`-EINVAL`（空参数、`kretprobe` 设了非零 `offset`、目标非普通文件或 `sample_period == 0`）、`-ENOMEM`。
- **常见反模式**：
  - **❌ 在 `PERF`（NMI）或 `FTRACE` 回调中调用 `printk`/`pr_info` 或 `mutex_lock`**：在 NMI/ftrace 内打印极易引起递归死锁或系统卡死，应通过 `aegean_rb_submit()` 经零拷贝 `ringbuf` 输出到用户态。
  - **❌ 往 `uprobe.offset` 传 ELF 符号虚拟地址而非文件偏移**：非 PIE/PIE 程序的段基址不同，必须按 `vaddr - p_vaddr + p_offset` 转为文件偏移。

---

## 6. 观测与调试

- `/sys/kernel/debug/aegean/status` 展示 `[Tracepoint Backend]`、`[Ftrace Backend]`、`[Kprobe Backend]`、`[Perf Event Backend]`、`[Uprobe Backend]` 的实时命中/采样计数。

---

## 7. 最小代码骨架

完整测试参考见 `tests/selftest.c`（`test_phase3=1`）与 `tests/selftest.py` 阶段 10。

```c
struct aegean_hook_desc d_ft = {
    .slot_name = "trace_vfs",
    .type      = AEGEAN_HOOK_FTRACE,
    .ftrace    = { .filter = "vfs_read,vfs_write", .on_entry = my_ft_cb },
};
h_ft = aegean_hook_register(&d_ft);

struct aegean_hook_desc d_perf = {
    .slot_name = "cpu_profiler",
    .type      = AEGEAN_HOOK_PERF,
    .perf = {
        .attr_type     = PERF_TYPE_SOFTWARE,
        .config        = PERF_COUNT_SW_CPU_CLOCK,
        .sample_period = 1000000ULL, /* 1ms */
        .cpu           = -1,         /* all online CPUs */
        .on_sample     = my_perf_to_ringbuf_cb,
    },
};
h_perf = aegean_hook_register(&d_perf);
```
