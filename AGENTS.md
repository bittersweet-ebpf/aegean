# Aegean Agent Guidelines

本文件约束在 `aegean/` 目录内开发和维护机制层代码（`aegean.ko`、公开头文件、自测、示例与文档）的 Agent 行为。

## 1. 核心架构红线（不可违反）

在新增或修改任何机制（包括新的 Hook、状态/内存存储、跨态通信或控制面原语）时，必须严格遵守以下红线：

1. **严禁修改内核源码（Stock Kernel Only）**
   - `aegean` 面向当前宿主机未修改的 stock 内核，所有能力必须以纯外部内核模块（LKM）方式在 `aegean/` 内实现。
   - 只能调用目标内核实际公开导出的符号（以目标内核构建树的 `Module.symvers` 为准）。
   - **禁止**修改 `kernel/` 下的内核源码、打内核补丁或依赖未导出符号。如果某项能力在 stock 内核中确无公开入口且必须改内核才能实现，必须明确说明受阻原因并停止，不得私自改内核绕过。

2. **严禁使用任何 eBPF 接口与机制（Zero eBPF Dependency）**
   - `aegean` 是独立于 eBPF 的原生内核扩展机制层，**禁止**以任何形式依赖、调用或包装 eBPF 体系的内核或用户态接口，包括但不限于：
     - 驱动/网络 BPF 挂载点（如 `ndo_bpf` / XDP、`cls_bpf` / `tcx` / `netkit` 等 BPF 专用入口）；
     - `bpf()` 系统调用、`bpf_prog`、`bpf_map`、`bpf_link`、`bpf_struct_ops`、`bpf_trampoline`、BPF `kfunc` / Helper、`libbpf` 或 BPF 字节码。
   - 所有扩展机制必须建立在 Linux 原生标准子系统接口之上（例如 Netfilter、`proto`/`proto_ops`、`ftrace`/`kprobe`/`tracepoint`、`perf_event`、`fsnotify`、`vm_operations_struct`、`file_operations.uring_cmd`、已导出的子系统 `register_*` 接口等）。

3. **保持机制层业务中立**
   - `aegean/core/` 与 `aegean/include/` 只提供应用无关的通用机制原语，不得将特定应用协议（如 Memcached、HTTP、Redis 等）或具体业务 offload 逻辑写进 `aegean.ko`。

4. **热替换与安全卸载契约**
   - 所有新 Hook 与托管资源（如 timer、workqueue）必须接入统一的槽位生命周期管理，支持 RCU + `percpu_ref` 在途回调排空，保证在线热替换不丢状态、`rmmod` 不死锁且无内存/引用泄漏。

---

## 2. 文档与交付规范（Definition of Done）

`aegean` 的核心服务对象是后续编写 kernel offloading 插件的开发者与 Agent。**目标：使用者只需查阅公开头文件、`docs/` 与示例，无需阅读 `aegean/core/` 实现源码即可安全、正确地写出插件。**

每当新增一个机制模块（新 Hook、新内存/IPC 原语等）或变更公开 API / 运行时行为时，**在以下更新全部完成前，任务不算结束**：

1. **新增或更新模块契约文档：`docs/modules/<module>.md`**
   - 文档应简洁精炼（建议 150–300 行），必须包含以下 7 个固定部分：
     1. **能力范围与拦截点**：拦截路径、适用/不适用场景、作用域支持（`netns`/`cgroup`/多策略链等）。
     2. **公开 API 与字段语义**：需引入的头文件、结构体字段的字节序（主机序 vs 网络序）与单位、所有 verdict/返回值的精确行为。
     3. **执行上下文与并发约束（核心安全契约）**：明确标注回调运行的上下文（`softirq`/`hardirq`/`process`/`RCU`）、**是否允许睡眠**、允许使用的内存分配标志（`GFP_ATOMIC` vs `GFP_KERNEL`）与锁类型、多核并发/重入模型、是否允许 FPU/SIMD。
     4. **内存所有权与生命周期**：入参指针有效期、返回缓冲是否会被拷贝（能否用 per-CPU scratch）、持久化内存与私有状态的释放责任，以及热替换与 `rmmod` 的标准卸载顺序。
     5. **硬限制、错误码与常见反模式**：内部缓冲/长度上限、关键错误码含义、至少 2–3 条 `❌ 错误用法` vs `✅ 正确用法`。
     6. **观测与调试**：`debugfs` / 控制面状态字段说明与 `dmesg` 排查关键字。
     7. **最小代码骨架**：一段可直接套用的最小注册与卸载示例，并链接至 `examples/<module>/`。

2. **同步更新总索引与清单：`docs/INDEX.md`（及 `docs/manifest.yaml`）**
   - 登记新模块的适用场景、对标能力、头文件、文档路径、示例路径与支持状态，保持索引与实际代码严格一致。

3. **保持公开头文件自解释：`include/`**
   - 在 `include/aegean.h`（或对应分模块头文件）中，用清晰注释标明执行上下文、字节序、所有权与热替换行为，且与 `docs/modules/<module>.md` 保持一致。

4. **补齐最小示例与回归验证**
   - 新增模块应提供最小可编译示例（`examples/<module>/`）与对应自测（`tests/`），确保在当前内核上执行 `make all` 编译通过（零新增 `-Wall -Wextra` 告警），且现有自测无回退。
