# Aegean 机制层使用总索引（ABI v1 · Offload 开发者与 Agent 入口）

`aegean` 是面向 **stock Linux 内核（0 行内核修改、0 eBPF 依赖）** 的模块化业务中立机制层（冻结 **ABI v1**）。采用 **1 个核心底座 `aegean.ko` + 3 个可按需加载的域模块（`aegean_net.ko` / `aegean_trace.ko` / `aegean_sec.ko`）**，所有导出符号统一合并于 `build/core/Module.symvers`。

开发者与 Agent 只需按子域查阅对应头文件、`docs/modules/<module>.md` 与 `examples/<module>/`，**无需阅读 `aegean/core/` 实现源码**。

---

## 1. 模块与头文件路由表（ABI v1）

| 所属内核模块 | 模块 | 对标 eBPF 能力 | 子域头文件（或 `aegean.h`） | 契约文档 | 最小示例 | 独立域自测 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`aegean.ko`** *(必选底座)* | **`slot`** | `mprog`/`TCX`、`EXT`/`freplace`、`netns`/`cgroup` scope | `aegean/core.h`, `aegean/abi.h` | [modules/slot.md](modules/slot.md) | `examples/core_async/ex_async.c` | `tests/test_core.py` |
| **`aegean.ko`** | **`async`** | `bpf_timer`（含可睡眠超集）、`bpf_wq` | `aegean/core.h` | [modules/async.md](modules/async.md) | `examples/core_async/ex_async.c` | `tests/test_core.py` |
| **`aegean.ko`** | **`mem`** | `ARENA`、`ARRAY`/`HASH`/`LRU_*`（支持 `mmap`） | `aegean/state.h`, `aegean_uapi.h` | [modules/mem.md](modules/mem.md) | `examples/core_async/ex_async.c` | `tests/test_core.py` |
| **`aegean.ko`** | **`slab`** | 软中断安全 per-CPU 有界动态对象池 | `aegean/state.h` | [modules/slab.md](modules/slab.md) | `examples/state_ringbuf/ex_ringbuf.c` | `tests/test_core.py` |
| **`aegean.ko`** | **`ringbuf`** | `RINGBUF`、`PERF_EVENT_ARRAY`、`USER_RINGBUF` | `aegean/state.h`, `aegean_uapi.h` | [modules/ringbuf.md](modules/ringbuf.md) | `examples/state_ringbuf/ex_ringbuf.c` | `tests/test_core.py` |
| **`aegean.ko`** | **`obj_storage`** | `TASK`/`SK`/`INODE`/`CGRP_STORAGE`、`STACK_TRACE` | `aegean/state.h` | [modules/obj_storage.md](modules/obj_storage.md) | `examples/state_ringbuf/ex_ringbuf.c` | `tests/test_core.py` |
| **`aegean.ko`** | **`ctl` & `iter`** | `bpf_link` FD、`SYSCALL`、`bpf_iter`、`bpftool` | `aegean/core.h`, `aegean_uapi.h` | [modules/ctl.md](modules/ctl.md) | `examples/state_ringbuf/ex_ringbuf.c` | `tests/test_core.py` |
| **`aegean_net.ko`** *(按需)* | **`dgram`** | `XDP` (L4 UDP 替代)、`SK_SKB` (UDP)、多 `netns` | `aegean/core.h`, `aegean/net.h` | [modules/dgram.md](modules/dgram.md) | `examples/net_dgram/ex_dgram.c` | `tests/test_net.py` |
| **`aegean_net.ko`** | **`stream`** | `SK_SKB` (TCP)、`SK_MSG`、`SOCKMAP`/`SOCKHASH` | `aegean/core.h`, `aegean/net.h` | [modules/stream.md](modules/stream.md) | `examples/net_stream/ex_stream.c` | `tests/test_net.py` |
| **`aegean_net.ko`** | **`sock_ext`** | `SOCK_OPS`、`SOCKET_FILTER`、`SK_REUSEPORT` | `aegean/core.h`, `aegean/net.h` | [modules/sock_ext.md](modules/sock_ext.md) | `tests/test_net.c` | `tests/test_net.py` |
| **`aegean_net.ko`** | **`net_pkt`** | `SCHED_CLS`/`ACT`、`NETFILTER`、`LWT_*`、`FLOW_DISSECTOR`、`DEVMAP`/`CPUMAP` | `aegean/core.h`, `aegean/net.h` | [modules/net_pkt.md](modules/net_pkt.md) | `tests/test_net.c` | `tests/test_net.py` |
| **`aegean_trace.ko`** *(按需)* | **`trace`** | `TRACEPOINT`、`RAW_TRACEPOINT(_WRITABLE)`、`TRACING(_MULTI)`、`KPROBE`、`PERF_EVENT`、`UPROBE` | `aegean/core.h`, `aegean/trace.h`, `tools/aegean_utrace.h` | [modules/trace.md](modules/trace.md) | `examples/trace_perf/ex_trace.c` | `tests/test_trace.py` |
| **`aegean_trace.ko`** | **`fmod_ret`** | `fmod_ret`（突破白名单限制）+ 安全版 `klp` | `aegean/core.h`, `aegean/trace.h` | [modules/fmod_ret.md](modules/fmod_ret.md) | `tests/test_trace.c` | `tests/test_trace.py` |
| **`aegean_sec.ko`** *(按需)* | **`container_sec`** | `CGROUP_SKB`/`SOCK`/`SOCK_ADDR`/`SOCKOPT`/`DEVICE`/`SYSCTL`、Track-1 `LSM` | `aegean/core.h`, `aegean/sec.h` | [modules/container_sec.md](modules/container_sec.md) | `examples/sec_cgroup/ex_sec.c` | `tests/test_sec.py` |

> 机器可读清单见 [manifest.yaml](manifest.yaml)；兼容聚合头文件为 `include/aegean.h`。

---

## 2. 编译、按需加载与独立域测试速查

```bash
# 全量编译（4 个核心/域模块 + 4 个域测试模块 + 6 个最小示例）
make -C /path/to/aegean all

# 全量加载（aegean.ko + aegean_net.ko + aegean_trace.ko + aegean_sec.ko）
make -C /path/to/aegean load

# 也可以按需最小加载，例如仅加载底座 + 追踪域：
sudo insmod /path/to/aegean/build/core/aegean.ko
sudo insmod /path/to/aegean/build/core/aegean_trace.ko

# 运行全部 4 套独立域测试，或单独跑某一域测试
make -C /path/to/aegean selftest
sudo python3 /path/to/aegean/tests/test_net.py

# 查看运行状态 / 卸载全部模块
sudo python3 /path/to/aegean/tools/aegeanctl.py status -v
make -C /path/to/aegean unload
```

---

## 3. 稳定 ABI 与模块引用安全说明

- **ABI 冻结（`AEGEAN_ABI_VERSION = 1`）**：`include/aegean/abi.h` 固定全部 `enum aegean_hook_type`（1..17，预留 18..31）及公共标志位；外部插件继续 `#include "aegean.h"` 保持 100% 源码与符号兼容。
- **域模块防误卸载**：槽位注册时 `aegean.ko` 自动对后端所属域模块执行 `try_module_get(ops->owner)`，所有活跃槽位注销前内核拒绝 `rmmod aegean_{net,trace,sec}`（`-EBUSY`）。
- **明确不支持项**：详见 `aegean/AGENTS.md`（严禁改内核、严禁任何 eBPF 接口）；待推进的 Phase 5 规划见 `aegean/todo.md`。
