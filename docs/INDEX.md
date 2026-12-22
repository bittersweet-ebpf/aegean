# Aegean 机制层使用总索引（Offload 开发者与 Agent 入口）

`aegean.ko` 是面向 **stock Linux 内核（0 行内核修改、0 eBPF 依赖）** 的业务中立机制层。本索引供编写 kernel offloading 插件（`ext_*.ko`）的开发者和 Agent 快速选型，**无需阅读 `aegean/core/` 源码**即可直接接入。

---

## 1. 当前已就绪模块路由表

| 需求场景 | 对标 eBPF 能力 | Aegean 模块 | 公开头文件 | 契约文档 | 参考代码 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 同槽位多策略优先级链、按条目原子热替换、`netns`/`cgroup` 作用域过滤 | `mprog` / `TCX`、`EXT`/`freplace`、作用域过滤 | **`slot`** (`aegean_hook_*` + `aegean_scope`) | `include/aegean.h` | [modules/slot.md](modules/slot.md) | `tests/selftest.c` |
| 托管高精度定时器（softirq / 可睡眠）与后台可睡眠工作队列，卸载自动排空 | `bpf_timer`（突破不可睡眠限制）、`bpf_wq` | **`async`** (`aegean_timer_*` + `aegean_work_*`) | `include/aegean.h` | [modules/async.md](modules/async.md) | `tests/selftest.c` |
| 持久化热状态区 + 跨态零拷贝 `mmap` 共享地址空间 | `BPF_MAP_TYPE_ARENA` / `ARRAY` / `HASH` / `LRU_*` | **`mem`** (`aegean_mem_*` + `OPEN_MEM`) | `include/aegean.h`, `aegean_uapi.h` | [modules/mem.md](modules/mem.md) | `tests/selftest.c` |
| 软中断安全 per-CPU 有界动态对象池 | 内核态动态对象池 | **`slab`** (`aegean_slab_*`) | `include/aegean.h` | [modules/slab.md](modules/slab.md) | `tests/selftest.c` |
| 双向无锁零拷贝跨态环形事件流 + `poll`/`epoll` 唤醒 | `RINGBUF`、`PERF_EVENT_ARRAY`、`USER_RINGBUF` | **`ringbuf`** (`aegean_rb_*` + `OPEN_RINGBUF`) | `include/aegean.h`, `aegean_uapi.h` | [modules/ringbuf.md](modules/ringbuf.md) | `tests/selftest.c`, `selftest.py` |
| 按内核对象自动清理的本地存储（Task/Sock/Inode/Cgroup）+ 内核/用户栈回溯 | `TASK`/`SK`/`INODE`/`CGRP_STORAGE`、`STACK_TRACE` | **`obj_storage`** (`aegean_obj_storage_*` + `stack_trace`) | `include/aegean.h` | [modules/obj_storage.md](modules/obj_storage.md) | `tests/selftest.c` |
| `/dev/aegean_ctl` 控制面、FD 自动摘钩、同步控制调用、`/proc` 对象迭代器与 CLI | `bpf_link` FD、`SYSCALL`、`bpf_iter`、`bpftool` | **`ctl` & `iter`** (`aegean_ctl_*` + `aegean_iter_*` + `aegeanctl.py`) | `include/aegean.h`, `aegean_uapi.h` | [modules/ctl.md](modules/ctl.md) | `tools/aegeanctl.py`, `tests/selftest.c` |
| UDP 收包快速拦截、原地回包、丢包、`1-to-N` 多包扇出、多 `netns` 支持 | `XDP` (L4 UDP 替代)、`SK_SKB` (UDP) | **`dgram`** (`AEGEAN_HOOK_SOCK_DGRAM`) | `include/aegean.h` | [modules/dgram.md](modules/dgram.md) | `tests/selftest.c` |
| TCP 字节流无损 Peek、跨连接转发/镜像、内核主动建连、`on_close`、Pipelining 保序 | `SK_SKB` (TCP)、`SK_MSG`、`SOCKMAP`/`SOCKHASH` | **`stream`** (`AEGEAN_HOOK_SOCK_STREAM`) | `include/aegean.h` | [modules/stream.md](modules/stream.md) | `tests/selftest.c` |
| TCP 状态事件调优、入站报文过滤、UDP `SO_REUSEPORT` 自定义选流 | `SOCK_OPS`、`SOCKET_FILTER`、`SK_REUSEPORT`/`REUSEPORT_SOCKARRAY` | **`sock_ext`** (`SOCK_OPS` / `SOCK_FILTER` / `REUSEPORT`) | `include/aegean.h` | [modules/sock_ext.md](modules/sock_ext.md) | `tests/selftest.c` |
| L2/L3 报文改包/校验和/克隆扇出、`DEVMAP`/`CPUMAP` 转发、流解析、轻量级隧道与 L2 `rx_handler` | `SCHED_CLS`/`ACT`、`NETFILTER`、`LWT_*`、`FLOW_DISSECTOR`、`DEVMAP`/`CPUMAP` | **`net_pkt`** (`PKT` / `LWT` / `RX_HANDLER`) | `include/aegean.h` | [modules/net_pkt.md](modules/net_pkt.md) | `tests/selftest.c` |
| 通用静态 tracepoint、单/多函数 ftrace、kprobe/kretprobe、PMU 性能剖析、uprobe/uretprobe 与零拷贝用户态跳板 | `TRACEPOINT`、`RAW_TRACEPOINT(_WRITABLE)`、`TRACING(_MULTI)`、`KPROBE`、`PERF_EVENT`、`UPROBE` | **`trace`** (`TRACEPOINT` / `FTRACE` / `KPROBE` / `PERF` / `UPROBE`) | `include/aegean.h`, `tools/aegean_utrace.h` | [modules/trace.md](modules/trace.md) | `tests/selftest.c` |
| 高风险隔离函数短路与返回值覆盖（可动态热卸载）+ 安全校验版内核活补丁封装 | `fmod_ret`（突破白名单限制） | **`fmod_ret` & `klp`** (`AEGEAN_HOOK_FMOD_RET` + `aegean_klp_enable`) | `include/aegean.h` | [modules/fmod_ret.md](modules/fmod_ret.md) | `tests/selftest.c` |
| 容器 `cgroup v2` 网络/连接地址改写/`setsockopt` 拦截、设备/sysctl/文件同步 `-EPERM` 阻断与 Audit 审计 | `CGROUP_SKB`、`CGROUP_SOCK`、`CGROUP_SOCK_ADDR`、`CGROUP_SOCKOPT`、`CGROUP_DEVICE`、`CGROUP_SYSCTL`、Track-1 `LSM` | **`container_sec`** (`CGRP_SKB` / `CGRP_SOCK` / `SEC_FS` + `aegean_audit_log`) | `include/aegean.h` | [modules/container_sec.md](modules/container_sec.md) | `tests/selftest.c` |

> 机器可读清单见 [manifest.yaml](manifest.yaml)。

---

## 2. 通用生命周期与安全卸载顺序

1. **`aegean_hook_unregister(h)`**：阻塞直至所有在途回调与绑定 timer/work 排空（若进程绑定了 `AEGEAN_CTL_BIND_LINK`，进程 `kill -9` 时内核自动摘除条目，插件后续仍可安全调用 `unregister`）；
2. **`aegean_ctl_unregister()` / `aegean_iter_unregister()`**：排空控制面调用与 `/proc` 读者；
3. **`aegean_timer_destroy()` / `aegean_work_destroy()`**：释放异步句柄；
4. **`aegean_obj_storage_destroy()` / `aegean_rb_destroy()` / `aegean_slab_destroy()`**：销毁对象存储、环形缓冲与对象池；
5. **`aegean_mem_put(state)`**：归还持久内存引用（保留热数据供重载复用；如需彻底释放再调用 `aegean_mem_destroy(name)`）。

---

## 3. 插件编译、加载与观测速查

```makefile
# 外部插件 Kbuild
obj-m := my_offload.o
ccflags-y := -I$(AEGEAN_DIR)/include -Wall -Wextra
```

```bash
# 编译 aegean.ko 与外部插件
make -C /path/to/aegean core
make -C /lib/modules/$(uname -r)/build M=$(PWD) \
     AEGEAN_DIR=/path/to/aegean \
     KBUILD_EXTRA_SYMBOLS=/path/to/aegean/build/core/Module.symvers modules

# 加载、观测与回归自测
make -C /path/to/aegean load
sudo python3 /path/to/aegean/tools/aegeanctl.py status -v
sudo python3 /path/to/aegean/tools/aegeanctl.py slots
make -C /path/to/aegean selftest
```

---

## 4. 明确不支持的边界（避免误用）

- **不支持修改内核源码或使用任何 eBPF 接口**（如 `ndo_bpf` 驱动 pre-`skb` XDP、`LWTUNNEL_ENCAP_BPF`、`bpf_map`、`sched_ext`、官方全量 `security_add_hooks` LSM 等）。
- **尚未实现的后续阶段模块**：主线子系统 `struct_ops` 与 `uring_cmd`/`page_fault` 超集（Phase 5）尚未合入本仓库，开发前请以本索引与 `include/aegean.h` 为准。
