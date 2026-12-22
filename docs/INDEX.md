# Aegean 机制层使用总索引（Offload 开发者与 Agent 入口）

`aegean.ko` 是面向 **stock Linux 内核（0 行内核修改、0 eBPF 依赖）** 的业务中立机制层。本索引供编写 kernel offloading 插件（`ext_*.ko`）的开发者和 Agent 快速选型，**无需阅读 `aegean/core/` 源码**即可直接接入。

---

## 1. 当前已就绪模块路由表

| 需求场景 | 对标 eBPF 能力 | Aegean 模块 | 公开头文件 | 契约文档 | 参考代码 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 同槽位多策略优先级链、按条目原子热替换、`netns`/`cgroup` 作用域过滤 | `mprog` / `TCX` 链式挂载、`EXT`/`freplace`、作用域过滤 | **`slot`** (`aegean_hook_*` + `aegean_scope`) | `include/aegean.h` | [modules/slot.md](modules/slot.md) | `tests/selftest.c` |
| 托管高精度定时器（softirq / 可睡眠）与后台可睡眠工作队列，卸载自动排空 | `bpf_timer`、`bpf_wq`（且解除不可睡眠/不可发包限制） | **`async`** (`aegean_timer_*` + `aegean_work_*`) | `include/aegean.h` | [modules/async.md](modules/async.md) | `tests/selftest.c` |
| UDP 收包快速拦截、原地回包、丢包、`1-to-N` 多包扇出、发送观测 | `XDP` (L4 UDP 替代)、`SK_SKB` (UDP)、`SOCKET_FILTER` | **`dgram`** (`AEGEAN_HOOK_SOCK_DGRAM`) | `include/aegean.h` | [modules/dgram.md](modules/dgram.md) | `tests/selftest.c` |
| TCP 字节流无损 Peek、拆包等待、内核快速消费/回包、Pipelining 保序透传、不断流热升级 | `SK_SKB` (TCP)、`SK_MSG` | **`stream`** (`AEGEAN_HOOK_SOCK_STREAM`) | `include/aegean.h` | [modules/stream.md](modules/stream.md) | `tests/selftest.c` |
| 插件热替换/重载期间保留热缓存、跨插件实例共享内核态状态区 | `BPF_MAP_TYPE_ARRAY` / `HASH` / `LRU_*`（内核态状态持久化） | **`mem`** (`aegean_mem_*`) | `include/aegean.h` | [modules/mem.md](modules/mem.md) | `tests/selftest.c` |

> 机器可读清单见 [manifest.yaml](manifest.yaml)。

---

## 2. 通用槽位生命周期与热替换规则（`aegean_hook_*`）

所有 Hook 模块共享同一套槽位（slot）注册、多策略链与热替换机制（完整契约见 [modules/slot.md](modules/slot.md)）：

- **首次注册**：调用 `aegean_hook_register(&desc)`，返回 `struct aegean_handle *`。**失败返回 `ERR_PTR(-errno)`**，必须用 `IS_ERR(h)` / `PTR_ERR(h)` 判断（注意：与 `aegean_mem_acquire()` 返回 `NULL` 不同）。
- **多策略共存**：在相同 `slot_name` 下传入**不同的 `entry_name`** 与 `priority`（数值越小越先执行，最多 16 个），即可按优先级链式协作。
- **原子在线热替换**：使用**相同的 `slot_name` + 相同的 `entry_name`（默认等于 `slot_name`）** 且匹配 `type`/`port` 再次调用 `aegean_hook_register(&new_desc)`，机制层会通过 RCU 原子切换到新回调并排空旧回调与绑定 timer/work；切换完成后须对旧句柄调用 `aegean_hook_unregister(old_h)`。
- **安全卸载顺序（强烈建议）**：
  1. `aegean_hook_unregister(h)`（阻塞直至所有在途回调与绑定 timer/work 排空，可安全传入 `NULL`/`ERR_PTR`）；
  2. `aegean_timer_destroy()` / `aegean_work_destroy()`（释放异步句柄，在 unregister 前后调用均可）；
  3. 释放插件私有资源（`priv` 等）；
  4. `aegean_mem_put(state)`（保留热状态供下次加载复用；仅当明确要清空状态时再调用 `aegean_mem_destroy(name)`）。

---

## 3. 插件编译、加载与观测速查

### 3.1 外部插件 `Kbuild` 模板

```makefile
obj-m := my_offload.o
ccflags-y := -I$(AEGEAN_DIR)/include -Wall -Wextra
```

编译命令（必须通过 `KBUILD_EXTRA_SYMBOLS` 引入 `aegean.ko` 导出的符号）：

```bash
# 1. 先构建 aegean.ko
make -C /path/to/aegean core

# 2. 编译外部 offload 插件
make -C /lib/modules/$(uname -r)/build \
     M=$(PWD) \
     AEGEAN_DIR=/path/to/aegean \
     KBUILD_EXTRA_SYMBOLS=/path/to/aegean/build/core/Module.symvers \
     modules
```

### 3.2 加载、状态观测与自测

```bash
# 加载 aegean.ko（需 root）
make -C /path/to/aegean load

# 加载你的插件
sudo insmod my_offload.ko

# 查看所有槽位、优先级链、dgram/stream 统计、异步托管与持久内存区
make -C /path/to/aegean status
# 等价于：sudo cat /sys/kernel/debug/aegean/status

# 查看内核日志
dmesg | grep -E "aegean:|my_offload:"

# 卸载顺序：先卸业务插件，再卸 aegean.ko
sudo rmmod my_offload
make -C /path/to/aegean unload

# 运行机制层回归自测
make -C /path/to/aegean selftest
```

---

## 4. 明确不支持的边界（避免误用）

- **不支持修改内核源码或使用任何 eBPF 接口**（如 `ndo_bpf` 驱动 pre-`skb` XDP、`bpf_map`、`sched_ext`、官方全量 `security_add_hooks` LSM 等）。
- **当前版本尚未实现的模块**：跨态 `mmap` 共享内存与 `ringbuf` / `slab` / `obj_storage`、`/dev/aegean_ctl`、L2/L3 通用报文钩子（`net_pkt`）、通用 `trace`/`ftrace`/`kprobe`、容器 `cgroup`/`fsnotify`、`uring_cmd`、`page_fault` 尚未合入本仓库，开发前请以本索引与 `include/aegean.h` 为准。
