# Aegean 机制层使用总索引（Offload 开发者与 Agent 入口）

`aegean.ko` 是面向 **stock Linux 内核（0 行内核修改、0 eBPF 依赖）** 的业务中立机制层。本索引供编写 kernel offloading 插件（`ext_*.ko`）的开发者和 Agent 快速选型，**无需阅读 `aegean/core/` 源码**即可直接接入。

---

## 1. 当前已就绪模块路由表

| 需求场景 | 对标 eBPF 能力 | Aegean 模块 | 公开头文件 | 契约文档 | 参考代码 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| UDP 收包快速拦截、原地回包、丢包、`1-to-N` 多包扇出、发送观测 | `XDP` (L4 UDP 替代)、`SK_SKB` (UDP)、`SOCKET_FILTER` | **`dgram`** (`AEGEAN_HOOK_SOCK_DGRAM`) | `include/aegean.h` | [modules/dgram.md](modules/dgram.md) | `tests/selftest.c` |
| TCP 字节流无损 Peek、拆包等待、内核快速消费/回包、Pipelining 保序透传、不断流热升级 | `SK_SKB` (TCP)、`SK_MSG` | **`stream`** (`AEGEAN_HOOK_SOCK_STREAM`) | `include/aegean.h` | [modules/stream.md](modules/stream.md) | `tests/selftest.c` |
| 插件热替换/重载期间保留热缓存、跨插件实例共享内核态状态区 | `BPF_MAP_TYPE_ARRAY` / `HASH` / `LRU_*`（内核态状态持久化） | **`mem`** (`aegean_mem_*`) | `include/aegean.h` | [modules/mem.md](modules/mem.md) | `tests/selftest.c` |

> 机器可读清单见 [manifest.yaml](manifest.yaml)。

---

## 2. 通用槽位生命周期与热替换规则（`aegean_hook_*`）

所有 Hook 模块共享同一套槽位（slot）注册与热替换机制：

- **首次注册**：调用 `aegean_hook_register(&desc)`，返回 `struct aegean_handle *`。**失败返回 `ERR_PTR(-errno)`**，必须用 `IS_ERR(h)` / `PTR_ERR(h)` 判断（注意：与 `aegean_mem_acquire()` 返回 `NULL` 不同）。
- **原子在线热替换**：使用**相同的 `slot_name` 且匹配的 `type` 与 `port`** 再次调用 `aegean_hook_register(&new_desc)`，机制层会通过 RCU 原子切换到新回调并等待旧回调的 `percpu_ref` 排空，**不中断已建连流量**；切换完成后须对旧句柄调用 `aegean_hook_unregister(old_h)` 释放旧句柄资源。
- **安全卸载顺序（强烈建议）**：
  1. `aegean_hook_unregister(h)`（阻塞直至所有在途回调退出，可安全传入 `NULL` 或 `ERR_PTR`）；
  2. 释放插件私有资源（`priv` 等）；
  3. `aegean_mem_put(state)`（仅递减引用计数，保留热状态供下次加载复用；仅当明确要清空状态时再调用 `aegean_mem_destroy(name)`）。
- **上下文约束**：`aegean_hook_register()` 与 `aegean_hook_unregister()` 内部持有互斥锁并调用 `synchronize_rcu()`，**只能在可睡眠的进程上下文调用**（如 `module_init` / `module_exit`）。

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

# 查看所有槽位调用计数、热替换次数、dgram/stream 统计与持久内存区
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
- **当前版本尚未实现的模块**：L2/L3 通用报文钩子（`net_pkt`）、跨态 `mmap` 共享内存与 `ringbuf`、通用 `trace`/`ftrace`/`kprobe`、容器 `cgroup`/`fsnotify`、`uring_cmd`、`page_fault` 尚未合入本仓库，开发前请以本索引与 `include/aegean.h` 为准。
