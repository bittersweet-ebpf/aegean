# Aegean TODO

> 约束见 `aegean/AGENTS.md`：所有新增机制均须保持 **0 行内核源码修改（Stock Kernel Only）**、**0 eBPF 接口依赖**、**业务中立**，并同步补齐 `docs/modules/<module>.md`、`docs/INDEX.md`、`docs/manifest.yaml` 与实机自测。

---

## 已完成基线（Phase 0 – Phase 4）

- [x] **Phase 0**：`aegean_backend_ops` 后端注册表、同槽位 RCU 多策略优先级链 + 按条目原子热替换、统一 `aegean_scope`、托管 `aegean_timer`（softirq / sleepable）与 `aegean_work`。
- [x] **Phase 1**：`mem`（`vmalloc_user` + `mmap` 零拷贝）、`slab`（per-CPU 软中断安全对象池）、`ringbuf`（双向 K2U/U2K 零拷贝 + `epoll`）、`obj_storage`（Task/Sock/Inode/Cgroup 析构自动清理）+ `stack_trace`、`/dev/aegean_ctl`（FD 绑定 `kill -9` 自动摘钩 + `SYSCALL` 回调）、`/proc/aegean/iter/` 与 `tools/aegeanctl.py`。
- [x] **Phase 2**：`net_sock` 增强（`stream` 跨连接转发/镜像、主动建连、`on_close`、多 `netns` + `SOCK_OPS`/`SOCK_FILTER`/`REUSEPORT`）与 `net_pkt`（L2/L3 Netfilter、`LWTunnel`、`RX_HANDLER`、`DEVMAP`/`CPUMAP` 转发、流解析与校验和重算）。
- [x] **Phase 3**：全谱系追踪与剖析（`TRACEPOINT`、`FTRACE` 单/多函数、`KPROBE`/`KRETPROBE`、`PERF`→`ringbuf`、`UPROBE` + `tools/aegean_utrace.h`）及高风险隔离 `FMOD_RET` + `aegean_klp_enable`。
- [x] **Phase 4**：容器控制面与零改安全层（`CGRP_SKB`、`CGRP_SOCK`/`SOCK_ADDR`/`SOCKOPT`、`SEC_FS` `fsnotify` 同步 `-EPERM`、`cgroup v2` 子树匹配与 `aegean_audit_log`）。

---

## 待实现：Phase 5 — 主线子系统策略插槽 + Aegean 独有严格超集

> **调度说明**：`hook/ext_superset` 与 Phase 2–4 无代码依赖，如有对应论文/压测需求可随时优先单独立项开发。

### 5.1 `hook/subsys_ops`（主线已导出子系统策略插槽统一封装）
- [ ] **TCP 拥塞控制**：封装 `tcp_register_congestion_control()` / `tcp_unregister_congestion_control()`（对标 `bpf_tcp_ca`，原生支持浮点/SIMD）。
- [ ] **网络排队规则 Qdisc**：封装 `register_qdisc()` / `unregister_qdisc()`（对标 `bpf_qdisc`）。
- [ ] **自定义二进制执行格式**：封装 `__register_binfmt()` / `unregister_binfmt()`（对标 `binfmt_misc_bpf`）。
- [ ] **Memcg 统计/策略读取**：提供安全封装读取内存统计（对标 `mm/bpf_memcontrol`）。
- [ ] **存量 eBPF 无对应项的主线 LKM 超集**：
  - [ ] 块层 I/O 调度器：`elv_register()` / `elv_unregister()`；
  - [ ] CPU 调频策略：`cpufreq_register_governor()` / `cpufreq_unregister_governor()`。
- [ ] 按需低优先级外设：`hid_register_driver()` / RC 驱动。

### 5.2 `hook/ext_superset`（Aegean 独有高价值严格超集）
- [ ] **`AEGEAN_HOOK_URING_CMD`**：基于字符设备 `file_operations.uring_cmd` 实现 0 改内核可睡眠异步块 I/O 与计算下推。
- [ ] **`AEGEAN_HOOK_PAGE_FAULT`**：基于自定义 VMA 的 `vm_operations_struct.fault`（per-VMA 读锁）+ 用户态共享元数据页实现 0 改内核自定义缺页策略。

### 5.3 Phase 5 验收标准
- [ ] 每类策略槽至少配 1 个极简参考策略自测（TCP CC、Qdisc、`uring_cmd` 批计算、`page_fault` 自定义缺页），验证热替换与安全卸载无泄漏。
- [ ] 补齐 `docs/modules/subsys_ops.md`、`docs/modules/ext_superset.md` 并同步 `docs/INDEX.md`、`docs/manifest.yaml`。

---

## 待实现：Phase 6 — 工程化硬化与稳定 ABI

- [x] 按子域拆分 `include/aegean/{abi,core,state,net,trace,sec}.h`（保留 `include/aegean.h` 聚合兼容头）并冻结稳定 ABI v1。
- [x] 拆分为独立可按需加载域模块（`aegean.ko` + `aegean_net.ko` + `aegean_trace.ko` + `aegean_sec.ko`，带 `try_module_get` 卸载保护）。
- [x] 补齐 `examples/<module>/` 最小可编译示例并纳入 `Makefile` 统一构建检查，按域拆分 `tests/test_{core,net,trace,sec}` 自测。
- [ ] 开启 `KASAN` + `PROVE_LOCKING`（lockdep）跑全模块并发注册 / 热替换 / 卸载压力测试。
