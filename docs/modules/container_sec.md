# 模块契约：`container_sec`（容器 Cgroup v2 控制面与零改安全层）

## 1. 能力范围与拦截点

`container_sec` 面向容器（`cgroup v2` + `netns`）提供零改内核、零 eBPF 依赖的网络控制、套接字参数/目标改写以及 VFS/设备/sysctl 同步阻断与审计能力：

- **`AEGEAN_HOOK_CGRP_SKB`**（对标 `BPF_PROG_TYPE_CGROUP_SKB`）：通过 `register_pernet_subsys` 在全部 `netns` 挂载 `NFPROTO_INET` `LOCAL_IN`/`LOCAL_OUT`，按 `cgroup_id`（支持 `AEGEAN_CGRP_F_SUBTREE` 层级子树匹配）放行或丢弃容器 IP 报文。
- **`AEGEAN_HOOK_CGRP_SOCK`**（统一覆盖 `CGROUP_SOCK`、`CGROUP_SOCK_ADDR`、`CGROUP_SOCKOPT`）：安全包装 `tcp_prot` 与 `udp_prot` 的 `init`/`destroy`/`connect`/`setsockopt`/`getsockopt`，支持：
  - 阻断建连/建套接字/选项设置（返回 `-EPERM`）；
  - **服务网格透明目标改写**：在 `CONNECT` 中修改 `ctx->daddr`/`ctx->dport` 并置 `ctx->addr_modified = true`；
  - **选项改写/接管**：在 `SETSOCKOPT` 中修改 `ctx->optval` 并置 `ctx->opt_modified = true`，或置 `ctx->handled = true` 直接短路返回 `0`。
- **`AEGEAN_HOOK_SEC_FS`**（覆盖 `CGROUP_DEVICE`、`CGROUP_SYSCTL` 与 Track-1 `LSM` 文件/执行子集）：基于主线 `fsnotify_alloc_group`（`FSNOTIFY_PRIO_CONTENT`）在单文件/设备/sysctl inode（`watch_sb = false`）或整文件系统超级块（`watch_sb = true`）上挂接 `FS_OPEN_PERM` / `FS_ACCESS_PERM` / `FS_OPEN_EXEC_PERM`，返回 `-EPERM` 即可同步阻断 `open()`/`read()`/`execve()`。
- **`aegean_audit_log(tag, fmt, ...)`**：封装主线 `audit_log_start`/`format`/`end`，从任意上下文写入结构化 Linux Audit 日志。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
/* 1. CGRP_SKB */
#define AEGEAN_CGRP_SKB_INGRESS   1U
#define AEGEAN_CGRP_SKB_EGRESS    2U
#define AEGEAN_CGRP_F_SUBTREE     0x01U  /* 匹配 target cgroup 及其所有后代子 cgroup */

struct aegean_cgrp_skb_ctx {
    struct sk_buff *skb;
    u64 cgroup_id;
    u32 netns_inum;
    u8  pf, direction, l4_proto;
    __be32 saddr, daddr;                 /* 网络序 IPv4 */
    __be16 sport, dport;                 /* 网络序端口 */
};

/* 2. CGRP_SOCK */
enum aegean_cgrp_sock_op {
    AEGEAN_CGRP_SOCK_CREATE = 1,
    AEGEAN_CGRP_SOCK_RELEASE,
    AEGEAN_CGRP_SOCK_CONNECT,
    AEGEAN_CGRP_SOCK_SETSOCKOPT,
    AEGEAN_CGRP_SOCK_GETSOCKOPT,
};

struct aegean_cgrp_sock_ctx {
    struct sock *sk;
    enum aegean_cgrp_sock_op op;
    u8  protocol;                        /* IPPROTO_TCP / IPPROTO_UDP */
    u64 cgroup_id;
    u32 netns_inum;
    __be32 daddr; __be16 dport;          /* CONNECT 可改写（网络序） */
    bool   addr_modified;
    int    level, optname;               /* SOCKOPT */
    void  *optval; unsigned int optlen;  /* SETSOCKOPT 内核拷贝（<=512B） */
    bool   opt_modified, handled;
};

/* 3. SEC_FS */
#define AEGEAN_FS_OPEN_PERM       0x01U
#define AEGEAN_FS_ACCESS_PERM     0x02U
#define AEGEAN_FS_EXEC_PERM       0x04U

struct aegean_sec_fs_ctx {
    const char *path;                    /* d_path 解析出的完整路径 */
    u32 event_mask, i_mode;
    u32 dev_major, dev_minor;            /* 字符/块设备主次设备号 */
    u32 uid, pid;
    u64 cgroup_id;
    u32 netns_inum;
};

void aegean_audit_log(const char *tag, const char *fmt, ...);
```

- `cgroup_id` 在 `cgroup v2` 中直接等于目标 cgroup 目录的 inode 号（`stat -c %i /sys/fs/cgroup/<name>`）；传 `0` 表示匹配所有 cgroup。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 回调 / 辅助 | 执行上下文 | 是否允许睡眠 | 并发模型 |
| :--- | :--- | :---: | :--- |
| **`CGRP_SKB` (`on_skb`)** | Netfilter（softirq / 进程）+ `rcu_read_lock()` | **严禁睡眠** | 多核并发 |
| **`CGRP_SOCK` (`on_op`)** | 进程上下文（syscall），但**持有 `rcu_read_lock()`** | **严禁睡眠** | 多线程并发 |
| **`SEC_FS` (`on_perm`)** | VFS 进程上下文，但**持有 `rcu_read_lock()`** | **严禁睡眠** | 多进程并发 |
| **`aegean_audit_log()`** | 任意上下文（内部 `GFP_ATOMIC`） | **不睡眠** | 多核并发安全 |

---

## 4. 内存所有权、生命周期与自动恢复

- 设 `AEGEAN_CGRP_F_SUBTREE` 时，机制层在 `attach` 时通过 `cgroup_get_from_id()` 持有目标 cgroup 引用并在 `detach` 经 `synchronize_rcu()` 后 `cgroup_put()` 归还。
- `SEC_FS` 在 `detach` 时通过 `fsnotify_destroy_mark` + `fsnotify_put_mark` + `fsnotify_put_group` 清理监听，且 `aegean.ko` 卸载前等待所有异步释放的 mark 归零（`live_marks == 0`），绝不产生卸载 UAF。
- **配合 FD 绑定自动恢复**：用户态安全控制器可通过 `/dev/aegean_ctl` 的 `AEGEAN_CTL_BIND_LINK` 绑定任意 `CGRP_*`/`SEC_FS` 槽位；控制器崩溃或被 `kill -9` 时，内核自动摘除安全策略并恢复容器正常访问。

---

## 5. 硬限制、错误码与常见反模式

- `CGRP_SOCK` 的 `SETSOCKOPT` 选项值内核拷贝上限为 **`512` 字节**（`AEGEAN_SOCKOPT_MAX`）。
- `SEC_FS` 要求内核开启 `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y`（本机 7.3.8 已内置）；路径上限 `127` 字节。
- **常见反模式**：
  - **❌ 对宿主机 root cgroup（`cgroup_id == 0`）无条件在 `SEC_FS` 返回 `-EPERM`**：会把整个宿主机（包括当前管理终端）锁死！务必按容器 `cgroup_id`（建议配合 `AEGEAN_CGRP_F_SUBTREE` 与 `AEGEAN_CTL_BIND_LINK`）精确隔离。
  - **❌ 在 `CONNECT` 中修改 `ctx->daddr`/`ctx->dport` 但忘记置 `ctx->addr_modified = true`**：修改不会被写回内核 `sockaddr_in`。

---

## 6. 观测与调试

- `/sys/kernel/debug/aegean/status` 查看 `[Cgroup SKB Backend]`、`[Cgroup Sock/Addr/Sockopt Backend]` 与 `[Security FS (fsnotify) Backend]` 的命中与拦截计数。
- `dmesg | grep "aegean tag="` 或 `ausearch` 可查看 `aegean_audit_log()` 输出的审计事件。

---

## 7. 最小代码骨架

完整容器测试（`cgroup v2` 子树 + `ip netns` + `kill -9` 自动恢复）见 `tests/selftest.c`（`test_phase4=1`）与 `tests/selftest.py` 阶段 11。

```c
/* 1. 透明劫持容器 TCP connect 端口 */
static int mesh_connect(struct aegean_cgrp_sock_ctx *ctx, void *priv)
{
    if (ctx->op == AEGEAN_CGRP_SOCK_CONNECT && ntohs(ctx->dport) == 80) {
        ctx->dport         = htons(15001); /* 转向 sidecar 代理端口 */
        ctx->addr_modified = true;
    }
    return 0;
}

/* 2. 同步阻断容器打开 /dev/null 或 /proc/sys */
static int deny_open(struct aegean_sec_fs_ctx *ctx, void *priv)
{
    aegean_audit_log("sec_deny", "path=%s cgrp=%llu", ctx->path, ctx->cgroup_id);
    return -EPERM;
}
```
