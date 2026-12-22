# 模块契约：`net_pkt`（L2/L3 报文钩子、`LWTunnel`、`RX_HANDLER` 与转发辅助）

## 1. 能力范围与拦截点

`net_pkt` 提供完整的 L2/L3 报文数据面、轻量级隧道与设备/CPU 转发能力（零改内核、零 eBPF 依赖）：

- **`AEGEAN_HOOK_PKT`**（对标 `SCHED_CLS`/`SCHED_ACT`/`NETFILTER`/L2 `XDP`）：
  - **L2 Netdev**：`AEGEAN_PKT_L2_INGRESS`（`NFPROTO_NETDEV` `NF_NETDEV_INGRESS`）与 `AEGEAN_PKT_L2_EGRESS`（`NF_NETDEV_EGRESS`），绑定到指定网卡 `ifname`（支持指定 `netns_inum`）；
  - **L3/L4 Netfilter**：`AEGEAN_PKT_L3_PRE_ROUTING` / `LOCAL_IN` / `FORWARD` / `LOCAL_OUT` / `POST_ROUTING`（支持 `AEGEAN_PKT_PF_IPV4` / `IPV6` / `INET`），通过 `register_pernet_subsys` 自动覆盖**所有现有及新建 `netns`**；
  - 若 `nf_conntrack` 已跟踪该报文，自动内联填充 `pctx->ct_info` 与 `pctx->ct_mark`（无强制模块依赖）。
- **`AEGEAN_HOOK_LWT`**（对标 `LWT_IN`/`LWT_OUT`/`LWT_XMIT`/`LWT_SEG6LOCAL`）：封装主线 `lwtunnel_encap_add_ops()`（仅允许非 BPF 封装槽位，默认 `LWTUNNEL_ENCAP_RPL`，严格拒绝 `LWTUNNEL_ENCAP_BPF`）。
- **`AEGEAN_HOOK_RX_HANDLER`**（对标 `FLOW_DISSECTOR` 深度协议接入）：基于 `netdev_rx_handler_register()` 接管指定网卡 L2 收包。
- **转发与报文操作辅助**（对标并超越 `DEVMAP`/`CPUMAP`/`FLOW_DISSECTOR`）：`aegean_pkt_clone_xmit`（1-to-N 克隆发包）、`aegean_pkt_redirect_dev`、`aegean_pkt_redirect_cpu`、`aegean_pkt_flow_dissect`、`aegean_pkt_l4_csum_update`、`aegean_lwt_encap_ip4`。

---

## 2. 公开 API 与字段语义

头文件：`#include "aegean.h"`

```c
enum aegean_pkt_act {
    AEGEAN_PKT_PASS = 0,     /* 继续链中下一策略，链尾默认 ACCEPT */
    AEGEAN_PKT_ACCEPT,       /* 短路放行 */
    AEGEAN_PKT_DROP,         /* 短路丢弃（由内核释放 skb） */
    AEGEAN_PKT_STOLEN,       /* 插件已接管/转发/释放 skb */
};

struct aegean_pkt_ctx {
    struct sk_buff *skb;
    int ifindex;
    u32 netns_inum;
    u16 protocol;            /* 网络序 ETH_P_* */
    u8  hook_point;          /* enum aegean_pkt_hook */
    u8  pf;                  /* NFPROTO_* */
    u32 ct_info, ct_mark;    /* nf_conntrack 信息（未跟踪为 0） */
};

/* 转发、克隆、流解析、校验和与隧道封装辅助 */
int aegean_pkt_clone_xmit(struct sk_buff *skb, int target_ifindex);
int aegean_pkt_redirect_dev(struct sk_buff *skb, int target_ifindex);
int aegean_pkt_redirect_cpu(struct sk_buff *skb, int target_cpu);
int aegean_pkt_flow_dissect(const struct sk_buff *skb,
                            struct aegean_flow_keys *out);
int aegean_pkt_l4_csum_update(struct sk_buff *skb);
int aegean_lwt_encap_ip4(struct sk_buff *skb, __be32 saddr, __be32 daddr,
                         u8 proto);
```

- **改包流程**：插件直接操作 `pctx->skb`（需要线性访问先调 `skb_linearize(skb)`），改写 IPv4/UDP/TCP 头或载荷后调用 `aegean_pkt_l4_csum_update(skb)` 自动重算 IPv4 与 L4 校验和。
- **重定向语义**：调用 `aegean_pkt_redirect_dev()` 或 `aegean_pkt_redirect_cpu()` 成功后，回调**必须返回 `AEGEAN_PKT_STOLEN`**；调用 `aegean_pkt_clone_xmit()` 仅发送克隆副本，原 `skb` 仍可返回 `PASS`/`ACCEPT`/`DROP`。

---

## 3. 执行上下文与并发约束（核心安全契约）

| 回调 / 辅助函数 | 执行上下文 | 是否允许睡眠 | 并发模型 |
| :--- | :--- | :---: | :--- |
| **`PKT` / `LWT` / `RX_HANDLER` 回调** | `softirq`（NAPI/Netfilter）+ `rcu_read_lock()` | **严禁睡眠** | 多核并发，仅 `GFP_ATOMIC` / `spin_lock_bh` / per-CPU |
| **全部 `aegean_pkt_*` 与 `aegean_lwt_encap_ip4` 辅助** | `softirq` 或进程上下文 | **不睡眠** | 多核并发安全 |

---

## 4. 内存所有权与生命周期

- `aegean_pkt_redirect_dev(skb, ifindex)` 与 `aegean_pkt_redirect_cpu(skb, cpu)` 在返回 `0` 时**接管 `skb` 所有权**；若返回负错误码，所有权仍归调用方。
- `AEGEAN_HOOK_PKT`（L2）与 `AEGEAN_HOOK_RX_HANDLER` 在挂载期间持有目标 `net_device` 与 `struct net` 引用计数，注销时在 `synchronize_rcu()` 后安全归还。
- 同一 `ifname` 只能注册 1 个 `RX_HANDLER`（Linux 内核单网卡限制，冲突返回 `-EBUSY`）；但可在同一 `slot_name` 下挂最多 16 条 RCU 优先级链。

---

## 5. 硬限制、错误码与常见反模式

- `AEGEAN_HOOK_LWT` 严禁传入 `LWTUNNEL_ENCAP_BPF`（直接返回 `-EINVAL`）；若目标 `encap_type` 已被占用返回 `-EADDRINUSE` 或 `-EEXIST`。
- `aegean_pkt_redirect_cpu()` 单核队列上限为 `2048` 个 skb，队满返回 `-ENOSPC`（未接管 `skb`）。
- **常见反模式**：
  - **❌ 调用 `aegean_pkt_redirect_dev()` 成功后返回 `AEGEAN_PKT_ACCEPT` 或 `DROP`**：会导致内核重复处理/释放同一个 `skb`（必 panic！），成功重定向后**必须返回 `AEGEAN_PKT_STOLEN`**。
  - **❌ 改写载荷后忘记调用 `aegean_pkt_l4_csum_update()`**：UDP/TCP 校验和失效会被对端静默丢包。

---

## 6. 观测与调试

- 查看 `/sys/kernel/debug/aegean/status` 中的 `[Packet (L2/L3) & Forwarding Backend]`（`l2_hits`、`l3_hits`、`drops`、`clones`、`dev_redir`、`cpu_redir`）、`[LWTunnel Backend]` 与 `[L2 RX Handler Backend]`。

---

## 7. 最小代码骨架

完整测试参考见 `tests/selftest.c`（`test_phase2=1`：L3 流解析 + 原地改包 + 校验和更新 + L2 ingress + LWT 封装）。

```c
static enum aegean_pkt_act my_l3_cb(struct aegean_pkt_ctx *pctx, void *priv)
{
    struct aegean_flow_keys fk;

    if (aegean_pkt_flow_dissect(pctx->skb, &fk) == 0 &&
        fk.addr_type == 4 && fk.ip_proto == IPPROTO_UDP) {
        /* 可按需改写报文并调用 aegean_pkt_l4_csum_update(pctx->skb) */
    }
    return AEGEAN_PKT_PASS;
}

struct aegean_hook_desc d = {
    .slot_name = "my_l3_in",
    .type      = AEGEAN_HOOK_PKT,
    .pkt = {
        .hook_point = AEGEAN_PKT_L3_LOCAL_IN,
        .pf         = AEGEAN_PKT_PF_IPV4,
        .on_pkt     = my_l3_cb,
    },
};
h = aegean_hook_register(&d);
```
