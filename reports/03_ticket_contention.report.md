# 握手记录判定报告 · 03_ticket_contention

> 两连接竞争同一票据 T-RACE：seq1/2 两个 ClientHello 同持 T-RACE；C1 先通过恢复复核、其早期数据四门全过并预留票据；C2 的恢复复核在防重放账本上遇到 C1 的在途预留，首个失败 TICKET_REPLAY_IN_FLIGHT（致命），其早期数据被隔离；C1 双方完成证明齐备后交付并原子消费票据。C2 即使后续完成证明有效也不能洗白重放。

- 判定器版本：1.0.0（离线符号回放，时钟=事件 seq 升序）
- 上限：连接 4 / 事件 26 / 票据 6

## 1. 汇总

| 指标 | 值 |
| --- | --- |
| 连接总数 | 2 |
| 失败连接 | 1 |
| 完整握手成功 | 0 |
| 恢复握手成功 | 0 |
| 恢复失败后完整回退成功 | 0 |
| 早期数据交付连接 | 1 |
| 早期数据项 / 已交付 / 隔离 / 丢弃 | 2 / 1 / 1 / 0 |
| 已消费票据 | T-RACE |
| 一致结果更新（交付+票据消费） | 1 |
| 判定发现条数 | 4 |

## 2. 逐连接状态与首个失败理由

| 连接 | 终态 | 握手模式 | 回退 | 首个失败（seq / 码） |
| --- | --- | --- | --- | --- |
| `C1` | **EARLY_DATA_DELIVERED** | resumed | 否 | 无 |
| `C2` | **FAILED** | resumed | 否 | seq=6 `TICKET_REPLAY_IN_FLIGHT`（致命） |

### 连接 `C1` — EARLY_DATA_DELIVERED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `h2` / 模式 `resumed` / 票据 `T-RACE`
- 恢复复核：票据 `T-RACE`；记录声称 `ok`；独立复核 **accepted**
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ✅ alpn: pass — bound='h2' current='h2'
  - ✅ config_digest: pass
  - ✅ ledger: pass
- 完成证明：客户端 seq=12 有效；服务端 seq=11 有效；双方齐备且有效：True

**早期数据审计项**

| 审计 ID | seq | 幂等键 | 票据 | 判定 | 处置 | 四门 | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C1-5-0` | 5 | `idem-c1-charge-001` | `T-RACE` | accepted | `delivered` | ticket=PASS ledger=PASS protocol=PASS idempotency=PASS | — |

### 连接 `C2` — FAILED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `h2` / 模式 `resumed` / 票据 `T-RACE`
- 选择校验码：TICKET_REPLAY_IN_FLIGHT
- 恢复复核：票据 `T-RACE`；记录声称 `ok`；独立复核 **rejected**（`TICKET_REPLAY_IN_FLIGHT`）
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ✅ alpn: pass — bound='h2' current='h2'
  - ✅ config_digest: pass
  - ❌ ledger: TICKET_REPLAY_IN_FLIGHT — 票据已被连接 C1 在 seq=5 预留
- 完成证明：客户端 seq=10 有效；服务端 seq=9 有效；双方齐备且有效：True

> **确定性首个失败理由**：seq=6 @ resumption_check → `TICKET_REPLAY_IN_FLIGHT` — 同一票据已被另一连接预留竞争（在途重放）（恢复校验独立复核未通过）

**早期数据审计项**

| 审计 ID | seq | 幂等键 | 票据 | 判定 | 处置 | 四门 | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C2-8-0` | 8 | `idem-c2-charge-002` | `T-RACE` | rejected | `isolated_gate_rejected` | ticket=PASS ledger=FAIL(TICKET_REPLAY_IN_FLIGHT) protocol=PASS idempotency=PASS | TICKET_REPLAY_IN_FLIGHT |

## 3. 早期数据审计（全量）

| 审计 ID | 连接 | seq | 幂等键 | 判定 | 最终处置 | 交付 seq | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C1-5-0` | `C1` | 5 | `idem-c1-charge-001` | accepted | `delivered` | 12 | — |
| `ED-C2-8-0` | `C2` | 8 | `idem-c2-charge-002` | rejected | `isolated_gate_rejected` | — | TICKET_REPLAY_IN_FLIGHT |

## 4. 一致结果更新（业务交付 ↔ 票据消费）

- **RESULT-C1** @ seq=12，连接 `C1`，atomic=True，边界：both_client_and_server_finished_proofs_valid
  - 交付审计项：ED-C1-5-0
  - 票据消费：`T-RACE` reserved→consumed （预留 seq=5，提交 seq=12）
  - 幂等键提交：`idem-c1-charge-001`

## 5. 防重放账本最终状态与流转

| 票据 | 最终状态 | 持有/消费连接 | seq | 来源 |
| --- | --- | --- | --- | --- |
| `T-RACE` | `consumed` | `C1` | 12 | atomic_delivery_commit |

- seq=5 `T-RACE` available->reserved by `C1` — early_data_all_gates_passed
- seq=12 `T-RACE` reserved->consumed by `C1` — delivery_and_ticket_consumption_atomic_commit

## 6. 判定发现（按 seq）

| seq | 连接 | 事件 | 代码 | 可恢复 | 说明 |
| --- | --- | --- | --- | --- | --- |
| 6 | `C2` | resumption_check | `RESUME_CLAIM_CONFLICT` | 否 | 记录声称的恢复结论与独立复核不一致（记录声称='ok'；独立复核=rejected:TICKET_REPLAY_IN_FLIGHT） |
| 6 | `C2` | resumption_check | `TICKET_REPLAY_IN_FLIGHT` | 否 | 同一票据已被另一连接预留竞争（在途重放）（恢复校验独立复核未通过） |
| 7 | `C2` | server_hello | `TICKET_REPLAY_IN_FLIGHT` | 否 | 同一票据已被另一连接预留竞争（在途重放）（记录的服务端选择未通过策略/绑定校验） |
| 8 | `C2` | early_data | `TICKET_REPLAY_IN_FLIGHT` | 否 | 同一票据已被另一连接预留竞争（在途重放）（早期数据项 ED-C2-8-0 四门未全部通过：['TICKET_REPLAY_IN_FLIGHT']） |
