# 握手记录判定报告 · 05_failure_matrix

> 失败判定矩阵（4 连接 / 18 事件 / 2 票据）：C-D 记录选择低于最低套件秩；C-E 预校验证书过期；C-F 早期数据已缓冲但客户端完成证明无效 → 缓冲丢弃且票据预留回滚；C-G 重放初始账本中已消费的 T-OLD → TICKET_REPLAY_CONSUMED 致命。用于核对确定性首失败码与原子回滚。

- 判定器版本：1.0.0（离线符号回放，时钟=事件 seq 升序）
- 上限：连接 4 / 事件 26 / 票据 6

## 1. 汇总

| 指标 | 值 |
| --- | --- |
| 连接总数 | 4 |
| 失败连接 | 4 |
| 完整握手成功 | 0 |
| 恢复握手成功 | 0 |
| 恢复失败后完整回退成功 | 0 |
| 早期数据交付连接 | 0 |
| 早期数据项 / 已交付 / 隔离 / 丢弃 | 1 / 0 / 0 / 1 |
| 已消费票据 | T-OLD |
| 一致结果更新（交付+票据消费） | 0 |
| 判定发现条数 | 7 |

## 2. 逐连接状态与首个失败理由

| 连接 | 终态 | 握手模式 | 回退 | 首个失败（seq / 码） |
| --- | --- | --- | --- | --- |
| `C-D` | **FAILED** | full | 否 | seq=2 `SEL_CIPHER_BELOW_MIN`（致命） |
| `C-E` | **FAILED** | full | 否 | seq=8 `CERT_INVALID`（致命） |
| `C-F` | **FAILED** | resumed | 否 | seq=16 `FINISHED_PROOF_INVALID_CLIENT`（致命） |
| `C-G` | **FAILED** | — | 否 | seq=18 `TICKET_REPLAY_CONSUMED`（致命） |

### 连接 `C-D` — FAILED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.2` / 套件 `RSA_WITH_3DES_EDE_CBC_SHA` / ALPN `http/1.1` / 模式 `full`
- 选择校验码：SEL_CIPHER_BELOW_MIN, SEL_NOT_ALLOWED_BY_POLICY
- 预校验证书：`cert-ok-1` 结论 `valid` → 接受
- 完成证明：客户端 seq=5 有效；服务端 seq=4 有效；双方齐备且有效：True

> **确定性首个失败理由**：seq=2 @ server_hello → `SEL_CIPHER_BELOW_MIN` — 选择的加密套件组低于服务最低安全秩（记录的服务端选择未通过策略/绑定校验）

### 连接 `C-E` — FAILED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `h2` / 模式 `full`
- 预校验证书：`cert-expired` 结论 `expired` → 门禁拒绝
- 完成证明：客户端 seq=10 有效；服务端 seq=9 有效；双方齐备且有效：True

> **确定性首个失败理由**：seq=8 @ certificate → `CERT_INVALID` — 预校验证书结论非有效（预校验证书结论=expired）

### 连接 `C-F` — FAILED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `h2` / 模式 `resumed` / 票据 `T-F`
- 恢复复核：票据 `T-F`；记录声称 `ok`；独立复核 **accepted**
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ✅ alpn: pass — bound='h2' current='h2'
  - ✅ config_digest: pass
  - ✅ ledger: pass
- 完成证明：客户端 seq=16 无效；服务端 seq=15 有效；双方齐备且有效：False

> **确定性首个失败理由**：seq=16 @ client_finished → `FINISHED_PROOF_INVALID_CLIENT` — 客户端完成证明校验结论为无效（client 完成证明校验结论='invalid'）

**早期数据审计项**

| 审计 ID | seq | 幂等键 | 票据 | 判定 | 处置 | 四门 | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C-F-14-0` | 14 | `idem-f-rollback-1` | `T-F` | accepted | `discarded_after_connection_failure` | ticket=PASS ledger=PASS protocol=PASS idempotency=PASS | — |

### 连接 `C-G` — FAILED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 恢复复核：票据 `T-OLD`；记录声称 `ok`；独立复核 **rejected**（`TICKET_REPLAY_CONSUMED`）
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ✅ alpn: pass — bound='h2' current='h2'
  - ✅ config_digest: pass
  - ❌ ledger: TICKET_REPLAY_CONSUMED — 票据已由连接 C-PRIOR 在 seq=0 消费
- 完成证明：客户端 缺失；服务端 缺失；双方齐备且有效：False

> **确定性首个失败理由**：seq=18 @ resumption_check → `TICKET_REPLAY_CONSUMED` — 同一票据已在防重放账本中消费（重放）（恢复校验独立复核未通过）

## 3. 早期数据审计（全量）

| 审计 ID | 连接 | seq | 幂等键 | 判定 | 最终处置 | 交付 seq | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C-F-14-0` | `C-F` | 14 | `idem-f-rollback-1` | accepted | `discarded_after_connection_failure` | — | — |

## 4. 一致结果更新（业务交付 ↔ 票据消费）

（无成功交付，故无票据消费提交）

## 5. 防重放账本最终状态与流转

| 票据 | 最终状态 | 持有/消费连接 | seq | 来源 |
| --- | --- | --- | --- | --- |
| `T-OLD` | `consumed` | `C-PRIOR` | 0 | initial_ledger |
| `T-F` | `available` | `—` | 18 | rollback_after_failure |

- seq=14 `T-F` available->reserved by `C-F` — early_data_all_gates_passed
- seq=18 `T-F` reserved->available by `C-F` — connection_failed_before_both_completion_proofs

## 6. 判定发现（按 seq）

| seq | 连接 | 事件 | 代码 | 可恢复 | 说明 |
| --- | --- | --- | --- | --- | --- |
| 2 | `C-D` | server_hello | `SEL_CIPHER_BELOW_MIN` | 否 | 选择的加密套件组低于服务最低安全秩（记录的服务端选择未通过策略/绑定校验） |
| 8 | `C-E` | certificate | `CERT_INVALID` | 否 | 预校验证书结论非有效（预校验证书结论=expired） |
| 16 | `C-F` | client_finished | `FINISHED_PROOF_INVALID_CLIENT` | 否 | 客户端完成证明校验结论为无效（client 完成证明校验结论='invalid'） |
| 18 | `C-G` | resumption_check | `RESUME_CLAIM_CONFLICT` | 否 | 记录声称的恢复结论与独立复核不一致（记录声称='ok'；独立复核=rejected:TICKET_REPLAY_CONSUMED） |
| 18 | `C-G` | resumption_check | `TICKET_REPLAY_CONSUMED` | 否 | 同一票据已在防重放账本中消费（重放）（恢复校验独立复核未通过） |
| 18 | `C-G` | finalize | `COMPLETION_PROOF_MISSING_CLIENT` | 否 | 回放结束仍缺少客户端完成证明（回放结束未见 client_finished） |
| 18 | `C-G` | finalize | `COMPLETION_PROOF_MISSING_SERVER` | 否 | 回放结束仍缺少服务端完成证明（回放结束未见 server_finished） |
