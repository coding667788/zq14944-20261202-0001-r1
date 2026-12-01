# 握手记录判定报告 · 04_two_connection_crosscheck

> 2 连接核对基线：C-A 无票据走标准完整握手（http/1.1），C-B 持匹配票据 T-B 走恢复握手并交付早期数据（h2）。两条独立路径均应成功，用于交叉核对协商代数、证书门禁、完成证明与原子交付/消费的基准行为。

- 判定器版本：1.0.0（离线符号回放，时钟=事件 seq 升序）
- 上限：连接 4 / 事件 26 / 票据 6

## 1. 汇总

| 指标 | 值 |
| --- | --- |
| 连接总数 | 2 |
| 失败连接 | 0 |
| 完整握手成功 | 1 |
| 恢复握手成功 | 0 |
| 恢复失败后完整回退成功 | 0 |
| 早期数据交付连接 | 1 |
| 早期数据项 / 已交付 / 隔离 / 丢弃 | 1 / 1 / 0 / 0 |
| 已消费票据 | T-B |
| 一致结果更新（交付+票据消费） | 1 |
| 判定发现条数 | 0 |

## 2. 逐连接状态与首个失败理由

| 连接 | 终态 | 握手模式 | 回退 | 首个失败（seq / 码） |
| --- | --- | --- | --- | --- |
| `C-A` | **COMPLETED_FULL_HANDSHAKE** | full | 否 | 无 |
| `C-B` | **EARLY_DATA_DELIVERED** | resumed | 否 | 无 |

### 连接 `C-A` — COMPLETED_FULL_HANDSHAKE

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`http/1.1`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `http/1.1` / 模式 `full`
- 预校验证书：`cert-ok-2` 结论 `valid` → 接受
- 完成证明：客户端 seq=5 有效；服务端 seq=4 有效；双方齐备且有效：True

### 连接 `C-B` — EARLY_DATA_DELIVERED

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `h2` / 模式 `resumed` / 票据 `T-B`
- 恢复复核：票据 `T-B`；记录声称 `ok`；独立复核 **accepted**
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ✅ alpn: pass — bound='h2' current='h2'
  - ✅ config_digest: pass
  - ✅ ledger: pass
- 完成证明：客户端 seq=11 有效；服务端 seq=10 有效；双方齐备且有效：True

**早期数据审计项**

| 审计 ID | seq | 幂等键 | 票据 | 判定 | 处置 | 四门 | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C-B-9-0` | 9 | `idem-crosscheck-b-1` | `T-B` | accepted | `delivered` | ticket=PASS ledger=PASS protocol=PASS idempotency=PASS | — |

## 3. 早期数据审计（全量）

| 审计 ID | 连接 | seq | 幂等键 | 判定 | 最终处置 | 交付 seq | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C-B-9-0` | `C-B` | 9 | `idem-crosscheck-b-1` | accepted | `delivered` | 11 | — |

## 4. 一致结果更新（业务交付 ↔ 票据消费）

- **RESULT-C-B** @ seq=11，连接 `C-B`，atomic=True，边界：both_client_and_server_finished_proofs_valid
  - 交付审计项：ED-C-B-9-0
  - 票据消费：`T-B` reserved→consumed （预留 seq=9，提交 seq=11）
  - 幂等键提交：`idem-crosscheck-b-1`

## 5. 防重放账本最终状态与流转

| 票据 | 最终状态 | 持有/消费连接 | seq | 来源 |
| --- | --- | --- | --- | --- |
| `T-B` | `consumed` | `C-B` | 11 | atomic_delivery_commit |

- seq=9 `T-B` available->reserved by `C-B` — early_data_all_gates_passed
- seq=11 `T-B` reserved->consumed by `C-B` — delivery_and_ticket_consumption_atomic_commit

## 6. 判定发现（按 seq）

（无异常发现）
