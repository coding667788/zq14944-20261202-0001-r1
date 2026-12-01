# 握手记录判定报告 · 01_ticket_cross_protocol

> 票据跨协议：T-XP 绑定应用协议 h2，本次客户端只宣告 http/1.1；恢复复核以 TICKET_ALPN_MISMATCH 合规失败并回退完整握手；旧恢复分支上的早期数据必须被隔离，不得交付。

- 判定器版本：1.0.0（离线符号回放，时钟=事件 seq 升序）
- 上限：连接 4 / 事件 26 / 票据 6

## 1. 汇总

| 指标 | 值 |
| --- | --- |
| 连接总数 | 1 |
| 失败连接 | 0 |
| 完整握手成功 | 0 |
| 恢复握手成功 | 0 |
| 恢复失败后完整回退成功 | 1 |
| 早期数据交付连接 | 0 |
| 早期数据项 / 已交付 / 隔离 / 丢弃 | 1 / 0 / 1 / 0 |
| 已消费票据 | — |
| 一致结果更新（交付+票据消费） | 0 |
| 判定发现条数 | 2 |

## 2. 逐连接状态与首个失败理由

| 连接 | 终态 | 握手模式 | 回退 | 首个失败（seq / 码） |
| --- | --- | --- | --- | --- |
| `C1` | **COMPLETED_FULL_AFTER_RESUME_FAILURE** | full | 是 | seq=2 `TICKET_ALPN_MISMATCH`（可恢复） |

### 连接 `C1` — COMPLETED_FULL_AFTER_RESUME_FAILURE

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`http/1.1`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `http/1.1` / 模式 `full` / 票据 `T-XP`
- 预校验证书：`cert-ok-1` 结论 `valid` → 接受
- 恢复复核：票据 `T-XP`；记录声称 `TICKET_ALPN_MISMATCH`；独立复核 **rejected**（`TICKET_ALPN_MISMATCH`）
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ❌ alpn: TICKET_ALPN_MISMATCH — bound='h2' current='http/1.1'
  - ✅ config_digest: pass
  - ✅ ledger: pass
- 完成证明：客户端 seq=7 有效；服务端 seq=6 有效；双方齐备且有效：True

> **确定性首个失败理由**：seq=2 @ resumption_check → `TICKET_ALPN_MISMATCH` — 票据绑定的应用协议(ALPN)与当前协商不一致（跨协议票据）（恢复校验独立复核未通过）
> **恢复路径**：`TICKET_ALPN_MISMATCH` → 于 seq=3 切回 `full_handshake`（策略允许回退=True）

**早期数据审计项**

| 审计 ID | seq | 幂等键 | 票据 | 判定 | 处置 | 四门 | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C1-5-0` | 5 | `idem-xp-old-1` | `T-XP` | rejected | `isolated_gate_rejected` | ticket=PASS ledger=PASS protocol=FAIL(TICKET_ALPN_MISMATCH) idempotency=PASS | TICKET_ALPN_MISMATCH |

## 3. 早期数据审计（全量）

| 审计 ID | 连接 | seq | 幂等键 | 判定 | 最终处置 | 交付 seq | 失败码 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ED-C1-5-0` | `C1` | 5 | `idem-xp-old-1` | rejected | `isolated_gate_rejected` | — | TICKET_ALPN_MISMATCH |

## 4. 一致结果更新（业务交付 ↔ 票据消费）

（无成功交付，故无票据消费提交）

## 5. 防重放账本最终状态与流转

（无票据进入账本）


## 6. 判定发现（按 seq）

| seq | 连接 | 事件 | 代码 | 可恢复 | 说明 |
| --- | --- | --- | --- | --- | --- |
| 2 | `C1` | resumption_check | `TICKET_ALPN_MISMATCH` | 是 | 票据绑定的应用协议(ALPN)与当前协商不一致（跨协议票据）（恢复校验独立复核未通过） |
| 5 | `C1` | early_data | `TICKET_ALPN_MISMATCH` | 是 | 票据绑定的应用协议(ALPN)与当前协商不一致（跨协议票据）（早期数据项 ED-C1-5-0 四门未全部通过：['TICKET_ALPN_MISMATCH']） |
