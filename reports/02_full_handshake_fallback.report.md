# 握手记录判定报告 · 02_full_handshake_fallback

> 完整握手回退：T-FB 绑定的安全配置摘要是旧 TLS1.2/ECDHE-AES128 配置，本次按策略协商到 TLS1.3/AES256，摘要不一致属合规恢复失败；服务端切回完整握手、校验证书与双方完成证明后成功，并签发绑定新配置摘要的 T-NEW。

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
| 早期数据项 / 已交付 / 隔离 / 丢弃 | 0 / 0 / 0 / 0 |
| 已消费票据 | — |
| 一致结果更新（交付+票据消费） | 0 |
| 判定发现条数 | 1 |

## 2. 逐连接状态与首个失败理由

| 连接 | 终态 | 握手模式 | 回退 | 首个失败（seq / 码） |
| --- | --- | --- | --- | --- |
| `C1` | **COMPLETED_FULL_AFTER_RESUME_FAILURE** | full | 是 | seq=2 `TICKET_CONFIG_DIGEST_MISMATCH`（可恢复） |

### 连接 `C1` — COMPLETED_FULL_AFTER_RESUME_FAILURE

**协商结果**

- 协议代数：`TLS1.3`；加密套件组：`TLS_AES_256_GCM_SHA384`；ALPN：`h2`
- 记录选择：协议 `TLS1.3` / 套件 `TLS_AES_256_GCM_SHA384` / ALPN `h2` / 模式 `full` / 票据 `T-FB`
- 预校验证书：`cert-ok-1` 结论 `valid` → 接受
- 恢复复核：票据 `T-FB`；记录声称 `TICKET_CONFIG_DIGEST_MISMATCH`；独立复核 **rejected**（`TICKET_CONFIG_DIGEST_MISMATCH`）
  - ✅ existence: pass
  - ✅ expiry: pass
  - ✅ service: pass — bound='svc-pay-gateway' policy='svc-pay-gateway'
  - ✅ alpn: pass — bound='h2' current='h2'
  - ❌ config_digest: TICKET_CONFIG_DIGEST_MISMATCH — bound=sha256:866dcf6b30acdb21 actual=sha256:ef8435c23bf7277d (TLS1.3/TLS_AES_256_GCM_SHA384)
  - ✅ ledger: pass
- 完成证明：客户端 seq=7 有效；服务端 seq=6 有效；双方齐备且有效：True

> **确定性首个失败理由**：seq=2 @ resumption_check → `TICKET_CONFIG_DIGEST_MISMATCH` — 票据绑定的安全配置摘要与当前协商配置不一致（恢复校验独立复核未通过）
> **恢复路径**：`TICKET_CONFIG_DIGEST_MISMATCH` → 于 seq=3 切回 `full_handshake`（策略允许回退=True）

## 3. 早期数据审计（全量）

（本用例无早期数据事件）

## 4. 一致结果更新（业务交付 ↔ 票据消费）

（无成功交付，故无票据消费提交）

## 5. 防重放账本最终状态与流转

（无票据进入账本）


## 6. 判定发现（按 seq）

| seq | 连接 | 事件 | 代码 | 可恢复 | 说明 |
| --- | --- | --- | --- | --- | --- |
| 2 | `C1` | resumption_check | `TICKET_CONFIG_DIGEST_MISMATCH` | 是 | 票据绑定的安全配置摘要与当前协商配置不一致（恢复校验独立复核未通过） |
