# 加密通道恢复握手 · 离线安全判定器

给 TLS 安全审查员的**可离线回放握手记录判定器**：输入已解码的符号化握手状态事件、
预校验证书结论与显式应用策略，输出**逐连接终态、确定性首个失败理由、早期数据审计项**，
并对“业务交付 ↔ 票据消费”做一致结果更新。

- 纯 Python 3.12 标准库实现，无网络、无第三方依赖、无真实密码学运算（字段全部符号化）。
- 同一用例任意次回放结果逐字节一致（测试 `test_replay_is_deterministic` 守护）。
- 内置题目要求的全部构造测试：**票据跨协议**、**完整握手回退**、**两连接竞争同一票据**，
  以及 **2 连接核对**；另附失败判定矩阵。
- 用例上限在加载时强制：**≤ 4 连接、≤ 26 事件、≤ 6 票据**。

## 快速开始

```powershell
# 一键：跑全部 26 个测试 + 回放 cases/ 下 5 个用例，生成 reports/
powershell -ExecutionPolicy Bypass -File .\run_checks.ps1

# 或分步：
python -B run_tests.py                                              # 测试
python -B run_replay.py all --cases-dir cases --out-dir reports     # 批量回放
python -B run_replay.py replay cases/03_ticket_contention.json `
    --out reports/03.json --md reports/03.md                         # 单用例
python -B run_replay.py selftest                                    # 冒烟
```

产物：

| 路径 | 内容 |
| --- | --- |
| `reports/SUMMARY.md` | 全部用例的连接终态 / 首失败 / ED 审计汇总表 |
| `reports/all_reports.json` | 全部用例报告的单文件聚合（便于自动化核对） |
| `reports/<case>.report.json` | 机器可读完整判定报告 |
| `reports/<case>.report.md` | 审查员可读报告（逐连接、四门明细、账本流转、发现） |
| `cases/*.json` | 5 个回放用例（即构造测试数据） |
| `tests/test_adjudicator.py` | 26 个 unittest（场景断言 + 代数 + 账本 + 上限 + CLI） |

## 目录结构

```
tls_adjudicator/
  model.py    符号协议代数/套件组目录、失败码表（含可恢复标记）、终态与处置常量
  policy.py   双方允许集合的协商代数、最低配置门槛、票据安全配置摘要(SHA-256 规范化)
  engine.py   确定性回放引擎：校验 → 事件状态机 → 四门 ED 审计 → 账本 → 原子提交/回滚
  report.py   JSON 报告与 Markdown 渲染
  cli.py      replay / all / selftest 命令
run_replay.py   仓库根 CLI 入口
run_tests.py    测试入口
run_checks.ps1  Windows 一键核对脚本
cases/          01 跨协议 · 02 回退 · 03 竞争 · 04 两连接核对 · 05 失败矩阵
tests/          unittest 套件
reports/        已生成的回放报告（JSON + Markdown + SUMMARY）
```

## 判定模型（审查规则）

### 1. 基本握手：双方允许集合代数 + 服务最低配置

- 客户端 `client_hello` 给出三个**有序宣告集合**：`client_protocols`（协议代数条目）、
  `client_cipher_groups`（加密套件组）、`client_alpn`。
- 服务端的“宣告/允许集合”即显式策略：`protocol_preference`、`cipher_preference`、
  `allowed_alpn`/`alpn_preference`，并设最低门槛 `min_protocol`（按全序秩）与
  `min_cipher_rank`（套件安全秩）。
- 协商 = 双方集合**交集** → 按**服务偏好序**取首选 → 且条目必须越过最低配置门槛、
  套件必须与所选协议兼容。
- `server_hello` 中**记录的实际选择**还要独立校验：属于客户端宣告、属于服务允许、
  满足最低配置、协议/套件兼容、ALPN 合法。记录选择低于门槛即
  `SEL_CIPHER_BELOW_MIN` / `SEL_PROTOCOL_BELOW_MIN` 等致命码。

符号目录见 `tls_adjudicator/model.py`：协议 `TLS1.0/1.1/1.2/1.3`（秩 10–13）；
套件组含 TLS1.3 三组与 TLS1.2 各强度组（秩 1–40，弱套件如 `RSA_WITH_3DES_EDE_CBC_SHA`
秩 5、`RC4_128_SHA` 秩 1）。

### 2. 恢复票据：三项绑定 + 账本

每张票据绑定：

| 绑定项 | 字段 | 复核失败码（均为**合规可恢复**） |
| --- | --- | --- |
| 原服务 | `bound_service` == `policy.service_id` | `TICKET_SERVICE_MISMATCH` |
| 应用协议 | `bound_alpn` == 当前协商 ALPN | `TICKET_ALPN_MISMATCH`（跨协议票据） |
| 安全配置摘要 | `bound_config_digest` == `canonical_digest_payload(协议, 套件组)` | `TICKET_CONFIG_DIGEST_MISMATCH` |

摘要算法：对 `{"cipher_group":..., "protocol":...}` 做键排序、无空白规范化 JSON 后
SHA-256，取前 16 hex，形如 `sha256:ef8435c23bf7277d`。另校验票据存在性与
事件序有效期 `expires_seq`。

`resumption_check` 事件携带**记录声称的结论**；引擎独立复核并给出 `adjudicated`。
两者不一致时额外记录 `RESUME_CLAIM_CONFLICT` 发现（例如竞争用例中记录声称 `ok`，
但账本显示票据已被另一连接在途预留）。

**合规恢复失败**（上表范围类、过期、未知）不会直接判死连接：当记录随后出现
`handshake_mode:"full"` 的完整握手且证书/双方完成证明齐备，连接终态为
`COMPLETED_FULL_AFTER_RESUME_FAILURE`，`first_failure` 仍保留**按 seq 最早**的
恢复失败码，`recovery` 记录回退路径。

### 3. 防重放账本与两连接竞争

账本 `ledger[ticket]` 状态机：

```
available ──(某连接首个 ED 四门全过)──> reserved(connection_id, seq)
reserved  ──(该连接双方完成证明齐备、交付提交)──> consumed(connection_id, seq)
reserved  ──(该连接致命失败/证明缺失)──> available（回滚，留 ledger_trace）
```

- 回放按全局 `seq` 升序单线程推进，竞争结果由记录顺序**确定性**决定：
  先通过四门的连接获得 `reserved`；另一连接在恢复复核或 ED 门禁命中
  `TICKET_REPLAY_IN_FLIGHT`（在途竞争）/ `TICKET_REPLAY_CONSUMED`（历史已消费，
  含 `replay_ledger` 初始条目），属**致命**判定，即使其后续 Finished 证明有效也不洗白。
- 初始账本可通过用例顶层 `replay_ledger` 供应回放前已消费票据（见 05 用例 C-G）。

### 4. 早期数据四门与“缓冲 ≠ 交付”

每个 `early_data.items[]` 逐项审计，四门全部 PASS 才 `accepted_buffered`：

1. **票据门** `ticket`：票据存在、未过期、绑定原服务；
2. **防重放账本门** `ledger`：未被消费/他连接预留；
3. **协议门** `protocol`：所选协议/套件达最低配置且与票据 ALPN、配置摘要一致；
4. **业务可重复执行门** `idempotency`：策略要求时必须有 `idempotency_key`、
   键未在已提交幂等账本中（`IDEMPOTENCY_REPLAY`）、同批不重复
   （`IDEMPOTENCY_DUPLICATE_IN_BATCH`）。

任一门失败 → 该项 `isolated_gate_rejected`（隔离，带逐门明细与根失败码）；
**旧恢复分支**上的早期数据（如跨协议用例 seq5）必然在协议门失败并隔离。

接受的项只进入缓冲；只有当该连接 **client_finished 与 server_finished 均有效**
后，收尾阶段才把缓冲项提升为 `delivered`，并在**同一个 `consistent_updates`
对象**中原子完成：

- 缓冲审计项 → `delivered`（记 `delivered_at_seq`）；
- 票据 `reserved → consumed`（记消费连接与 seq）；
- 幂等键写入 `idempotency_committed`。

若连接在双方证明齐备前出现致命判定（如完成证明无效、证书过期、选择违规、票据重放），
缓冲项一律 `discarded_after_connection_failure`，票据预留回滚为 `available`，
幂等键不提交——即“成功交付与票据消费作为一致结果更新”，没有交付就没有消费。

> 单项幂等/范围门禁失败按**项级隔离**处置，不连带杀死握手或同连接其他合法项；
> 只有票据账本重放类命中会把连接升级为致命。该语义由
> `test_duplicate_key_in_batch_second_isolated` 等用例锁定。

### 5. 确定性首个失败理由

- 所有事件按全局 `seq` 升序处理；每连接只保留**第一次**判定失败为
  `first_failure = {code, seq, event_type, message, detail, recoverable}`，
  之后的失败仍进入 `findings` 与审计但不覆盖首失败。
- 失败码与可恢复性集中定义在 `model.py:F_CODES`；报告 `findings` 按 seq 排列，
  形成完整判定流水。

## 内置用例与预期结论

| 用例 | 构造点 | 预期判定（测试断言） |
| --- | --- | --- |
| `01_ticket_cross_protocol` | 票据 T-XP 绑 `h2`，本次只宣告 `http/1.1`；旧分支带 1 条 ED | C1=`COMPLETED_FULL_AFTER_RESUME_FAILURE`；首失败 `TICKET_ALPN_MISMATCH@2`（可恢复）；ED `ED-C1-5-0` 隔离（protocol 门 FAIL）；无交付、无消费、无一致更新 |
| `02_full_handshake_fallback` | T-FB 绑 TLS1.2/AES128 旧摘要，本次协商 TLS1.3/AES256；随后签发 T-NEW | C1 回退完整握手成功；首失败 `TICKET_CONFIG_DIGEST_MISMATCH@2`；`issued_tickets=[T-NEW]`（新摘要与当前配置一致） |
| `03_ticket_contention` | C1/C2 同持 T-RACE，事件交错（C1 ED 预留发生在 C2 RC 之前） | C1=`EARLY_DATA_DELIVERED`，`ED-C1-5-0` 交付@12，T-RACE 原子消费，1 条一致更新；C2=`FAILED`，首失败 `TICKET_REPLAY_IN_FLIGHT@6`（致命，其双方 Finished 均有效仍失败），`ED-C2-8-0` 隔离；记录声称 ok 与复核冲突被标记 |
| `04_two_connection_crosscheck` | C-A 无票据完整握手（http/1.1 + 有效证书）；C-B 匹配票据恢复 + 1 条 ED（h2） | C-A=`COMPLETED_FULL_HANDSHAKE`；C-B=`EARLY_DATA_DELIVERED`（ED@11 交付、T-B 消费、幂等键提交）；两连接均无首失败 |
| `05_failure_matrix` | 4 连接：弱套件选择 / 证书过期 / ED 缓冲后客户端 Finished 无效 / 重放初始已消费票据 | C-D 首失败 `SEL_CIPHER_BELOW_MIN@2`；C-E `CERT_INVALID@8`(expired)；C-F `FINISHED_PROOF_INVALID_CLIENT@16` 且 ED 丢弃、T-F 回滚 available；C-G `TICKET_REPLAY_CONSUMED@18`（账本初始 T-OLD 由 C-PRIOR 消费） |

测试共 26 项，全部通过（`python -B run_tests.py`）。

## 输入用例 JSON 契约

```jsonc
{
  "case_id": "my_case",
  "description": "审查备注（可选）",
  "policy": {                       // 明确的应用策略（必填，见上）
    "service_id": "svc-pay-gateway",
    "min_protocol": "TLS1.2",
    "protocol_preference": ["TLS1.3", "TLS1.2"],
    "min_cipher_rank": 28,
    "cipher_preference": ["TLS_AES_256_GCM_SHA384", "..."],
    "allowed_alpn": ["h2", "http/1.1"],
    "alpn_preference": ["h2", "http/1.1"],
    "require_alpn": true,
    "early_data": {"enabled": true, "max_items": 16, "max_bytes": 4096,
                   "require_idempotency_key": true},
    "ticket": {"ttl_events": 200, "allow_fallback": true}
  },
  "cert_conclusions": {             // 预校验证书结论（判定器只门禁，不验链）
    "cert-1": {"conclusion": "valid", "subject": "...", "issuer": "..."}
  },
  "tickets": [                      // ≤6；票据范围
    {"ticket_id": "T1", "bound_service": "svc-pay-gateway",
     "bound_alpn": "h2",
     "bound_config_digest": "sha256:ef8435c23bf7277d",
     "issued_seq": 0, "expires_seq": 200}
  ],
  "replay_ledger": [                // 可选：回放前账本（通常为已消费票据）
    {"ticket_id": "T-OLD", "consumer_connection_id": "C-PRIOR", "seq": 0}
  ],
  "committed_idempotency": {"key-done": {"connection_id": "C-OLD", "commit_seq": 0}},
  "events": [ /* ≤26，seq 全局唯一升序回放 */ ]
}
```

`cert_conclusions.<id>.conclusion` 取值：`valid` / `expired` / `revoked` /
`untrusted_issuer` / `hostname_mismatch` / `malformed`（后五种门禁拒绝）。

事件类型与关键字段：

| type | 关键字段 | 判定作用 |
| --- | --- | --- |
| `client_hello` | `connection_id`,`seq`,`client_protocols[]`,`client_cipher_groups[]`,`client_alpn[]`,`ticket_id?`,`early_data_offered?` | 协商代数输入；每连接至多 1 条 |
| `resumption_check` | `ticket_id?`（缺省取 CH 的），`claimed_conclusion`（`"ok"` 或失败码） | 独立复核票据绑定 + 账本；与声称结论比对 |
| `server_hello` | `selected_protocol`,`selected_cipher_group`,`selected_alpn`,`handshake_mode`(`full`/`resumed`),`ticket_id?` | 记录选择合规校验；恢复分支按实际选择复核摘要；触发回退标记 |
| `certificate` | `cert_id`（必须在 `cert_conclusions` 中） | 预校验结论门禁 |
| `early_data` | `ticket_id?`，`items[]:{idempotency_key?,payload?,bytes?}` | 逐项四门审计、缓冲/隔离 |
| `client_finished` / `server_finished` | `proof`:`"valid"`/`"invalid"`（或 `proof_valid` 布尔） | 双方完成证明；无效即致命 |
| `ticket_issue` | `ticket_id`（须已在 `tickets` 中） | 记录新票据签发时间线 |

结构/上限非法时 CLI 以退出码 2 报错并打印原因；回放判定本身不抛异常，
全部结论落在报告中。

## 输出报告要点

JSON 报告顶层：`summary`（计数）、`connections[]`（每连接 `state`、
`first_failure`、`negotiation`、`recorded_selection`、`selection_validation_codes`、
`certificate`、`resumption.checks`、`completion_proofs`、`recovery`、`early_data[]`、
`timeline`）、`early_data_audit[]`（四门 gate 明细 + disposition）、
`ledger_final` / `ledger_trace`、`idempotency_committed`、`consistent_updates[]`、
`findings[]`、`event_trace`、`ticket_catalog`。

连接终态取值：

- `COMPLETED_FULL_HANDSHAKE` — 完整握手成功；
- `COMPLETED_RESUMED` — 票据恢复握手成功（无早期数据交付）；
- `COMPLETED_FULL_AFTER_RESUME_FAILURE` — 合规恢复失败后回退完整握手成功（首失败保留）；
- `EARLY_DATA_DELIVERED` — 恢复 + 早期数据经双方证明后交付，票据已原子消费；
- `FAILED` — 存在致命判定（选择违规/证书/完成证明/票据重放/证明缺失等）。

## 设计边界

- 本工具是**记录判定器**而非 TLS 协议实现：密码学握手字段以符号条目与结论表示，
  不验证真实 Finished MAC、证书链或票据密钥；这些由测试数据以
  “预校验结论 / proof”形式供应，判定器负责按策略与绑定关系做安全裁决。
- 回放时钟是事件 `seq` 的全序；票据有效期、账本竞争均以此确定性顺序为准，
  不使用墙钟，保证离线可复现。
- 若审查员有真实抓包解码后的同构 JSON，只需按上述契约映射字段即可直接回放。
