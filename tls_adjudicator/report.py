"""报告序列化与审查员可读的 Markdown 渲染。"""

from __future__ import annotations

import json
from typing import Any


def to_json(report: dict[str, Any], *, indent: int = 2) -> str:
    return json.dumps(report, indent=indent, ensure_ascii=False, sort_keys=False)


def _gate_line(gates: dict) -> str:
    parts = []
    for name in ("ticket", "ledger", "protocol", "idempotency"):
        g = gates.get(name, {})
        if g.get("pass"):
            parts.append(f"{name}=PASS")
        else:
            parts.append(f"{name}=FAIL({g.get('code')})")
    return " ".join(parts)


def render_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = []
    lines.append(f"# 握手记录判定报告 · {report['case_id']}")
    if report.get("case_description"):
        lines.append("")
        lines.append(f"> {report['case_description']}")
    lines.append("")
    lines.append(f"- 判定器版本：{report['version']}（离线符号回放，时钟=事件 seq 升序）")
    lines.append(f"- 上限：连接 {report['limits']['max_connections']} / "
                 f"事件 {report['limits']['max_events']} / 票据 {report['limits']['max_tickets']}")
    lines.append("")
    lines.append("## 1. 汇总")
    lines.append("")
    lines.append("| 指标 | 值 |")
    lines.append("| --- | --- |")
    rows = [
        ("连接总数", s["connections_total"]),
        ("失败连接", s["connections_failed"]),
        ("完整握手成功", s["completed_full"]),
        ("恢复握手成功", s["completed_resumed"]),
        ("恢复失败后完整回退成功", s["completed_via_full_fallback"]),
        ("早期数据交付连接", s["early_data_delivered_connections"]),
        ("早期数据项 / 已交付 / 隔离 / 丢弃",
         f"{s['early_data_items_total']} / {s['early_data_delivered']} / "
         f"{s['early_data_isolated']} / {s['early_data_discarded']}"),
        ("已消费票据", ", ".join(s["tickets_consumed"]) or "—"),
        ("一致结果更新（交付+票据消费）", s["consistent_result_updates"]),
        ("判定发现条数", s["findings_total"]),
    ]
    for k, v in rows:
        lines.append(f"| {k} | {v} |")
    lines.append("")

    lines.append("## 2. 逐连接状态与首个失败理由")
    lines.append("")
    lines.append("| 连接 | 终态 | 握手模式 | 回退 | 首个失败（seq / 码） |")
    lines.append("| --- | --- | --- | --- | --- |")
    for c in report["connections"]:
        ff = c["first_failure"]
        if ff:
            ff_txt = f"seq={ff['seq']} `{ff['code']}`" + ("（可恢复）" if ff["recoverable"] else "（致命）")
        else:
            ff_txt = "无"
        lines.append(
            f"| `{c['connection_id']}` | **{c['state']}** | {c['handshake_mode'] or '—'} | "
            f"{'是' if c['fell_back_to_full_handshake'] else '否'} | {ff_txt} |")
    lines.append("")

    for c in report["connections"]:
        lines.append(f"### 连接 `{c['connection_id']}` — {c['state']}")
        lines.append("")
        neg = c.get("negotiation") or {}
        lines.append("**协商结果**")
        lines.append("")
        lines.append(f"- 协议代数：`{neg.get('protocol')}`；加密套件组：`{neg.get('cipher_group')}`；"
                     f"ALPN：`{neg.get('alpn')}`")
        if neg.get("failures"):
            lines.append(f"- 协商失败码：{', '.join(neg['failures'])}")
        rs = c.get("recorded_selection")
        if rs:
            lines.append(f"- 记录选择：协议 `{rs.get('selected_protocol')}` / "
                         f"套件 `{rs.get('selected_cipher_group')}` / "
                         f"ALPN `{rs.get('selected_alpn')}` / 模式 `{rs.get('handshake_mode')}`"
                         + (f" / 票据 `{rs.get('ticket_id')}`" if rs.get("ticket_id") else ""))
        if c["selection_validation_codes"]:
            lines.append(f"- 选择校验码：{', '.join(c['selection_validation_codes'])}")
        cert = c.get("certificate")
        if cert:
            lines.append(f"- 预校验证书：`{cert['cert_id']}` 结论 `{cert['conclusion']}` "
                         f"→ {'接受' if cert['accepted'] else '门禁拒绝'}")
        rc = c.get("resumption")
        if rc:
            lines.append(f"- 恢复复核：票据 `{rc['ticket_id']}`；记录声称 `{rc['recorded_conclusion']}`；"
                         f"独立复核 **{rc['adjudicated']}**"
                         + (f"（`{rc['adjudicated_code']}`）" if rc.get("adjudicated_code") else ""))
            for name, chk in rc["checks"].items():
                mark = "✅" if chk.get("pass") else "❌"
                extra = f" — {chk.get('detail')}" if chk.get("detail") else ""
                lines.append(f"  - {mark} {name}: {chk.get('code') or 'pass'}{extra}")
        proofs = c["completion_proofs"]
        cf = proofs.get("client_finished")
        sf = proofs.get("server_finished")
        lines.append(
            f"- 完成证明：客户端 "
            f"{'seq=' + str(cf['seq']) + (' 有效' if cf['valid'] else ' 无效') if cf else '缺失'}"
            f"；服务端 "
            f"{'seq=' + str(sf['seq']) + (' 有效' if sf['valid'] else ' 无效') if sf else '缺失'}"
            f"；双方齐备且有效：{proofs['both_valid']}")
        if c["first_failure"]:
            ff = c["first_failure"]
            lines.append("")
            lines.append(f"> **确定性首个失败理由**：seq={ff['seq']} @ {ff['event_type']} "
                         f"→ `{ff['code']}` — {ff['message']}")
        if c["recovery"]:
            r = c["recovery"]
            lines.append(f"> **恢复路径**：`{r['from_code']}` → 于 seq={r['at_seq']} "
                         f"切回 `{r['via']}`（策略允许回退={r['policy_allows_fallback']}）")
        lines.append("")
        if c["early_data"]:
            lines.append("**早期数据审计项**")
            lines.append("")
            lines.append("| 审计 ID | seq | 幂等键 | 票据 | 判定 | 处置 | 四门 | 失败码 |")
            lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
            for a in c["early_data"]:
                lines.append(
                    f"| `{a['audit_id']}` | {a['seq']} | `{a['idempotency_key'] or '—'}` | "
                    f"`{a['ticket_id'] or '—'}` | {a['decision']} | `{a['disposition']}` | "
                    f"{_gate_line(a['gates'])} | {a['failure_code'] or '—'} |")
            lines.append("")

    lines.append("## 3. 早期数据审计（全量）")
    lines.append("")
    if not report["early_data_audit"]:
        lines.append("（本用例无早期数据事件）")
    else:
        lines.append("| 审计 ID | 连接 | seq | 幂等键 | 判定 | 最终处置 | 交付 seq | 失败码 |")
        lines.append("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for a in report["early_data_audit"]:
            lines.append(
                f"| `{a['audit_id']}` | `{a['connection_id']}` | {a['seq']} | "
                f"`{a['idempotency_key'] or '—'}` | {a['decision']} | `{a['disposition']}` | "
                f"{a['delivered_at_seq'] or '—'} | {a['failure_code'] or '—'} |")
    lines.append("")

    lines.append("## 4. 一致结果更新（业务交付 ↔ 票据消费）")
    lines.append("")
    if not report["consistent_updates"]:
        lines.append("（无成功交付，故无票据消费提交）")
    else:
        for u in report["consistent_updates"]:
            lines.append(f"- **{u['update_id']}** @ seq={u['seq']}，连接 `{u['connection_id']}`，"
                         f"atomic={u['atomic']}，边界：{u['boundary']}")
            lines.append(f"  - 交付审计项：{', '.join(u['delivery_audit_ids'])}")
            if u["ticket_consumption"]:
                tc = u["ticket_consumption"]
                lines.append(f"  - 票据消费：`{tc['ticket_id']}` {tc['from_state']}→{tc['to_state']} "
                             f"（预留 seq={tc['reserve_seq']}，提交 seq={tc['consume_seq']}）")
            if u["idempotency_committed_keys"]:
                lines.append(f"  - 幂等键提交：{', '.join('`' + k + '`' for k in u['idempotency_committed_keys'])}")
    lines.append("")

    lines.append("## 5. 防重放账本最终状态与流转")
    lines.append("")
    if not report["ledger_final"]:
        lines.append("（无票据进入账本）")
    else:
        lines.append("| 票据 | 最终状态 | 持有/消费连接 | seq | 来源 |")
        lines.append("| --- | --- | --- | --- | --- |")
        for tid, e in report["ledger_final"].items():
            lines.append(f"| `{tid}` | `{e['state']}` | `{e.get('connection_id') or '—'}` | "
                         f"{e.get('seq')} | {e.get('origin')} |")
    lines.append("")
    for tr in report.get("ledger_trace", []):
        lines.append(f"- seq={tr['seq']} `{tr['ticket_id']}` {tr['transition']} "
                     f"by `{tr.get('connection_id')}` — {tr['reason']}")
    lines.append("")

    lines.append("## 6. 判定发现（按 seq）")
    lines.append("")
    if not report["findings"]:
        lines.append("（无异常发现）")
    else:
        lines.append("| seq | 连接 | 事件 | 代码 | 可恢复 | 说明 |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for f in report["findings"]:
            lines.append(
                f"| {f['seq']} | `{f['connection_id']}` | {f['event_type']} | `{f['code']}` | "
                f"{'是' if f['recoverable'] else '否'} | {f['message']} |")
    lines.append("")
    return "\n".join(lines)
