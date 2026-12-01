"""确定性离线回放引擎。

判定顺序（全局事件按 ``seq`` 升序回放，保证同一记录任何时候重放结果一致）：

1. 输入上限与结构校验（≤4 连接 / ≤26 事件 / ≤6 票据）。
2. client_hello：用策略与双方宣告集合做确定性协商代数。
3. resumption_check：独立复核票据范围（存在/有效期/原服务/ALPN/配置摘要）
   与防重放账本；记录声称结论与复核结论不一致时另记冲突发现。
4. server_hello：校验记录选择是否属于双方允许交集且满足本服务最低配置；
   恢复分支还要用“实际记录选择”复核票据绑定。
5. certificate：应用供应的预校验证书结论门禁。
6. early_data：票据 / 防重放账本 / 协议配置 / 业务幂等四门全部通过才进入缓冲，
   否则逐项隔离并给出审计项。
7. client_finished / server_finished：双方完成证明（可按任意顺序出现）。
8. 收尾：双方证明齐备且无致命判定时，把缓冲早期数据提升为业务交付，
   并在**同一个一致结果更新**中把票据预留转为消费、提交幂等键；
   连接失败则缓冲内容一律不得交付，并回滚票据预留。
"""

from __future__ import annotations

import copy
from typing import Any

from .model import (
    CERT_CONCLUSIONS,
    LEDGER_AVAILABLE,
    LEDGER_CONSUMED,
    LEDGER_RESERVED,
    LIMITS,
    STATE_COMPLETED_FALLBACK,
    STATE_COMPLETED_FULL,
    STATE_COMPLETED_RESUMED,
    STATE_EARLY_DATA_DELIVERED,
    STATE_FAILED,
    DISP_ACCEPTED_BUFFERED,
    DISP_DELIVERED,
    DISP_DISCARDED,
    DISP_ISOLATED_GATE,
    AdjudicatorError,
    failure_message,
    is_recoverable,
)
from .policy import canonical_digest_payload, negotiate, validate_policy, validate_recorded_selection

KNOWN_EVENT_TYPES = {
    "client_hello",
    "resumption_check",
    "server_hello",
    "certificate",
    "early_data",
    "client_finished",
    "server_finished",
    "ticket_issue",
}


class ReplayEngine:
    def __init__(self, case: dict[str, Any]):
        if not isinstance(case, dict):
            raise AdjudicatorError("用例根必须是 JSON 对象")
        self.case = case
        self.case_id = case.get("case_id", "<unnamed>")
        self.policy = case.get("policy")
        if not isinstance(self.policy, dict):
            raise AdjudicatorError("用例缺少 policy 对象")
        validate_policy(self.policy)
        self._validate_shape()

        self.tickets: dict[str, dict] = {
            t["ticket_id"]: copy.deepcopy(t) for t in case.get("tickets", [])
        }

        # 防重放账本：ticket_id -> 账本条目。初始条目代表回放前的历史消费。
        self.ledger: dict[str, dict] = {}
        for entry in case.get("replay_ledger", []) or []:
            tid = entry["ticket_id"]
            if tid not in self.tickets:
                raise AdjudicatorError(f"replay_ledger 引用了未在 tickets 中供应的票据: {tid}")
            self.ledger[tid] = {
                "ticket_id": tid,
                "state": LEDGER_CONSUMED,
                "connection_id": entry.get("consumer_connection_id"),
                "seq": entry.get("seq", 0),
                "origin": "initial_ledger",
            }

        # 业务幂等账本：已提交执行的幂等键。
        self.idem_committed: dict[str, dict] = {}
        committed = case.get("committed_idempotency") or {}
        if isinstance(committed, dict):
            for key, meta in committed.items():
                self.idem_committed[key] = dict(meta) if isinstance(meta, dict) else {"connection_id": meta}
        elif isinstance(committed, list):
            for item in committed:
                self.idem_committed[item["key"]] = {
                    "connection_id": item.get("connection_id"), "commit_seq": item.get("seq", 0),
                }

        self.events: list[dict] = sorted(case["events"], key=lambda e: e["seq"])
        self.conns: dict[str, dict] = {}
        self.audit: list[dict] = []
        self.findings: list[dict] = []
        self.consistent_updates: list[dict] = []
        self.ledger_trace: list[dict] = []
        self.event_trace: list[dict] = []
        self.issued_tickets: list[dict] = []
        self._audit_seq = 0

    # ------------------------------------------------------------------ 校验
    def _validate_shape(self) -> None:
        if not isinstance(self.case.get("events"), list) or not self.case["events"]:
            raise AdjudicatorError("用例必须包含非空 events 数组")
        if len(self.case["events"]) > LIMITS["max_events"]:
            raise AdjudicatorError(
                f"事件数 {len(self.case['events'])} 超过上限 {LIMITS['max_events']}")
        tickets = self.case.get("tickets", [])
        if not isinstance(tickets, list):
            raise AdjudicatorError("tickets 必须是数组")
        if len(tickets) > LIMITS["max_tickets"]:
            raise AdjudicatorError(
                f"票据数 {len(tickets)} 超过上限 {LIMITS['max_tickets']}")
        seen_ticket = set()
        for t in tickets:
            for field in ("ticket_id", "bound_service", "bound_alpn", "bound_config_digest"):
                if not t.get(field):
                    raise AdjudicatorError(f"票据缺少字段 {field}: {t!r}")
            if t["ticket_id"] in seen_ticket:
                raise AdjudicatorError(f"票据 id 重复: {t['ticket_id']}")
            seen_ticket.add(t["ticket_id"])

        seqs: set[int] = set()
        conn_ids: set[str] = set()
        for ev in self.case["events"]:
            if not isinstance(ev, dict):
                raise AdjudicatorError("事件必须是对象")
            etype = ev.get("type")
            if etype not in KNOWN_EVENT_TYPES:
                raise AdjudicatorError(f"未知事件类型: {etype!r}")
            seq = ev.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
                raise AdjudicatorError(f"事件 seq 必须是非负整数: {ev!r}")
            if seq in seqs:
                raise AdjudicatorError(f"事件 seq 重复: {seq}")
            seqs.add(seq)
            cid = ev.get("connection_id")
            if not isinstance(cid, str) or not cid:
                raise AdjudicatorError(f"事件缺少 connection_id: seq={seq}")
            conn_ids.add(cid)

        if len(conn_ids) > LIMITS["max_connections"]:
            raise AdjudicatorError(
                f"连接数 {len(conn_ids)} 超过上限 {LIMITS['max_connections']}: {sorted(conn_ids)}")

        certs = self.case.get("cert_conclusions", {})
        if not isinstance(certs, dict):
            raise AdjudicatorError("cert_conclusions 必须是对象")
        for ev in self.case["events"]:
            if ev["type"] == "certificate":
                cid_cert = ev.get("cert_id")
                if cid_cert not in certs:
                    raise AdjudicatorError(
                        f"certificate 事件 seq={ev['seq']} 引用了未供应预校验结论的证书: {cid_cert}")
                if certs[cid_cert].get("conclusion") not in CERT_CONCLUSIONS:
                    raise AdjudicatorError(
                        f"证书 {cid_cert} 的结论非法: {certs[cid_cert].get('conclusion')!r}")

    # ------------------------------------------------------------- 连接状态
    def _conn(self, cid: str) -> dict:
        if cid not in self.conns:
            self.conns[cid] = {
                "connection_id": cid,
                "seqs": [],
                "ch": None,
                "rc": None,
                "sh": None,
                "cert_event": None,
                "finished": {"client": None, "server": None},
                "mode": None,                 # "full" / "resumed"（记录的握手模式）
                "fallback": False,
                "resume_accepted": False,
                "resume_rejected_code": None,
                "negotiation": None,
                "selection_codes": [],
                "cert": None,
                "resumption": None,
                "first_failure": None,
                "fatal": False,
                "recovery": None,
                "buffered": [],               # 已接受缓冲的审计 id
                "isolated": [],               # 被隔离的审计 id
                "batch_keys": set(),
                "held_ticket": None,
                "timeline": [],
            }
        return self.conns[cid]

    def _add_finding(self, c: dict, code: str, seq: int, event_type: str,
                     detail: str | None = None, *, first_for_conn: bool) -> dict:
        rec = {
            "seq": seq,
            "connection_id": c["connection_id"],
            "event_type": event_type,
            "code": code,
            "message": failure_message(code, detail),
            "recoverable": is_recoverable(code),
            "first_failure_for_connection": first_for_conn,
            "detail": detail,
        }
        self.findings.append(rec)
        return rec

    def record_failure(self, c: dict, code: str, seq: int, event_type: str,
                       detail: str | None = None, *, connection_fatal: bool | None = None) -> dict:
        """记录一次判定失败。

        ``connection_fatal`` 为 None 时按失败码表的 recoverable 属性决定是否
        把连接标记为致命；早期数据逐项门禁失败可显式传 False——该项隔离即可，
        不连带杀死握手与同连接其他已合法缓冲的项。票据账本重放类始终致命。
        """
        first = c["first_failure"] is None
        if first:
            c["first_failure"] = {
                "code": code,
                "message": failure_message(code, detail),
                "seq": seq,
                "event_type": event_type,
                "detail": detail,
                "recoverable": is_recoverable(code),
            }
        fatal = (not is_recoverable(code)) if connection_fatal is None else connection_fatal
        if fatal:
            c["fatal"] = True
        self._add_finding(c, code, seq, event_type, detail, first_for_conn=first)
        return c["first_failure"]

    def _timeline(self, c: dict, seq: int, etype: str, decision: str, code: str | None = None):
        c["timeline"].append({"seq": seq, "type": etype, "decision": decision, "code": code})

    # ------------------------------------------------------------- 账本
    def ledger_admit(self, tid: str | None, cid: str) -> tuple[bool, str | None, str | None, str]:
        """防重放账本准入判定（不产生状态变更）。"""
        if not tid or tid not in self.tickets:
            return False, "TICKET_UNKNOWN", "票据未供应", LEDGER_AVAILABLE
        entry = self.ledger.get(tid)
        state = entry["state"] if entry else LEDGER_AVAILABLE
        if state == LEDGER_CONSUMED:
            return False, "TICKET_REPLAY_CONSUMED", (
                f"票据已由连接 {entry.get('connection_id')} 在 seq={entry.get('seq')} 消费"), state
        if state == LEDGER_RESERVED and entry.get("connection_id") != cid:
            return False, "TICKET_REPLAY_IN_FLIGHT", (
                f"票据已被连接 {entry.get('connection_id')} 在 seq={entry.get('seq')} 预留"), state
        return True, None, None, state

    def ledger_reserve(self, tid: str, cid: str, seq: int) -> None:
        entry = self.ledger.get(tid)
        if entry is None or entry["state"] == LEDGER_AVAILABLE:
            self.ledger[tid] = {
                "ticket_id": tid, "state": LEDGER_RESERVED,
                "connection_id": cid, "seq": seq, "origin": "early_data_claim",
            }
            self.ledger_trace.append({
                "seq": seq, "ticket_id": tid, "transition": f"{LEDGER_AVAILABLE}->{LEDGER_RESERVED}",
                "connection_id": cid, "reason": "early_data_all_gates_passed",
            })
        # 同一连接重复接受早期数据时保持自身预留，不重复记 trace。

    def ledger_commit(self, tid: str, cid: str, reserve_seq: int, commit_seq: int) -> None:
        self.ledger[tid] = {
            "ticket_id": tid, "state": LEDGER_CONSUMED,
            "connection_id": cid, "seq": commit_seq,
            "reserve_seq": reserve_seq, "origin": "atomic_delivery_commit",
        }
        self.ledger_trace.append({
            "seq": commit_seq, "ticket_id": tid,
            "transition": f"{LEDGER_RESERVED}->{LEDGER_CONSUMED}",
            "connection_id": cid, "reason": "delivery_and_ticket_consumption_atomic_commit",
        })

    def ledger_rollback(self, tid: str, cid: str, seq: int, reason: str) -> None:
        entry = self.ledger.get(tid)
        if entry and entry["state"] == LEDGER_RESERVED and entry.get("connection_id") == cid:
            self.ledger[tid] = {
                "ticket_id": tid, "state": LEDGER_AVAILABLE,
                "connection_id": None, "seq": seq, "origin": "rollback_after_failure",
            }
            self.ledger_trace.append({
                "seq": seq, "ticket_id": tid,
                "transition": f"{LEDGER_RESERVED}->{LEDGER_AVAILABLE}",
                "connection_id": cid, "reason": reason,
            })

    # ------------------------------------------------------------- 票据复核
    def _binding_checks(self, tid: str, neg: dict | None, seq: int, cid: str,
                        *, recorded_selection: dict | None = None) -> dict:
        """对票据范围做逐项独立复核，返回 checks 明细与首个失败码。"""
        checks: dict[str, Any] = {}
        ticket = self.tickets.get(tid) if tid else None

        def gate(name: str, ok: bool, code: str | None = None, detail: str | None = None):
            checks[name] = {"pass": ok, "code": code, "detail": detail}
            return ok

        if ticket is None:
            gate("existence", False, "TICKET_UNKNOWN", f"ticket_id={tid!r}")
            gate("expiry", True)
            gate("service", True)
            gate("alpn", True)
            gate("config_digest", True)
            ledger_ok, lcode, ldetail, _ = self.ledger_admit(tid, cid)
            gate("ledger", ledger_ok, lcode, ldetail)
            return checks, "TICKET_UNKNOWN"

        gate("existence", True)

        expires = ticket.get("expires_seq")
        expired = isinstance(expires, int) and seq > expires
        gate("expiry", not expired, "TICKET_EXPIRED" if expired else None,
             f"seq={seq} expires_seq={expires}" if expired else None)

        svc_ok = ticket["bound_service"] == self.policy["service_id"]
        gate("service", svc_ok, None if svc_ok else "TICKET_SERVICE_MISMATCH",
             f"bound={ticket['bound_service']!r} policy={self.policy['service_id']!r}")

        sel = recorded_selection or {}
        cur_alpn = sel.get("selected_alpn") if recorded_selection else (neg or {}).get("alpn")
        cur_proto = sel.get("selected_protocol") if recorded_selection else (neg or {}).get("protocol")
        cur_cipher = sel.get("selected_cipher_group") if recorded_selection else (neg or {}).get("cipher_group")

        alpn_ok = ticket["bound_alpn"] == cur_alpn
        gate("alpn", alpn_ok, None if alpn_ok else "TICKET_ALPN_MISMATCH",
             f"bound={ticket['bound_alpn']!r} current={cur_alpn!r}")

        digest_ok = False
        digest_detail = None
        digest_code = "TICKET_CONFIG_DIGEST_MISMATCH"
        if cur_proto and cur_cipher:
            actual_digest = canonical_digest_payload(cur_proto, cur_cipher)
            digest_ok = actual_digest == ticket["bound_config_digest"]
            if not digest_ok:
                digest_detail = f"bound={ticket['bound_config_digest']} actual={actual_digest} " \
                                f"({cur_proto}/{cur_cipher})"
        else:
            digest_detail = "当前协商缺少协议或套件组，无法计算配置摘要"
        gate("config_digest", digest_ok, None if digest_ok else digest_code, digest_detail)

        ledger_ok, lcode, ldetail, _ = self.ledger_admit(tid, cid)
        gate("ledger", ledger_ok, lcode, ldetail)

        order = ["expiry", "service", "alpn", "config_digest", "ledger"]
        for name in order:
            chk = checks[name]
            if not chk["pass"]:
                return checks, chk["code"]
        return checks, None

    # ------------------------------------------------------------- 事件处理
    def run(self) -> dict:
        for ev in self.events:
            self._dispatch(ev)
        self._finalize()
        return self.build_report()

    def _dispatch(self, ev: dict) -> None:
        cid = ev["connection_id"]
        c = self._conn(cid)
        c["seqs"].append(ev["seq"])
        handler = {
            "client_hello": self._on_client_hello,
            "resumption_check": self._on_resumption_check,
            "server_hello": self._on_server_hello,
            "certificate": self._on_certificate,
            "early_data": self._on_early_data,
            "client_finished": self._on_finished,
            "server_finished": self._on_finished,
            "ticket_issue": self._on_ticket_issue,
        }[ev["type"]]
        outcome_code = handler(c, ev)
        self.event_trace.append({
            "seq": ev["seq"], "connection_id": cid, "type": ev["type"],
            "outcome": outcome_code or "ok",
        })

    def _on_client_hello(self, c: dict, ev: dict) -> str | None:
        if c["ch"] is not None:
            self.record_failure(c, "CASE_SCHEMA_INVALID", ev["seq"], ev["type"],
                                "同一连接出现多个 client_hello")
            return "CASE_SCHEMA_INVALID"
        c["ch"] = ev
        neg = negotiate(self.policy, ev)
        c["negotiation"] = {
            "protocol": neg.protocol,
            "cipher_group": neg.cipher_group,
            "alpn": neg.alpn,
            "failures": neg.failures,
            "protocol_common": neg.protocol_common,
            "cipher_common": neg.cipher_common,
            "alpn_common": neg.alpn_common,
        }
        if neg.failures:
            # 协商集合本身无合法选择：首个协商失败码即该连接的确定性首失败。
            self.record_failure(c, neg.failures[0], ev["seq"], ev["type"],
                                "双方允许集合与服务最低配置无交集")
            self._timeline(c, ev["seq"], ev["type"], "rejected", neg.failures[0])
            return neg.failures[0]
        self._timeline(c, ev["seq"], ev["type"], "negotiated", None)
        return None

    def _on_resumption_check(self, c: dict, ev: dict) -> str | None:
        if c["ch"] is None:
            raise AdjudicatorError(f"seq={ev['seq']} 的 resumption_check 前缺少 client_hello")
        tid = ev.get("ticket_id") or c["ch"].get("ticket_id")
        claimed = ev.get("claimed_conclusion", "ok")
        checks, code = self._binding_checks(tid, c["negotiation"], ev["seq"], c["connection_id"])
        adjudicated = "accepted" if code is None else "rejected"
        c["rc"] = ev
        c["resumption"] = {
            "seq": ev["seq"],
            "ticket_id": tid,
            "recorded_conclusion": claimed,
            "adjudicated": adjudicated,
            "adjudicated_code": code,
            "checks": checks,
        }

        # 记录声称结论与独立复核结论的一致性（记录完整性发现）。
        claimed_ok = claimed == "ok"
        if claimed_ok != (code is None):
            conflict_detail = f"记录声称={claimed!r}；独立复核={adjudicated}" + (f":{code}" if code else "")
            self._add_finding(c, "RESUME_CLAIM_CONFLICT", ev["seq"], ev["type"],
                               conflict_detail, first_for_conn=False)

        if code is not None:
            c["resume_rejected_code"] = code
            self.record_failure(c, code, ev["seq"], ev["type"],
                                "恢复校验独立复核未通过")
            self._timeline(c, ev["seq"], ev["type"], "rejected", code)
            return code
        c["resume_accepted"] = True
        self._timeline(c, ev["seq"], ev["type"], "accepted", None)
        return None

    def _on_server_hello(self, c: dict, ev: dict) -> str | None:
        if c["ch"] is None:
            raise AdjudicatorError(f"seq={ev['seq']} 的 server_hello 前缺少 client_hello")
        c["sh"] = ev
        neg_obj = negotiate(self.policy, c["ch"])
        codes = validate_recorded_selection(self.policy, c["ch"], ev, neg_obj)
        c["selection_codes"] = codes

        mode = ev.get("handshake_mode")
        c["mode"] = mode

        # 恢复分支：用“实际记录选择”复核票据绑定（防止记录选择与票据配置脱节）。
        if mode == "resumed":
            tid = ev.get("ticket_id") or c["ch"].get("ticket_id")
            _checks, bind_code = self._binding_checks(
                tid, None, ev["seq"], c["connection_id"], recorded_selection=ev)
            if bind_code is not None and bind_code in (
                "TICKET_ALPN_MISMATCH", "TICKET_CONFIG_DIGEST_MISMATCH",
                "TICKET_SERVICE_MISMATCH", "TICKET_EXPIRED", "TICKET_UNKNOWN",
                "TICKET_REPLAY_CONSUMED", "TICKET_REPLAY_IN_FLIGHT",
            ):
                codes.append(bind_code)

        first_code = codes[0] if codes else None
        if first_code:
            self.record_failure(c, first_code, ev["seq"], ev["type"],
                                "记录的服务端选择未通过策略/绑定校验")
            self._timeline(c, ev["seq"], ev["type"], "violation", first_code)
        else:
            self._timeline(c, ev["seq"], ev["type"], "selected", None)

        # 合规恢复失败 → 切回完整握手的回退标记。
        if mode == "full" and c["resume_rejected_code"] is not None:
            c["fallback"] = True
            c["recovery"] = {
                "from_code": c["resume_rejected_code"],
                "via": "full_handshake",
                "at_seq": ev["seq"],
                "policy_allows_fallback": bool(self.policy.get("ticket", {}).get("allow_fallback", True)),
            }
        if mode == "full" and c["resume_rejected_code"] is None and c["rc"] is None:
            # 本来就是完整握手（无票据恢复尝试）。
            pass
        return first_code

    def _on_certificate(self, c: dict, ev: dict) -> str | None:
        cert_id = ev["cert_id"]
        conclusion = self.case["cert_conclusions"][cert_id]["conclusion"]
        _message, accepted = CERT_CONCLUSIONS[conclusion]
        c["cert_event"] = ev
        c["cert"] = {"cert_id": cert_id, "conclusion": conclusion, "accepted": accepted,
                     "supplied": self.case["cert_conclusions"][cert_id]}
        if not accepted:
            self.record_failure(c, "CERT_INVALID", ev["seq"], ev["type"],
                                f"预校验证书结论={conclusion}")
            self._timeline(c, ev["seq"], ev["type"], "rejected", f"CERT_INVALID:{conclusion}")
            return "CERT_INVALID"
        self._timeline(c, ev["seq"], ev["type"], "valid", None)
        return None

    def _on_early_data(self, c: dict, ev: dict) -> str | None:
        ed_policy = self.policy.get("early_data", {}) or {}
        require_key = ed_policy.get("require_idempotency_key", True)
        max_bytes = ed_policy.get("max_bytes")
        items = ev.get("items")
        if not isinstance(items, list) or not items:
            raise AdjudicatorError(f"seq={ev['seq']} 的 early_data 必须含非空 items 数组")

        event_first_code: str | None = None
        for idx, item in enumerate(items):
            audit_id = f"ED-{c['connection_id']}-{ev['seq']}-{idx}"
            tid = item.get("ticket_id") or ev.get("ticket_id") or (c["ch"] or {}).get("ticket_id")
            key = item.get("idempotency_key")
            payload = item.get("payload")
            nbytes = item.get("bytes")
            if nbytes is None:
                nbytes = len(payload.encode("utf-8")) if isinstance(payload, str) else 0

            gates: dict[str, Any] = {}

            # 门禁 1：票据存在、未过期、绑定原服务。
            ticket = self.tickets.get(tid) if tid else None
            if ticket is None:
                gates["ticket"] = {"pass": False, "code": "TICKET_UNKNOWN",
                                   "detail": f"ticket_id={tid!r}"}
                ticket_fail = "TICKET_UNKNOWN"
            else:
                t_checks, t_code = self._binding_checks(tid, c["negotiation"], ev["seq"],
                                                         c["connection_id"])
                # ticket 门禁只取存在/有效期/服务三项；ALPN/摘要归入 protocol 门禁。
                t_gate_ok = all(t_checks[k]["pass"] for k in ("existence", "expiry", "service"))
                gates["ticket"] = {
                    "pass": t_gate_ok,
                    "code": None if t_gate_ok else t_code,
                    "detail": {k: t_checks[k] for k in ("existence", "expiry", "service")},
                }
                ticket_fail = None if t_gate_ok else (t_code or "TICKET_UNKNOWN")

            # 门禁 2：防重放账本。
            ledger_ok, lcode, ldetail, lstate = self.ledger_admit(tid, c["connection_id"])
            gates["ledger"] = {"pass": ledger_ok, "code": lcode, "detail": ldetail,
                               "ledger_state": lstate}
            ledger_fail = None if ledger_ok else lcode

            # 门禁 3：协议代数 / 套件组 / ALPN 与票据安全配置摘要、服务最低配置一致。
            proto_detail: dict[str, Any] = {}
            proto_codes: list[str] = []
            sel = c["sh"] or {}
            cur_proto = sel.get("selected_protocol") if c["sh"] else (c["negotiation"] or {}).get("protocol")
            cur_cipher = sel.get("selected_cipher_group") if c["sh"] else (c["negotiation"] or {}).get("cipher_group")
            cur_alpn = sel.get("selected_alpn") if c["sh"] else (c["negotiation"] or {}).get("alpn")
            from .model import CIPHER_GROUPS, PROTOCOL_ALGEBRA
            if cur_proto not in PROTOCOL_ALGEBRA:
                proto_codes.append("SEL_PROTOCOL_UNKNOWN")
            elif PROTOCOL_ALGEBRA[cur_proto]["rank"] < PROTOCOL_ALGEBRA[self.policy["min_protocol"]]["rank"]:
                proto_codes.append("SEL_PROTOCOL_BELOW_MIN")
            if cur_cipher not in CIPHER_GROUPS:
                proto_codes.append("SEL_CIPHER_UNKNOWN")
            elif CIPHER_GROUPS[cur_cipher]["rank"] < self.policy["min_cipher_rank"]:
                proto_codes.append("SEL_CIPHER_BELOW_MIN")
            if ticket is not None:
                if ticket["bound_alpn"] != cur_alpn:
                    proto_codes.append("TICKET_ALPN_MISMATCH")
                    proto_detail["alpn"] = f"bound={ticket['bound_alpn']!r} current={cur_alpn!r}"
                digest = canonical_digest_payload(cur_proto, cur_cipher) if cur_proto and cur_cipher else None
                if digest != ticket["bound_config_digest"]:
                    proto_codes.append("TICKET_CONFIG_DIGEST_MISMATCH")
                    proto_detail["config_digest"] = f"bound={ticket['bound_config_digest']} actual={digest}"
            proto_ok = not proto_codes
            gates["protocol"] = {"pass": proto_ok,
                                 "code": proto_codes[0] if proto_codes else None,
                                 "detail": proto_detail or None,
                                 "checks": proto_codes}
            protocol_fail = proto_codes[0] if proto_codes else None

            # 门禁 4：业务可重复执行性（幂等键齐备、未提交、批内不重复）。
            idem_codes: list[str] = []
            if require_key and not key:
                idem_codes.append("IDEMPOTENCY_KEY_MISSING")
            elif key and key in self.idem_committed:
                idem_codes.append("IDEMPOTENCY_REPLAY")
            elif key and key in c["batch_keys"]:
                idem_codes.append("IDEMPOTENCY_DUPLICATE_IN_BATCH")
            gates["idempotency"] = {"pass": not idem_codes,
                                    "code": idem_codes[0] if idem_codes else None,
                                    "key": key}
            idem_fail = idem_codes[0] if idem_codes else None

            size_ok = max_bytes is None or (isinstance(nbytes, int) and nbytes <= max_bytes)
            size_code = None if size_ok else "ED_TOO_LARGE"

            gate_failures = [f for f in (ticket_fail, ledger_fail, protocol_fail,
                                         idem_fail, size_code) if f]
            accepted = not gate_failures

            audit = {
                "audit_id": audit_id,
                "seq": ev["seq"],
                "connection_id": c["connection_id"],
                "event_type": "early_data",
                "item_index": idx,
                "ticket_id": tid,
                "idempotency_key": key,
                "payload": payload,
                "bytes": nbytes,
                "size_within_policy": size_ok,
                "decision": "accepted" if accepted else "rejected",
                "disposition": DISP_ACCEPTED_BUFFERED if accepted else DISP_ISOLATED_GATE,
                "failure_code": None if accepted else gate_failures[0],
                "all_failure_codes": gate_failures,
                "gates": gates,
                "delivered_at_seq": None,
            }
            self.audit.append(audit)

            if accepted:
                self.ledger_reserve(tid, c["connection_id"], ev["seq"])
                c["held_ticket"] = tid
                c["buffered"].append(audit_id)
                if key:
                    c["batch_keys"].add(key)
                self._timeline(c, ev["seq"], "early_data", "buffered", audit_id)
            else:
                c["isolated"].append(audit_id)
                root = gate_failures[0]
                # 逐项门禁失败以审计隔离为处置；仅票据防重放账本命中升级为连接致命，
                # 幂等/范围类单项失败不连带废弃同连接其他合法缓冲项。
                item_fatal = root in ("TICKET_REPLAY_CONSUMED", "TICKET_REPLAY_IN_FLIGHT")
                self.record_failure(
                    c, root, ev["seq"], "early_data",
                    f"早期数据项 {audit_id} 四门未全部通过：{gate_failures}",
                    connection_fatal=item_fatal)
                self._timeline(c, ev["seq"], "early_data", "isolated", root)
                event_first_code = event_first_code or root

        return event_first_code

    def _on_finished(self, c: dict, ev: dict) -> str | None:
        side = "client" if ev["type"] == "client_finished" else "server"
        proof = ev.get("proof", ev.get("proof_conclusion", "valid"))
        valid = proof is True or proof == "valid" or ev.get("proof_valid") is True
        c["finished"][side] = {"seq": ev["seq"], "valid": valid, "proof": proof}
        if not valid:
            code = "FINISHED_PROOF_INVALID_CLIENT" if side == "client" else "FINISHED_PROOF_INVALID_SERVER"
            self.record_failure(c, code, ev["seq"], ev["type"],
                                f"{side} 完成证明校验结论={proof!r}")
            self._timeline(c, ev["seq"], ev["type"], "invalid_proof", code)
            return code
        self._timeline(c, ev["seq"], ev["type"], "proof_valid", None)
        return None

    def _on_ticket_issue(self, c: dict, ev: dict) -> str | None:
        tid = ev.get("ticket_id")
        if tid not in self.tickets:
            raise AdjudicatorError(f"seq={ev['seq']} ticket_issue 引用了未供应票据: {tid}")
        self.issued_tickets.append({"seq": ev["seq"], "connection_id": c["connection_id"],
                                    "ticket_id": tid})
        c["timeline"].append({"seq": ev["seq"], "type": "ticket_issue",
                              "decision": "issued", "code": tid})
        return None

    # ------------------------------------------------------------- 收尾提交
    def _finalize(self) -> None:
        max_seq = max(e["seq"] for e in self.events)
        for cid in sorted(self.conns):
            c = self.conns[cid]
            cf = c["finished"]["client"]
            sf = c["finished"]["server"]

            if cf is None:
                self.record_failure(c, "COMPLETION_PROOF_MISSING_CLIENT", max_seq,
                                    "finalize", "回放结束未见 client_finished")
            if sf is None:
                self.record_failure(c, "COMPLETION_PROOF_MISSING_SERVER", max_seq,
                                    "finalize", "回放结束未见 server_finished")

            both_proofs = bool(cf and sf and cf["valid"] and sf["valid"])
            commit_seq = max(
                (f["seq"] for f in (cf, sf) if f), default=max_seq)

            buffered_audits = [a for a in self.audit if a["audit_id"] in c["buffered"]]

            if c["fatal"] or not both_proofs:
                c["state"] = STATE_FAILED
                for a in buffered_audits:
                    a["disposition"] = DISP_DISCARDED
                if c["held_ticket"]:
                    self.ledger_rollback(
                        c["held_ticket"], cid, max_seq,
                        "connection_failed_before_both_completion_proofs")
                    c["held_ticket"] = None
                continue

            # 双方完成证明齐备：缓冲内容才允许成为业务交付。
            if buffered_audits:
                keys = [a["idempotency_key"] for a in buffered_audits if a["idempotency_key"]]
                tid = c["held_ticket"] or (buffered_audits[0]["ticket_id"])
                update = {
                    "update_id": f"RESULT-{cid}",
                    "seq": commit_seq,
                    "connection_id": cid,
                    "atomic": True,
                    "boundary": "both_client_and_server_finished_proofs_valid",
                    "delivery_audit_ids": [a["audit_id"] for a in buffered_audits],
                    "delivered_items": [
                        {"audit_id": a["audit_id"], "idempotency_key": a["idempotency_key"],
                         "payload": a["payload"], "bytes": a["bytes"]}
                        for a in buffered_audits
                    ],
                    "ticket_consumption": None,
                    "idempotency_committed_keys": keys,
                }
                for a in buffered_audits:
                    a["disposition"] = DISP_DELIVERED
                    a["delivered_at_seq"] = commit_seq
                if tid:
                    reserve_entry = self.ledger.get(tid)
                    reserve_seq = reserve_entry.get("seq", commit_seq) if reserve_entry else commit_seq
                    self.ledger_commit(tid, cid, reserve_seq, commit_seq)
                    update["ticket_consumption"] = {
                        "ticket_id": tid, "from_state": LEDGER_RESERVED,
                        "to_state": LEDGER_CONSUMED,
                        "reserve_seq": reserve_seq, "consume_seq": commit_seq,
                    }
                    c["held_ticket"] = None
                for key in keys:
                    self.idem_committed[key] = {"connection_id": cid, "commit_seq": commit_seq}
                self.consistent_updates.append(update)
                c["state"] = STATE_EARLY_DATA_DELIVERED
                continue

            if c["fallback"]:
                c["state"] = STATE_COMPLETED_FALLBACK
            elif c["mode"] == "resumed":
                c["state"] = STATE_COMPLETED_RESUMED
            else:
                c["state"] = STATE_COMPLETED_FULL

    # ------------------------------------------------------------- 报告
    def build_report(self) -> dict:
        conns_report = []
        for cid in sorted(self.conns):
            c = self.conns[cid]
            conn_audits = [a for a in self.audit if a["connection_id"] == cid]
            conns_report.append({
                "connection_id": cid,
                "state": c.get("state"),
                "handshake_mode": c["mode"],
                "fell_back_to_full_handshake": c["fallback"],
                "recovery": c["recovery"],
                "negotiation": c["negotiation"],
                "recorded_selection": (
                    {k: c["sh"].get(k) for k in
                     ("selected_protocol", "selected_cipher_group", "selected_alpn", "handshake_mode", "ticket_id")}
                    if c["sh"] else None),
                "selection_validation_codes": c["selection_codes"],
                "certificate": c["cert"],
                "resumption": c["resumption"],
                "completion_proofs": {
                    "client_finished": c["finished"]["client"],
                    "server_finished": c["finished"]["server"],
                    "both_valid": bool(c["finished"]["client"] and c["finished"]["server"]
                                       and c["finished"]["client"]["valid"]
                                       and c["finished"]["server"]["valid"]),
                },
                "first_failure": c["first_failure"],
                "early_data": conn_audits,
                "timeline": c["timeline"],
            })

        delivered = [a for a in self.audit if a["disposition"] == DISP_DELIVERED]
        isolated = [a for a in self.audit if a["disposition"] == DISP_ISOLATED_GATE]
        buffered = [a for a in self.audit if a["disposition"] == DISP_ACCEPTED_BUFFERED]
        discarded = [a for a in self.audit if a["disposition"] == DISP_DISCARDED]

        summary = {
            "connections_total": len(self.conns),
            "connections_failed": sum(1 for c in self.conns.values() if c.get("state") == STATE_FAILED),
            "completed_full": sum(1 for c in self.conns.values() if c.get("state") == STATE_COMPLETED_FULL),
            "completed_resumed": sum(1 for c in self.conns.values() if c.get("state") == STATE_COMPLETED_RESUMED),
            "completed_via_full_fallback": sum(
                1 for c in self.conns.values() if c.get("state") == STATE_COMPLETED_FALLBACK),
            "early_data_delivered_connections": sum(
                1 for c in self.conns.values() if c.get("state") == STATE_EARLY_DATA_DELIVERED),
            "early_data_items_total": len(self.audit),
            "early_data_delivered": len(delivered),
            "early_data_isolated": len(isolated),
            "early_data_buffered_pending": len(buffered),
            "early_data_discarded": len(discarded),
            "tickets_total_supplied": len(self.tickets),
            "tickets_consumed": sorted(
                tid for tid, e in self.ledger.items() if e["state"] == LEDGER_CONSUMED),
            "consistent_result_updates": len(self.consistent_updates),
            "findings_total": len(self.findings),
        }

        return {
            "tool": "tls-resume-handshake-adjudicator",
            "version": "1.0.0",
            "case_id": self.case_id,
            "case_description": self.case.get("description", ""),
            "replay_clock": "event_seq_ascending",
            "limits": LIMITS,
            "policy": self.policy,
            "summary": summary,
            "connections": conns_report,
            "early_data_audit": self.audit,
            "ledger_final": self.ledger,
            "ledger_trace": self.ledger_trace,
            "idempotency_committed": self.idem_committed,
            "consistent_updates": self.consistent_updates,
            "findings": self.findings,
            "event_trace": self.event_trace,
            "ticket_catalog": list(self.tickets.values()),
            "issued_tickets": self.issued_tickets,
        }


def replay_case(case: dict[str, Any]) -> dict:
    """便捷入口：回放一个已解析的用例 dict，返回报告 dict。"""
    return ReplayEngine(case).run()


def replay_json_text(text: str) -> dict:
    import json
    try:
        case = json.loads(text)
    except json.JSONDecodeError as exc:
        raise AdjudicatorError(f"用例 JSON 解析失败: {exc}") from exc
    return replay_case(case)
