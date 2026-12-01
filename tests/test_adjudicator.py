"""判定器测试套件：题目要求的四类构造场景 + 代数/账本/上限/确定性单测。

运行：
    python -B run_tests.py
或：
    python -B -m unittest discover -s tests -v
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tls_adjudicator.engine import ReplayEngine, replay_case  # noqa: E402
from tls_adjudicator.model import LIMITS, AdjudicatorError  # noqa: E402
from tls_adjudicator.policy import canonical_digest_payload, negotiate, validate_policy  # noqa: E402

CASES_DIR = ROOT / "cases"


def load_case(name: str) -> dict:
    return json.loads((CASES_DIR / name).read_text(encoding="utf-8"))


def run(name: str) -> dict:
    return replay_case(load_case(name))


POLICY = {
    "service_id": "svc-test",
    "min_protocol": "TLS1.2",
    "protocol_preference": ["TLS1.3", "TLS1.2"],
    "min_cipher_rank": 28,
    "cipher_preference": [
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_128_GCM_SHA256",
        "ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    ],
    "allowed_alpn": ["h2", "http/1.1"],
    "alpn_preference": ["h2", "http/1.1"],
    "require_alpn": True,
    "early_data": {"enabled": True, "max_items": 16, "max_bytes": 4096,
                   "require_idempotency_key": True},
    "ticket": {"ttl_events": 200, "allow_fallback": True},
}

D1 = canonical_digest_payload("TLS1.3", "TLS_AES_256_GCM_SHA384")


def ch(seq, cid, **over):
    ev = {"seq": seq, "connection_id": cid, "type": "client_hello",
          "client_protocols": ["TLS1.3", "TLS1.2"],
          "client_cipher_groups": ["TLS_AES_256_GCM_SHA384",
                                   "ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
          "client_alpn": ["h2", "http/1.1"]}
    ev.update(over)
    return ev


def fin(seq, cid, side, proof="valid"):
    return {"seq": seq, "connection_id": cid,
            "type": f"{side}_finished", "proof": proof}


def minimal_case(events, tickets=None, **over):
    case = {"case_id": "synthetic", "policy": POLICY,
            "cert_conclusions": {"cert-ok": {"conclusion": "valid"}},
            "tickets": tickets or [], "events": events}
    case.update(over)
    return case


def conn(report, cid):
    return next(c for c in report["connections"] if c["connection_id"] == cid)


def audit(report, aid):
    return next(a for a in report["early_data_audit"] if a["audit_id"] == aid)


class TestNegotiationAlgebra(unittest.TestCase):
    def test_preference_intersection_and_floor(self):
        neg = negotiate(POLICY, ch(1, "C1", client_alpn=["http/1.1"]))
        self.assertEqual(neg.protocol, "TLS1.3")
        self.assertEqual(neg.cipher_group, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(neg.alpn, "http/1.1")  # 服务偏好序中 h2 不在客户端集合

    def test_server_preference_wins_over_client_order(self):
        neg = negotiate(POLICY, ch(1, "C1",
                                    client_cipher_groups=["ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                                         "TLS_AES_256_GCM_SHA384"],
                                    client_alpn=["http/1.1", "h2"]))
        self.assertEqual(neg.cipher_group, "TLS_AES_256_GCM_SHA384")
        self.assertEqual(neg.alpn, "h2")

    def test_no_common_protocol(self):
        pol = dict(POLICY, protocol_preference=["TLS1.3"], min_protocol="TLS1.3")
        neg = negotiate(pol, ch(1, "C1", client_protocols=["TLS1.2"]))
        self.assertIn("NEG_NO_COMMON_PROTOCOL", neg.failures)
        self.assertIsNone(neg.protocol)

    def test_cipher_floor_blocks_weak_only_offer(self):
        neg = negotiate(POLICY, ch(1, "C1",
                                   client_cipher_groups=["RSA_WITH_3DES_EDE_CBC_SHA", "RC4_128_SHA"]))
        self.assertIn("NEG_NO_COMMON_CIPHER", neg.failures)

    def test_alpn_required(self):
        neg = negotiate(POLICY, ch(1, "C1", client_alpn=[]))
        self.assertIn("NEG_ALPN_NOT_OFFERED", neg.failures)

    def test_digest_deterministic_and_sensitive(self):
        self.assertEqual(D1, canonical_digest_payload("TLS1.3", "TLS_AES_256_GCM_SHA384"))
        self.assertNotEqual(D1, canonical_digest_payload("TLS1.2", "TLS_AES_256_GCM_SHA384"))
        self.assertNotEqual(D1, canonical_digest_payload("TLS1.3", "TLS_CHACHA20_POLY1305_SHA256"))

    def test_policy_self_contradiction_rejected(self):
        bad = dict(POLICY, min_protocol="TLS1.3", protocol_preference=["TLS1.2"])
        with self.assertRaises(AdjudicatorError):
            validate_policy(bad)


class TestRequiredScenarios(unittest.TestCase):
    def test_shipped_cases_within_limits(self):
        for path in sorted(CASES_DIR.glob("*.json")):
            case = json.loads(path.read_text(encoding="utf-8"))
            conns = {e["connection_id"] for e in case["events"]}
            self.assertLessEqual(len(conns), LIMITS["max_connections"], path.name)
            self.assertLessEqual(len(case["events"]), LIMITS["max_events"], path.name)
            self.assertLessEqual(len(case.get("tickets", [])), LIMITS["max_tickets"], path.name)

    def test_01_cross_protocol_ticket_fallback_and_isolation(self):
        r = run("01_ticket_cross_protocol.json")
        c = conn(r, "C1")
        self.assertEqual(c["state"], "COMPLETED_FULL_AFTER_RESUME_FAILURE")
        ff = c["first_failure"]
        self.assertEqual(ff["code"], "TICKET_ALPN_MISMATCH")
        self.assertEqual(ff["seq"], 2)
        self.assertTrue(ff["recoverable"])
        self.assertEqual(c["recovery"]["from_code"], "TICKET_ALPN_MISMATCH")
        self.assertEqual(c["recovery"]["via"], "full_handshake")
        self.assertTrue(c["completion_proofs"]["both_valid"])
        # 旧恢复分支早期数据被隔离，绝无交付/消费
        self.assertEqual(r["summary"]["early_data_isolated"], 1)
        self.assertEqual(r["summary"]["early_data_delivered"], 0)
        a = c["early_data"][0]
        self.assertEqual(a["disposition"], "isolated_gate_rejected")
        self.assertEqual(a["decision"], "rejected")
        self.assertEqual(a["failure_code"], "TICKET_ALPN_MISMATCH")
        self.assertFalse(a["gates"]["protocol"]["pass"])
        self.assertIsNone(a["delivered_at_seq"])
        self.assertEqual(r["consistent_updates"], [])
        self.assertNotIn("T-XP", r["ledger_final"])
        # 记录声称结论与复核一致，无冲突发现
        self.assertFalse(any(f["code"] == "RESUME_CLAIM_CONFLICT" for f in r["findings"]))

    def test_02_full_handshake_fallback_digest(self):
        r = run("02_full_handshake_fallback.json")
        c = conn(r, "C1")
        self.assertEqual(c["state"], "COMPLETED_FULL_AFTER_RESUME_FAILURE")
        self.assertEqual(c["first_failure"]["code"], "TICKET_CONFIG_DIGEST_MISMATCH")
        self.assertEqual(c["first_failure"]["seq"], 2)
        self.assertTrue(c["first_failure"]["recoverable"])
        self.assertEqual(c["recovery"]["at_seq"], 3)
        self.assertEqual([t["ticket_id"] for t in r["issued_tickets"]], ["T-NEW"])
        self.assertEqual(r["summary"]["consistent_result_updates"], 0)
        self.assertEqual(r["summary"]["early_data_items_total"], 0)
        # 新票据携带与当前协商一致的摘要
        t_new = next(t for t in r["ticket_catalog"] if t["ticket_id"] == "T-NEW")
        self.assertEqual(t_new["bound_config_digest"], D1)

    def test_03_two_connections_compete_for_one_ticket(self):
        r = run("03_ticket_contention.json")
        c1, c2 = conn(r, "C1"), conn(r, "C2")
        # 胜者
        self.assertEqual(c1["state"], "EARLY_DATA_DELIVERED")
        self.assertIsNone(c1["first_failure"])
        a1 = audit(r, "ED-C1-5-0")
        self.assertEqual(a1["disposition"], "delivered")
        self.assertEqual(a1["delivered_at_seq"], 12)
        self.assertTrue(all(g["pass"] for g in a1["gates"].values()))
        # 败者：即使双方完成证明都有效，重放仍是致命首失败
        self.assertEqual(c2["state"], "FAILED")
        self.assertEqual(c2["first_failure"]["code"], "TICKET_REPLAY_IN_FLIGHT")
        self.assertEqual(c2["first_failure"]["seq"], 6)
        self.assertFalse(c2["first_failure"]["recoverable"])
        self.assertTrue(c2["completion_proofs"]["both_valid"])
        a2 = audit(r, "ED-C2-8-0")
        self.assertEqual(a2["disposition"], "isolated_gate_rejected")
        self.assertEqual(a2["failure_code"], "TICKET_REPLAY_IN_FLIGHT")
        self.assertFalse(a2["gates"]["ledger"]["pass"])
        # 账本与原子一致更新
        self.assertEqual(r["ledger_final"]["T-RACE"]["state"], "consumed")
        self.assertEqual(r["ledger_final"]["T-RACE"]["connection_id"], "C1")
        self.assertEqual(r["ledger_final"]["T-RACE"]["seq"], 12)
        self.assertEqual(r["ledger_final"]["T-RACE"]["reserve_seq"], 5)
        self.assertEqual(len(r["consistent_updates"]), 1)
        u = r["consistent_updates"][0]
        self.assertTrue(u["atomic"])
        self.assertEqual(u["connection_id"], "C1")
        self.assertEqual(u["delivery_audit_ids"], ["ED-C1-5-0"])
        self.assertEqual(u["ticket_consumption"]["ticket_id"], "T-RACE")
        self.assertEqual(u["ticket_consumption"]["from_state"], "reserved")
        self.assertEqual(u["ticket_consumption"]["to_state"], "consumed")
        self.assertEqual(u["idempotency_committed_keys"], ["idem-c1-charge-001"])
        self.assertIn("idem-c1-charge-001", r["idempotency_committed"])
        # 败者记录声称 ok 与独立复核冲突，被如实标记
        self.assertTrue(any(f["connection_id"] == "C2"
                            and f["code"] == "RESUME_CLAIM_CONFLICT" for f in r["findings"]))
        self.assertEqual(r["summary"]["tickets_consumed"], ["T-RACE"])

    def test_04_two_connection_crosscheck(self):
        r = run("04_two_connection_crosscheck.json")
        ca, cb = conn(r, "C-A"), conn(r, "C-B")
        self.assertEqual(ca["state"], "COMPLETED_FULL_HANDSHAKE")
        self.assertIsNone(ca["first_failure"])
        self.assertEqual(ca["negotiation"]["alpn"], "http/1.1")
        self.assertEqual(cb["state"], "EARLY_DATA_DELIVERED")
        self.assertIsNone(cb["first_failure"])
        self.assertEqual(cb["negotiation"]["alpn"], "h2")
        a = audit(r, "ED-C-B-9-0")
        self.assertEqual(a["disposition"], "delivered")
        self.assertEqual(a["delivered_at_seq"], 11)
        self.assertEqual(r["ledger_final"]["T-B"]["state"], "consumed")
        self.assertEqual(len(r["consistent_updates"]), 1)
        self.assertEqual(r["summary"]["connections_failed"], 0)

    def test_05_failure_matrix_codes_and_rollback(self):
        r = run("05_failure_matrix.json")
        cd, ce, cf, cg = (conn(r, x) for x in ("C-D", "C-E", "C-F", "C-G"))
        self.assertEqual(cd["state"], "FAILED")
        self.assertEqual(cd["first_failure"]["code"], "SEL_CIPHER_BELOW_MIN")
        self.assertEqual(cd["first_failure"]["seq"], 2)

        self.assertEqual(ce["state"], "FAILED")
        self.assertEqual(ce["first_failure"]["code"], "CERT_INVALID")
        self.assertIn("expired", ce["first_failure"]["detail"])
        self.assertEqual(ce["first_failure"]["seq"], 8)

        self.assertEqual(cf["state"], "FAILED")
        self.assertEqual(cf["first_failure"]["code"], "FINISHED_PROOF_INVALID_CLIENT")
        self.assertEqual(cf["first_failure"]["seq"], 16)
        a = audit(r, "ED-C-F-14-0")
        self.assertEqual(a["disposition"], "discarded_after_connection_failure")
        self.assertIsNone(a["delivered_at_seq"])
        # 失败回滚：T-F 预留释放回 available，幂等键不提交，无一致更新
        self.assertEqual(r["ledger_final"]["T-F"]["state"], "available")
        self.assertTrue(any(t["ticket_id"] == "T-F" and "reserved->available" in t["transition"]
                            for t in r["ledger_trace"]))
        self.assertNotIn("idem-f-rollback-1", r["idempotency_committed"])
        self.assertEqual(r["consistent_updates"], [])

        self.assertEqual(cg["state"], "FAILED")
        self.assertEqual(cg["first_failure"]["code"], "TICKET_REPLAY_CONSUMED")
        self.assertEqual(cg["first_failure"]["seq"], 18)
        self.assertEqual(r["ledger_final"]["T-OLD"]["state"], "consumed")
        self.assertEqual(r["ledger_final"]["T-OLD"]["connection_id"], "C-PRIOR")


class TestIdempotencyGates(unittest.TestCase):
    def _resume_ed_case(self, items, committed=None, ticket_digest=D1):
        ticket = {"ticket_id": "T1", "bound_service": "svc-test", "bound_alpn": "h2",
                  "bound_config_digest": ticket_digest, "issued_seq": 0, "expires_seq": 999}
        events = [
            ch(1, "C1", ticket_id="T1", early_data_offered=True),
            {"seq": 2, "connection_id": "C1", "type": "resumption_check",
             "ticket_id": "T1", "claimed_conclusion": "ok"},
            {"seq": 3, "connection_id": "C1", "type": "server_hello",
             "selected_protocol": "TLS1.3", "selected_cipher_group": "TLS_AES_256_GCM_SHA384",
             "selected_alpn": "h2", "handshake_mode": "resumed", "ticket_id": "T1"},
            {"seq": 4, "connection_id": "C1", "type": "early_data",
             "ticket_id": "T1", "items": items},
            fin(5, "C1", "server"), fin(6, "C1", "client"),
        ]
        return minimal_case(events, tickets=[ticket], committed_idempotency=committed or {})

    def test_missing_key_isolated(self):
        r = replay_case(self._resume_ed_case([{"payload": "x", "bytes": 1}]))
        a = r["early_data_audit"][0]
        self.assertEqual(a["disposition"], "isolated_gate_rejected")
        self.assertEqual(a["failure_code"], "IDEMPOTENCY_KEY_MISSING")
        self.assertFalse(a["gates"]["idempotency"]["pass"])

    def test_committed_key_replay_isolated(self):
        case = self._resume_ed_case(
            [{"idempotency_key": "k-done", "payload": "x", "bytes": 1}],
            committed={"k-done": {"connection_id": "C-OLD", "commit_seq": 0}})
        r = replay_case(case)
        a = r["early_data_audit"][0]
        self.assertEqual(a["failure_code"], "IDEMPOTENCY_REPLAY")
        self.assertEqual(r["summary"]["early_data_delivered"], 0)

    def test_duplicate_key_in_batch_second_isolated(self):
        r = replay_case(self._resume_ed_case([
            {"idempotency_key": "k-dup", "payload": "a", "bytes": 1},
            {"idempotency_key": "k-dup", "payload": "b", "bytes": 1},
        ]))
        dispositions = [a["disposition"] for a in r["early_data_audit"]]
        self.assertEqual(dispositions, ["delivered", "isolated_gate_rejected"])
        self.assertEqual(r["early_data_audit"][1]["failure_code"],
                         "IDEMPOTENCY_DUPLICATE_IN_BATCH")
        # 单项幂等失败不连带杀死连接：首个合法项仍随双方证明原子交付
        c = conn(r, "C1")
        self.assertEqual(c["state"], "EARLY_DATA_DELIVERED")
        self.assertEqual(len(r["consistent_updates"]), 1)
        self.assertEqual(r["consistent_updates"][0]["delivery_audit_ids"],
                         ["ED-C1-4-0"])
        self.assertEqual(r["summary"]["early_data_delivered"], 1)
        self.assertEqual(r["summary"]["early_data_isolated"], 1)

    def test_gate_failure_does_not_reserve_ticket(self):
        r = replay_case(self._resume_ed_case(
            [{"idempotency_key": "k-done", "payload": "x", "bytes": 1}],
            committed={"k-done": {"connection_id": "C-OLD"}}))
        self.assertNotIn("T1", r["ledger_final"])  # 拒绝项不得创建预留/消费


class TestLimitsAndSchema(unittest.TestCase):
    def test_more_than_four_connections_rejected(self):
        events = [ch(i + 1, f"C{i}") for i in range(5)]
        with self.assertRaises(AdjudicatorError):
            ReplayEngine(minimal_case(events)).run()

    def test_more_than_26_events_rejected(self):
        events = [ch(i + 1, "C1") for i in range(27)]
        with self.assertRaises(AdjudicatorError):
            ReplayEngine(minimal_case(events)).run()

    def test_more_than_six_tickets_rejected(self):
        tickets = [{"ticket_id": f"T{i}", "bound_service": "svc-test", "bound_alpn": "h2",
                    "bound_config_digest": D1} for i in range(7)]
        with self.assertRaises(AdjudicatorError):
            ReplayEngine(minimal_case([ch(1, "C1")], tickets=tickets)).run()

    def test_duplicate_seq_rejected(self):
        events = [ch(1, "C1"), ch(1, "C2")]
        with self.assertRaises(AdjudicatorError):
            ReplayEngine(minimal_case(events)).run()

    def test_unknown_event_type_rejected(self):
        events = [{"seq": 1, "connection_id": "C1", "type": "quantum_handshake"}]
        with self.assertRaises(AdjudicatorError):
            ReplayEngine(minimal_case(events)).run()

    def test_cert_event_without_conclusion_rejected(self):
        events = [ch(1, "C1"), {"seq": 2, "connection_id": "C1",
                                "type": "certificate", "cert_id": "missing"}]
        with self.assertRaises(AdjudicatorError):
            ReplayEngine(minimal_case(events)).run()


class TestDeterminismAndCli(unittest.TestCase):
    def test_replay_is_deterministic(self):
        for name in sorted(p.name for p in CASES_DIR.glob("*.json")):
            case = load_case(name)
            r1 = ReplayEngine(case).run()
            r2 = ReplayEngine(copy_deep(case)).run()
            self.assertEqual(json.dumps(r1, sort_keys=True, ensure_ascii=False),
                             json.dumps(r2, sort_keys=True, ensure_ascii=False), name)

    def test_cli_selftest_and_replay(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "run_replay.py"), "selftest"],
            cwd=str(ROOT), capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("selftest] ok", proc.stdout)
        with tempfile.TemporaryDirectory() as td:
            out_json = Path(td) / "r.json"
            out_md = Path(td) / "r.md"
            proc = subprocess.run(
                [sys.executable, "-B", str(ROOT / "run_replay.py"), "replay",
                 str(CASES_DIR / "03_ticket_contention.json"),
                 "--out", str(out_json), "--md", str(out_md), "--quiet"],
                cwd=str(ROOT), capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertTrue(out_json.exists() and out_md.exists())
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["case_id"], "03_ticket_contention")
            md = out_md.read_text(encoding="utf-8")
            self.assertIn("逐连接状态", md)
            self.assertIn("TICKET_REPLAY_IN_FLIGHT", md)

    def test_cli_invalid_case_exit_2(self):
        with tempfile.TemporaryDirectory() as td:
            bad = Path(td) / "bad.json"
            bad.write_text(json.dumps({"case_id": "bad", "events": []}), encoding="utf-8")
            proc = subprocess.run(
                [sys.executable, "-B", str(ROOT / "run_replay.py"), "replay", str(bad)],
                cwd=str(ROOT), capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 2)


def copy_deep(obj):
    import copy
    return copy.deepcopy(obj)


if __name__ == "__main__":
    unittest.main(verbosity=2)
