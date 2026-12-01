"""策略驱动的握手协商代数与票据安全配置摘要。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from .model import CIPHER_GROUPS, PROTOCOL_ALGEBRA, AdjudicatorError


def canonical_digest_payload(protocol: str, cipher_group: str) -> str:
    """票据安全配置摘要的规范化载荷：协议代数条目 + 加密套件组。

    用确定性的 canonical JSON（键排序、无空白差异）做 SHA-256，
    取前 16 个十六进制字符作为符号摘要，形如 ``sha256:1a2b...``。
    """
    payload = json.dumps(
        {"cipher_group": cipher_group, "protocol": protocol},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


@dataclass(frozen=True)
class Negotiation:
    """一次基本握手的确定性协商结果（服务偏好序 × 双方允许集合 × 最低配置）。"""

    protocol: str | None = None
    cipher_group: str | None = None
    alpn: str | None = None
    failures: list[str] = field(default_factory=list)  # 按协商顺序发现的码
    protocol_common: list[str] = field(default_factory=list)
    cipher_common: list[str] = field(default_factory=list)
    alpn_common: list[str] = field(default_factory=list)

    @property
    def lawful(self) -> bool:
        return not self.failures and self.protocol and self.cipher_group


def _rank_protocol(name: str) -> int:
    return PROTOCOL_ALGEBRA[name]["rank"]


def _rank_cipher(name: str) -> int:
    return CIPHER_GROUPS[name]["rank"]


def validate_policy(policy: dict) -> None:
    """校验显式应用策略的完整性与自洽性。"""
    if not isinstance(policy, dict):
        raise AdjudicatorError("policy 必须是对象")
    if not policy.get("service_id") or not isinstance(policy["service_id"], str):
        raise AdjudicatorError("policy.service_id 必须是非空字符串")
    min_proto = policy.get("min_protocol")
    if min_proto not in PROTOCOL_ALGEBRA:
        raise AdjudicatorError(f"policy.min_protocol 未知: {min_proto!r}")
    pref = policy.get("protocol_preference")
    if not isinstance(pref, list) or not pref:
        raise AdjudicatorError("policy.protocol_preference 必须是非空数组（服务允许集合+偏好序）")
    for p in pref:
        if p not in PROTOCOL_ALGEBRA:
            raise AdjudicatorError(f"policy.protocol_preference 含未知协议条目: {p!r}")
    if _rank_protocol(min_proto) > min(_rank_protocol(p) for p in pref):
        raise AdjudicatorError("policy.min_protocol 高于 protocol_preference 中的所有条目，策略自相矛盾")

    min_cipher_rank = policy.get("min_cipher_rank")
    if not isinstance(min_cipher_rank, int) or isinstance(min_cipher_rank, bool):
        raise AdjudicatorError("policy.min_cipher_rank 必须是整数安全秩门槛")
    cpref = policy.get("cipher_preference")
    if not isinstance(cpref, list) or not cpref:
        raise AdjudicatorError("policy.cipher_preference 必须是非空数组（套件组允许集合+偏好序）")
    for c in cpref:
        if c not in CIPHER_GROUPS:
            raise AdjudicatorError(f"policy.cipher_preference 含未知套件组: {c!r}")
    if not any(_rank_cipher(c) >= min_cipher_rank for c in cpref):
        raise AdjudicatorError("policy.cipher_preference 中没有条目达到 min_cipher_rank")

    alpn_allowed = policy.get("allowed_alpn")
    if not isinstance(alpn_allowed, list) or not all(isinstance(a, str) for a in alpn_allowed):
        raise AdjudicatorError("policy.allowed_alpn 必须是字符串数组")
    alpn_pref = policy.get("alpn_preference", alpn_allowed)
    if not isinstance(alpn_pref, list) or not all(isinstance(a, str) for a in alpn_pref):
        raise AdjudicatorError("policy.alpn_preference 必须是字符串数组")
    unknown_alpn_pref = [a for a in alpn_pref if a not in alpn_allowed]
    if unknown_alpn_pref:
        raise AdjudicatorError(f"policy.alpn_preference 引用了 allowed_alpn 之外的条目: {unknown_alpn_pref}")

    ed = policy.get("early_data", {})
    if ed is not None:
        if not isinstance(ed, dict):
            raise AdjudicatorError("policy.early_data 必须是对象")
        for key in ("max_items", "max_bytes"):
            if key in ed and (not isinstance(ed[key], int) or isinstance(ed[key], bool) or ed[key] < 0):
                raise AdjudicatorError(f"policy.early_data.{key} 必须是非负整数")
    ticket = policy.get("ticket", {})
    if ticket is not None and not isinstance(ticket, dict):
        raise AdjudicatorError("policy.ticket 必须是对象")


def negotiate(policy: dict, client_hello: dict) -> Negotiation:
    """按“双方允许集合相交 → 服务偏好序选取 → 最低配置兜底”做确定性协商。

    client_hello 为已解码事件，含 client_protocols / client_cipher_groups /
    client_alpn 三个宣告有序集合。
    """
    failures: list[str] = []

    # ---- 协议代数 ---------------------------------------------------------
    min_proto_rank = _rank_protocol(policy["min_protocol"])
    server_proto_allow = [
        p for p in policy["protocol_preference"] if _rank_protocol(p) >= min_proto_rank
    ]
    client_protos = [p for p in client_hello.get("client_protocols", []) if p in PROTOCOL_ALGEBRA]
    client_proto_set = set(client_protos)
    proto_common = [p for p in server_proto_allow if p in client_proto_set]
    selected_proto = proto_common[0] if proto_common else None
    if selected_proto is None:
        failures.append("NEG_NO_COMMON_PROTOCOL")

    # ---- 加密套件组（须与所选协议代数兼容且达到最低秩） --------------------
    min_cipher_rank = policy["min_cipher_rank"]
    server_cipher_allow = [
        c
        for c in policy["cipher_preference"]
        if c in CIPHER_GROUPS
        and _rank_cipher(c) >= min_cipher_rank
        and (selected_proto is None or CIPHER_GROUPS[c]["protocol"] == selected_proto)
    ]
    client_ciphers = [c for c in client_hello.get("client_cipher_groups", []) if c in CIPHER_GROUPS]
    client_cipher_set = set(client_ciphers)
    cipher_common = [c for c in server_cipher_allow if c in client_cipher_set]
    selected_cipher = cipher_common[0] if cipher_common else None
    if selected_cipher is None:
        failures.append("NEG_NO_COMMON_CIPHER")

    # ---- ALPN（应用协议；策略可要求必须协商出） ----------------------------
    client_alpn = [a for a in client_hello.get("client_alpn", []) if isinstance(a, str)]
    alpn_common: list[str] = []
    selected_alpn = None
    if client_alpn:
        server_alpn_pref = [a for a in policy.get("alpn_preference", policy["allowed_alpn"])
                            if a in policy["allowed_alpn"]]
        alpn_common = [a for a in server_alpn_pref if a in set(client_alpn)]
        selected_alpn = alpn_common[0] if alpn_common else None
        if selected_alpn is None and policy.get("require_alpn", False):
            failures.append("NEG_ALPN_NO_COMMON")
    elif policy.get("require_alpn", False):
        failures.append("NEG_ALPN_NOT_OFFERED")

    return Negotiation(
        protocol=selected_proto,
        cipher_group=selected_cipher,
        alpn=selected_alpn,
        failures=failures,
        protocol_common=proto_common,
        cipher_common=cipher_common,
        alpn_common=alpn_common,
    )


def validate_recorded_selection(policy: dict, client_hello: dict, sh: dict,
                                 neg: Negotiation) -> list[str]:
    """校验记录中服务端实际选择（server_hello 事件）是否合法。

    返回按固定检查顺序排列的失败码列表（通常至多取第一个作为首失败）。
    """
    codes: list[str] = []
    sp = sh.get("selected_protocol")
    sc = sh.get("selected_cipher_group")
    sa = sh.get("selected_alpn")

    if sp not in PROTOCOL_ALGEBRA:
        codes.append("SEL_PROTOCOL_UNKNOWN")
    else:
        if _rank_protocol(sp) < _rank_protocol(policy["min_protocol"]):
            codes.append("SEL_PROTOCOL_BELOW_MIN")
        if sp not in policy["protocol_preference"]:
            codes.append("SEL_NOT_ALLOWED_BY_POLICY")
        if sp not in set(client_hello.get("client_protocols", [])):
            codes.append("SEL_NOT_OFFERED_BY_CLIENT")

    if sc not in CIPHER_GROUPS:
        codes.append("SEL_CIPHER_UNKNOWN")
    else:
        if _rank_cipher(sc) < policy["min_cipher_rank"]:
            codes.append("SEL_CIPHER_BELOW_MIN")
        if sc not in policy["cipher_preference"]:
            codes.append("SEL_NOT_ALLOWED_BY_POLICY")
        if sc not in set(client_hello.get("client_cipher_groups", [])):
            codes.append("SEL_NOT_OFFERED_BY_CLIENT")
        if sp in PROTOCOL_ALGEBRA and CIPHER_GROUPS[sc]["protocol"] != sp:
            codes.append("SEL_CIPHER_PROTOCOL_MISMATCH")

    if sa is not None:
        if sa not in policy["allowed_alpn"]:
            codes.append("SEL_ALPN_NOT_ALLOWED")
        if sa not in set(client_hello.get("client_alpn", [])):
            codes.append("SEL_NOT_OFFERED_BY_CLIENT")
    elif policy.get("require_alpn", False):
        codes.append("NEG_ALPN_NOT_OFFERED")

    # 记录选择若与确定性协商的首选不同，只要仍在合法集合内就不算违规；
    # 但当协商本身失败时，记录选择不可能合法。
    if neg.failures and not codes:
        codes.extend(neg.failures)
    return codes
