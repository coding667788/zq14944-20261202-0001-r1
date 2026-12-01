"""加密通道恢复握手离线判定器（符号化 TLS 握手记录回放）。

包结构：
- model.py   符号代数目录、失败码、数据结构与输入校验
- policy.py  双方允许集合的协商代数、服务最低配置、票据安全配置摘要
- engine.py  确定性回放引擎（状态机 + 防重放账本 + 原子交付/消费）
- report.py  报告序列化与 Markdown 渲染
- cli.py     命令行入口

所有判定只依赖输入记录与显式应用策略，不访问网络、不依赖第三方库。
"""

__version__ = "1.0.0"

LIMITS = {
    "max_connections": 4,
    "max_events": 26,
    "max_tickets": 6,
}

# ---------------------------------------------------------------------------
# 符号“协议代数”：协议版本条目带全序秩（rank），集合交 + 服务偏好序 + 最低门槛
# ---------------------------------------------------------------------------

PROTOCOL_ALGEBRA = {
    "TLS1.0": {"rank": 10, "family": "tls", "deprecated": True},
    "TLS1.1": {"rank": 11, "family": "tls", "deprecated": True},
    "TLS1.2": {"rank": 12, "family": "tls", "deprecated": False},
    "TLS1.3": {"rank": 13, "family": "tls", "deprecated": False},
}

# 加密套件“组”：符号化套件条目，带安全秩、前向保密与 AEAD 属性，
# 并声明其兼容的协议代数条目。秩越大越强；策略以 min_cipher_rank 设最低配置。
CIPHER_GROUPS = {
    "TLS_AES_256_GCM_SHA384": {
        "protocol": "TLS1.3", "rank": 40, "aead": True, "pfs": True,
        "label": "TLS1.3 AES-256-GCM-SHA384",
    },
    "TLS_CHACHA20_POLY1305_SHA256": {
        "protocol": "TLS1.3", "rank": 39, "aead": True, "pfs": True,
        "label": "TLS1.3 ChaCha20-Poly1305",
    },
    "TLS_AES_128_GCM_SHA256": {
        "protocol": "TLS1.3", "rank": 38, "aead": True, "pfs": True,
        "label": "TLS1.3 AES-128-GCM-SHA256",
    },
    "ECDHE_ECDSA_WITH_AES_256_GCM_SHA384": {
        "protocol": "TLS1.2", "rank": 31, "aead": True, "pfs": True,
        "label": "TLS1.2 ECDHE-ECDSA AES-256-GCM",
    },
    "ECDHE_RSA_WITH_AES_256_GCM_SHA384": {
        "protocol": "TLS1.2", "rank": 30, "aead": True, "pfs": True,
        "label": "TLS1.2 ECDHE-RSA AES-256-GCM",
    },
    "ECDHE_RSA_WITH_CHACHA20_POLY1305": {
        "protocol": "TLS1.2", "rank": 29, "aead": True, "pfs": True,
        "label": "TLS1.2 ECDHE-RSA ChaCha20-Poly1305",
    },
    "ECDHE_RSA_WITH_AES_128_GCM_SHA256": {
        "protocol": "TLS1.2", "rank": 28, "aead": True, "pfs": True,
        "label": "TLS1.2 ECDHE-RSA AES-128-GCM",
    },
    "RSA_WITH_AES_256_GCM_SHA384": {
        "protocol": "TLS1.2", "rank": 20, "aead": True, "pfs": False,
        "label": "TLS1.2 RSA AES-256-GCM（无前向保密）",
    },
    "RSA_WITH_AES_128_GCM_SHA256": {
        "protocol": "TLS1.2", "rank": 18, "aead": True, "pfs": False,
        "label": "TLS1.2 RSA AES-128-GCM（无前向保密）",
    },
    "RSA_WITH_3DES_EDE_CBC_SHA": {
        "protocol": "TLS1.2", "rank": 5, "aead": False, "pfs": False,
        "label": "TLS1.2 RSA 3DES-CBC（弱）",
    },
    "RC4_128_SHA": {
        "protocol": "TLS1.2", "rank": 1, "aead": False, "pfs": False,
        "label": "RC4-128-SHA（禁用）",
    },
}

# 预校验证书结论（由测试数据供应，判定器只做门禁，不重新验链）
CERT_CONCLUSIONS = {
    "valid": ("证书结论有效", True),
    "expired": ("证书已过期", False),
    "revoked": ("证书已被吊销", False),
    "untrusted_issuer": ("签发者不受信任", False),
    "hostname_mismatch": ("证书主机名不匹配", False),
    "malformed": ("证书编码畸形", False),
}

# ---------------------------------------------------------------------------
# 确定性失败码。recoverable=True 表示这是“合规的恢复失败”，记录可按策略
# 切回完整握手；其余为致命安全判定，连接终态为 FAILED。
# ---------------------------------------------------------------------------

F_CODES = {
    # 基本协商
    "NEG_NO_COMMON_PROTOCOL": ("双方无共同协议代数条目", False),
    "NEG_NO_COMMON_CIPHER": ("双方无满足最低配置的共同加密套件组", False),
    "NEG_ALPN_NOT_OFFERED": ("客户端未宣告 ALPN 而策略要求 ALPN", False),
    "NEG_ALPN_NO_COMMON": ("ALPN 无双方允许的共同条目", False),
    # 记录中的选择违反本服务最低配置 / 允许集合
    "SEL_PROTOCOL_UNKNOWN": ("记录选择了符号目录之外的协议条目", False),
    "SEL_CIPHER_UNKNOWN": ("记录选择了符号目录之外的套件组", False),
    "SEL_PROTOCOL_BELOW_MIN": ("选择的协议代数低于服务最低版本", False),
    "SEL_CIPHER_BELOW_MIN": ("选择的加密套件组低于服务最低安全秩", False),
    "SEL_CIPHER_PROTOCOL_MISMATCH": ("套件组与所选协议代数不兼容", False),
    "SEL_NOT_OFFERED_BY_CLIENT": ("服务端选择不在客户端宣告集合内", False),
    "SEL_NOT_ALLOWED_BY_POLICY": ("服务端选择不在本服务允许集合内", False),
    "SEL_ALPN_NOT_ALLOWED": ("选择的 ALPN 不在应用策略允许列表内", False),
    # 证书（预校验结论门禁）
    "CERT_INVALID": ("预校验证书结论非有效", False),
    # 票据范围 / 恢复校验（合规恢复失败 → 可回退完整握手）
    "TICKET_UNKNOWN": ("票据不在供应票据范围内", True),
    "TICKET_EXPIRED": ("票据超出票据有效期（事件序）", True),
    "TICKET_SERVICE_MISMATCH": ("票据绑定的原服务与本服务不一致", True),
    "TICKET_ALPN_MISMATCH": ("票据绑定的应用协议(ALPN)与当前协商不一致（跨协议票据）", True),
    "TICKET_CONFIG_DIGEST_MISMATCH": ("票据绑定的安全配置摘要与当前协商配置不一致", True),
    "RESUME_CLAIM_CONFLICT": ("记录声称的恢复结论与独立复核不一致", False),
    # 防重放账本（攻击性质，致命）
    "TICKET_REPLAY_CONSUMED": ("同一票据已在防重放账本中消费（重放）", False),
    "TICKET_REPLAY_IN_FLIGHT": ("同一票据已被另一连接预留竞争（在途重放）", False),
    # 早期数据 / 业务幂等
    "ED_TICKET_GATE_FAILED": ("早期数据票据门禁未通过", True),
    "ED_LEDGER_GATE_FAILED": ("早期数据防重放账本门禁未通过", False),
    "ED_PROTOCOL_GATE_FAILED": ("早期数据协议/配置门禁未通过", True),
    "IDEMPOTENCY_KEY_MISSING": ("策略要求幂等键而早期数据项未提供", False),
    "IDEMPOTENCY_REPLAY": ("幂等键已提交执行（业务重复执行）", False),
    "IDEMPOTENCY_DUPLICATE_IN_BATCH": ("同一缓冲批次内幂等键重复", False),
    "ED_TOO_LARGE": ("早期数据超出策略字节上限", False),
    # 完成证明
    "FINISHED_PROOF_INVALID_CLIENT": ("客户端完成证明校验结论为无效", False),
    "FINISHED_PROOF_INVALID_SERVER": ("服务端完成证明校验结论为无效", False),
    "COMPLETION_PROOF_MISSING_CLIENT": ("回放结束仍缺少客户端完成证明", False),
    "COMPLETION_PROOF_MISSING_SERVER": ("回放结束仍缺少服务端完成证明", False),
    # 输入 / 上限
    "CASE_LIMIT_EXCEEDED": ("测试用例超出 4 连接 / 26 事件 / 6 票据上限", False),
    "CASE_SCHEMA_INVALID": ("用例结构或字段不合法", False),
}

RECOVERABLE_CODES = {code for code, (_msg, rec) in F_CODES.items() if rec}

# 连接终态
STATE_INIT = "INIT"
STATE_FAILED = "FAILED"
STATE_COMPLETED_FULL = "COMPLETED_FULL_HANDSHAKE"
STATE_COMPLETED_RESUMED = "COMPLETED_RESUMED"
STATE_COMPLETED_FALLBACK = "COMPLETED_FULL_AFTER_RESUME_FAILURE"
STATE_EARLY_DATA_DELIVERED = "EARLY_DATA_DELIVERED"

# 早期数据审计处置
DISP_ACCEPTED_BUFFERED = "accepted_buffered"          # 四门全过，进入缓冲
DISP_ISOLATED_GATE = "isolated_gate_rejected"          # 门禁失败，隔离
DISP_DELIVERED = "delivered"                           # 双方完成证明后交付
DISP_DISCARDED = "discarded_after_connection_failure"  # 连接失败，缓冲未交付

# 账本状态
LEDGER_AVAILABLE = "available"
LEDGER_RESERVED = "reserved"
LEDGER_CONSUMED = "consumed"


class AdjudicatorError(Exception):
    """用例输入不合法或超限时抛出。"""


def failure_message(code: str, detail: str | None = None) -> str:
    base = F_CODES.get(code, (code, False))[0]
    return f"{base}（{detail}）" if detail else base


def is_recoverable(code: str) -> bool:
    return code in RECOVERABLE_CODES
