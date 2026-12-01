"""TLS 加密通道恢复握手安全判定器（离线、符号化、可回放）。"""

from .engine import ReplayEngine, replay_case, replay_json_text
from .model import LIMITS, AdjudicatorError
from .policy import canonical_digest_payload, negotiate

__all__ = [
    "ReplayEngine",
    "replay_case",
    "replay_json_text",
    "LIMITS",
    "AdjudicatorError",
    "canonical_digest_payload",
    "negotiate",
]

__version__ = "1.0.0"
