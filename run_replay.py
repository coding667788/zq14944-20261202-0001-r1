#!/usr/bin/env python3
"""仓库根入口：把包目录加入 sys.path 后调用 CLI。

示例：
    python run_replay.py all --cases-dir cases --out-dir reports
    python run_replay.py replay cases/03_ticket_contention.json --md reports/03.md
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tls_adjudicator.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
