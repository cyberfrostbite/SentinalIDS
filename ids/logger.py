"""
ids/logger.py — NetworkLogger
Writes timestamped alert lines to stdout and to sentinelids.log.
"""

from __future__ import annotations

import os
import sys
from datetime import datetime


class NetworkLogger:
    LOG_FILE = "sentinelids.log"

    def __init__(self) -> None:
        # Open log file in append mode; create if absent
        self._fh = open(self.LOG_FILE, "a", encoding="utf-8", buffering=1)

    # ------------------------------------------------------------------
    def log(self, alert_type: str, src_ip: str, details: str) -> None:
        ts = datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")
        line = f"[{ts}] [{alert_type}] src={src_ip} | {details}"
        print(line, flush=True)
        self._fh.write(line + "\n")

    def __del__(self) -> None:
        try:
            self._fh.close()
        except Exception:
            pass
