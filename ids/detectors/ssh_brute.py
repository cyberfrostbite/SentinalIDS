"""
ids/detectors/ssh_brute.py — SSHBruteForceDetector
Detects SSH brute-force: pure SYN packets to port 22 exceeding threshold in window.
O(1) amortised via deque pruning.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional


class SSHBruteForceDetector:
    THRESHOLD = 30   # connection attempts to port 22
    WINDOW = 60      # seconds

    def __init__(self) -> None:
        # ip -> deque of timestamps of SSH connection attempts
        self.ssh_log: defaultdict[str, deque] = defaultdict(deque)

    # ------------------------------------------------------------------
    def analyze(self, pkt) -> Optional[dict]:
        try:
            from scapy.layers.inet import IP, TCP
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                return None

            tcp = pkt[TCP]
            # Pure SYN to port 22 only
            if tcp.dport != 22:
                return None
            if not (tcp.flags & 0x02) or (tcp.flags & 0x10):
                return None

            src_ip: str = pkt[IP].src
            now = time.time()

            # Skip APIPA addresses
            if src_ip.startswith("169.254."):
                return None

            dq = self.ssh_log[src_ip]

            # O(1) amortised prune
            while dq and now - dq[0] > self.WINDOW:
                dq.popleft()

            dq.append(now)

            count = len(dq)
            if count >= self.THRESHOLD:
                return {
                    "type": "SSH_BRUTE_FORCE",
                    "src_ip": src_ip,
                    "details": (
                        f"SSH brute force: {count} new connection attempts to port 22 "
                        f"in {self.WINDOW}s — possible credential stuffing attack"
                    ),
                    "is_ml": False,
                }
        except Exception:
            pass
        return None
