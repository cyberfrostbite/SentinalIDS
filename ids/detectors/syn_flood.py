"""
ids/detectors/syn_flood.py — SYNFloodDetector
Detects SYN flood attacks: pure SYN packets exceeding threshold in window.
O(1) amortised via deque pruning.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional


class SYNFloodDetector:
    THRESHOLD = 500  # pure SYNs per WINDOW seconds
    WINDOW = 2       # seconds

    def __init__(self) -> None:
        # ip -> deque of timestamps of pure SYN packets
        self.syn_log: defaultdict[str, deque] = defaultdict(deque)

    # ------------------------------------------------------------------
    def analyze(self, pkt) -> Optional[dict]:
        try:
            from scapy.layers.inet import IP, TCP
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                return None

            tcp = pkt[TCP]
            # Pure SYN: SYN set, ACK not set
            if not (tcp.flags & 0x02) or (tcp.flags & 0x10):
                return None

            src_ip: str = pkt[IP].src
            now = time.time()

            # Skip APIPA addresses
            if src_ip.startswith("169.254."):
                return None

            dq = self.syn_log[src_ip]

            # O(1) amortised prune
            while dq and now - dq[0] > self.WINDOW:
                dq.popleft()

            dq.append(now)

            count = len(dq)
            if count >= self.THRESHOLD:
                rate = count / self.WINDOW
                return {
                    "type": "SYN_FLOOD",
                    "src_ip": src_ip,
                    "details": (
                        f"SYN flood detected: {count} SYNs/sec in {self.WINDOW}s window "
                        f"({rate:.1f} pkts/s)"
                    ),
                    "is_ml": False,
                }
        except Exception:
            pass
        return None
