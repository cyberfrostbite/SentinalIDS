"""
ids/detectors/port_scan.py — PortScanDetector
Detects horizontal port scans via a sliding time window.
O(1) amortised via deque pruning.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional


class PortScanDetector:
    THRESHOLD = 15   # unique destination ports
    WINDOW = 10      # seconds

    def __init__(self) -> None:
        # ip -> deque of (timestamp, dst_port)
        self.port_log: defaultdict[str, deque] = defaultdict(deque)

    # ------------------------------------------------------------------
    def analyze(self, pkt) -> Optional[dict]:
        try:
            from scapy.layers.inet import IP, TCP
            if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
                return None

            src_ip: str = pkt[IP].src
            dst_port: int = pkt[TCP].dport
            now = time.time()

            # Skip APIPA addresses (Windows link-local)
            if src_ip.startswith("169.254."):
                return None

            dq = self.port_log[src_ip]

            # O(1) amortised: prune from left while entries are too old
            while dq and now - dq[0][0] > self.WINDOW:
                dq.popleft()

            dq.append((now, dst_port))

            # Count unique dst ports in current window
            unique_ports = {entry[1] for entry in dq}
            if len(unique_ports) >= self.THRESHOLD:
                ports_str = ",".join(str(p) for p in sorted(unique_ports)[:20])
                return {
                    "type": "PORT_SCAN",
                    "src_ip": src_ip,
                    "details": (
                        f"Port scan detected: {len(unique_ports)} unique ports probed "
                        f"in {self.WINDOW}s (ports: {ports_str})"
                    ),
                    "is_ml": False,
                }
        except Exception:
            pass
        return None
