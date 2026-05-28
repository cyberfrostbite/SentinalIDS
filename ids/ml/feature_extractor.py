"""
ids/ml/feature_extractor.py — FeatureExtractor
Maintains a per-IP sliding-window packet buffer and computes 5 traffic features.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional

import numpy as np


class FeatureExtractor:
    WINDOW = 60          # seconds of history per IP
    MIN_PACKETS = 10     # minimum samples before computing features

    def __init__(self) -> None:
        # ip -> deque of {ts, size, dst_port, is_syn}
        self.ip_buffers: defaultdict[str, deque] = defaultdict(deque)

    # ------------------------------------------------------------------
    def update(self, pkt) -> None:
        """Extract raw fields from packet and store in per-IP buffer."""
        try:
            from scapy.layers.inet import IP, TCP, UDP
            if not pkt.haslayer(IP):
                return

            src_ip: str = pkt[IP].src
            if src_ip.startswith("169.254."):
                return

            ts = time.time()
            size = len(pkt)

            dst_port = 0
            is_syn = False
            if pkt.haslayer(TCP):
                dst_port = pkt[TCP].dport
                flags = pkt[TCP].flags
                is_syn = bool((flags & 0x02) and not (flags & 0x10))
            elif pkt.haslayer(UDP):
                dst_port = pkt[UDP].dport

            self.ip_buffers[src_ip].append({
                "ts": ts,
                "size": size,
                "dst_port": dst_port,
                "is_syn": is_syn,
            })

        except Exception:
            pass

    # ------------------------------------------------------------------
    def get_features(self, src_ip: str, ts: float) -> Optional[np.ndarray]:
        """
        Prune old entries and return a 5-element float32 feature vector, or
        None if fewer than MIN_PACKETS remain.

        Features:
          [0] packets_per_sec
          [1] avg_packet_size
          [2] unique_dst_ports
          [3] syn_ratio
          [4] avg_inter_arrival_ms
        """
        dq = self.ip_buffers.get(src_ip)
        if dq is None:
            return None

        cutoff = ts - self.WINDOW

        # O(1) amortised prune from left
        while dq and dq[0]["ts"] < cutoff:
            dq.popleft()

        if len(dq) < self.MIN_PACKETS:
            return None

        entries = list(dq)   # snapshot for computation
        n = len(entries)
        timestamps = [e["ts"] for e in entries]
        sizes = [e["size"] for e in entries]
        dst_ports = {e["dst_port"] for e in entries}
        syn_count = sum(1 for e in entries if e["is_syn"])

        elapsed = timestamps[-1] - timestamps[0]
        packets_per_sec = n / elapsed if elapsed > 0 else float(n)
        avg_packet_size = sum(sizes) / n
        unique_dst_ports = float(len(dst_ports))
        syn_ratio = syn_count / n

        # Inter-arrival times in ms
        if n >= 2:
            inter = [(timestamps[i] - timestamps[i - 1]) * 1000.0 for i in range(1, n)]
            avg_inter_arrival_ms = sum(inter) / len(inter)
        else:
            avg_inter_arrival_ms = 0.0

        return np.array(
            [packets_per_sec, avg_packet_size, unique_dst_ports, syn_ratio, avg_inter_arrival_ms],
            dtype=np.float32,
        )
