"""
ids/core.py — SentinelIDS
Central coordinator: packet ingestion, detector fan-out, ML pipeline,
rate-limiting, and SQLite persistence.
"""

from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import datetime

from scapy.all import sniff, Packet

from ids.logger import NetworkLogger
from ids.detectors.port_scan import PortScanDetector
from ids.detectors.syn_flood import SYNFloodDetector
from ids.detectors.arp_spoof import ARPSpoofDetector
from ids.detectors.ssh_brute import SSHBruteForceDetector
from ids.ml.feature_extractor import FeatureExtractor
from ids.ml.anomaly_detector import MLAnomalyDetector

import dashboard.app as dashboard_module


class SentinelIDS:
    """Central IDS engine."""

    COOLDOWN_SECS = 60          # seconds between identical (type, ip) alerts
    RATE_WINDOW = 60            # seconds for per-ip alert rate window
    RATE_MAX = 3                # max alerts per ip per RATE_WINDOW

    def __init__(self, flask_app) -> None:
        self._app = flask_app

        self.logger = NetworkLogger()
        self.detectors = [
            PortScanDetector(),
            SYNFloodDetector(),
            ARPSpoofDetector(),
            SSHBruteForceDetector(),
        ]
        self.feature_set = FeatureExtractor()
        self.ml_detector = MLAnomalyDetector()
        self.ml_detector.load_model()

        # Rate-limiting state
        self.alert_counts: dict[tuple[str, str], float] = {}   # (type, ip) -> last_fired ts
        self.last_alerts: dict[str, deque] = defaultdict(lambda: deque())  # ip -> deque of ts

    # ------------------------------------------------------------------
    def start(self, iface: str) -> None:
        """Begin packet capture on *iface* (blocking)."""
        sniff(iface=iface, prn=self._analyze_packet, store=False)

    # ------------------------------------------------------------------
    def _analyze_packet(self, pkt: Packet) -> None:
        """Fan-out to every detector and the ML pipeline."""
        # Increment global packet counter on the dashboard module
        dashboard_module.packet_counter += 1

        # Rule-based detectors
        for detector in self.detectors:
            alert = detector.analyze(pkt)
            if alert:
                self._handle_alert(alert)

        # ML pipeline
        self.feature_set.update(pkt)
        try:
            from scapy.layers.inet import IP
            if pkt.haslayer(IP):
                src_ip = pkt[IP].src
                ts = time.time()
                features = self.feature_set.get_features(src_ip, ts)
                if features is not None:
                    ml_alert = self.ml_detector.update(features, src_ip)
                    if ml_alert:
                        self._handle_alert(ml_alert)
        except Exception:
            pass

    # ------------------------------------------------------------------
    def _handle_alert(self, alert: dict) -> None:
        atype = alert.get("type", "UNKNOWN")
        src_ip = alert.get("src_ip", "0.0.0.0")
        details = alert.get("details", "")
        is_ml = alert.get("is_ml", False)

        if not self._should_fire(atype, src_ip):
            return

        self.logger.log(atype, src_ip, details)
        self._save_alert({
            "type": atype,
            "src_ip": src_ip,
            "details": details,
            "is_ml": is_ml,
        })

    # ------------------------------------------------------------------
    def _should_fire(self, attack_type: str, src_ip: str) -> bool:
        """Return True if alert passes cooldown AND rate limit."""
        now = time.time()

        # Per-(type, ip) cooldown
        key = (attack_type, src_ip)
        last = self.alert_counts.get(key, 0.0)
        if now - last < self.COOLDOWN_SECS:
            return False
        self.alert_counts[key] = now

        # Per-ip rate limit: max RATE_MAX alerts in RATE_WINDOW seconds
        dq = self.last_alerts[src_ip]
        # Prune old entries
        while dq and now - dq[0] > self.RATE_WINDOW:
            dq.popleft()
        if len(dq) >= self.RATE_MAX:
            return False
        dq.append(now)

        return True

    # ------------------------------------------------------------------
    def _save_alert(self, alert: dict) -> None:
        """Persist alert to SQLite via Flask-SQLAlchemy inside app context."""
        try:
            from dashboard.app import db, Alert
            with self._app.app_context():
                record = Alert(
                    attack_type=alert["type"][:50],
                    src_ip=alert["src_ip"][:50],
                    details=alert["details"][:255],
                    is_ml=bool(alert.get("is_ml", False)),
                )
                db.session.add(record)
                db.session.commit()
        except Exception as exc:
            # Never crash the sniff loop
            print(f"[WARN] DB write failed: {exc}")
