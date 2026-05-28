"""
ids/detectors/arp_spoof.py — ARPSpoofDetector
Detects ARP spoofing by tracking IP→MAC bindings and flagging changes.
"""

from __future__ import annotations

from typing import Optional


class ARPSpoofDetector:

    def __init__(self) -> None:
        # ip -> mac  (known-good ARP table)
        self.arp_table: dict[str, str] = {}

    # ------------------------------------------------------------------
    def analyze(self, pkt) -> Optional[dict]:
        try:
            from scapy.layers.l2 import ARP
            if not pkt.haslayer(ARP):
                return None

            arp = pkt[ARP]
            # op == 2 → is-at (ARP reply)
            if arp.op != 2:
                return None

            sender_ip: str = arp.psrc
            sender_mac: str = arp.hwsrc.lower()

            # Skip APIPA addresses
            if sender_ip.startswith("169.254."):
                return None

            if sender_ip in self.arp_table:
                known_mac = self.arp_table[sender_ip]
                if known_mac != sender_mac:
                    old = known_mac
                    # Update table to new MAC so we don't keep alerting same pair
                    self.arp_table[sender_ip] = sender_mac
                    return {
                        "type": "ARP_SPOOF",
                        "src_ip": sender_ip,
                        "details": (
                            f"ARP spoofing: IP {sender_ip} MAC changed "
                            f"from {old} -> {sender_mac}"
                        ),
                        "is_ml": False,
                    }
            else:
                self.arp_table[sender_ip] = sender_mac

        except Exception:
            pass
        return None
