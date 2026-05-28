"""
SentinelIDS — main.py
Entry point: interface selection, Flask dashboard launch, scapy sniff loop.
"""

from __future__ import annotations

import sys
import threading

from scapy.all import get_if_list

from ids.core import SentinelIDS
from dashboard.app import create_app, set_ids


def list_interfaces() -> list[str]:
    """Return all available network interfaces."""
    try:
        return get_if_list()
    except Exception:
        return []


def _get_iface_description(network_name: str) -> str:
    """Return human-readable description for a network_name, or empty string."""
    try:
        from scapy.all import IFACES
        for iface in IFACES.values():
            if iface.network_name == network_name:
                return iface.description or ""
    except Exception:
        pass
    return ""


def _smart_auto_select(ifaces: list[str]) -> str:
    """
    Pick the best real interface by ranking descriptions.
    Priority: Ethernet > Wi-Fi > anything else, skipping virtual/loopback/WAN miniport.
    """
    SKIP_KEYWORDS = (
        "loopback", "miniport", "bluetooth", "virtual", "pseudo",
        "wan", "direct", "monitor",
    )
    PREFER_ETHERNET = ("ethernet", "realtek", "intel(r) ethernet", "gbe", "lan")
    PREFER_WIFI     = ("wi-fi", "wifi", "wireless", "ax", "802.11", "wlan")

    ethernet_candidates = []
    wifi_candidates     = []
    other_candidates    = []

    for iface in ifaces:
        desc = _get_iface_description(iface).lower()
        if any(k in desc for k in SKIP_KEYWORDS):
            continue
        if any(k in desc for k in PREFER_ETHERNET):
            ethernet_candidates.append(iface)
        elif any(k in desc for k in PREFER_WIFI):
            wifi_candidates.append(iface)
        else:
            other_candidates.append(iface)

    for pool in (ethernet_candidates, wifi_candidates, other_candidates):
        if pool:
            return pool[0]

    # Fallback: first interface
    return ifaces[0]


def pick_interface() -> str:
    """List interfaces, prompt user; Enter = smart auto-select."""
    ifaces = list_interfaces()
    if not ifaces:
        print("[ERROR] No network interfaces found.")
        sys.exit(1)

    print("\nAvailable network interfaces:")
    for idx, iface in enumerate(ifaces):
        desc = _get_iface_description(iface)
        label = f"  [{idx}] {iface}"
        if desc:
            label += f"  ({desc})"
        print(label)

    print("\nEnter interface number (or press Enter to auto-select): ", end="", flush=True)
    raw = input().strip()

    if raw == "":
        chosen = _smart_auto_select(ifaces)
        print(f"[*] Auto-selected: {chosen}  ({_get_iface_description(chosen)})")
        return chosen

    try:
        idx = int(raw)
        if 0 <= idx < len(ifaces):
            print(f"[*] Selected: {ifaces[idx]}")
            return ifaces[idx]
        else:
            chosen = _smart_auto_select(ifaces)
            print(f"[ERROR] Index out of range. Using smart auto: {chosen}")
            return chosen
    except ValueError:
        chosen = _smart_auto_select(ifaces)
        print(f"[ERROR] Invalid input. Using smart auto: {chosen}")
        return chosen


if __name__ == "__main__":
    iface = pick_interface()

    # Initialise Flask app and start in daemon thread
    flask_app = create_app()
    dashboard_thread = threading.Thread(
        target=lambda: flask_app.run(host="0.0.0.0", port=5000, use_reloader=False, debug=False),
        daemon=True,
        name="DashboardThread",
    )
    dashboard_thread.start()
    print("[*] Dashboard running at http://127.0.0.1:5000")

    # Instantiate IDS and link to dashboard
    ids = SentinelIDS(flask_app)
    set_ids(ids)

    print(f"[*] Starting SentinelIDS on interface: {iface}")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        ids.start(iface)
    except KeyboardInterrupt:
        print("\n[*] Stopping SentinelIDS…")
        ids.ml_detector.save_model()
        print("[*] Shutdown complete.")
    except PermissionError:
        print(
            "[ERROR] Permission denied when starting packet capture.\n"
            "        Please Run as Administrator (Windows) or root (Linux/macOS)."
        )
        sys.exit(1)
