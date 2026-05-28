# 🛡️ SentinelIDS — Sentinel Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square&logo=python)
![Flask](https://img.shields.io/badge/Flask-3.0+-black?style=flat-square&logo=flask)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.3+-orange?style=flat-square&logo=scikit-learn)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey?style=flat-square)

A real-time, Python-based network intrusion detection system that monitors live network traffic and detects common cyber attacks using a **dual-layer detection strategy** — rule-based signature detectors combined with an unsupervised machine learning anomaly detection engine.

> 🎓 Mini Project — B.Tech Computer Science & Engineering, Medicaps University, Indore  
> 👨‍💻 Developed by **Vaidik Khatri** (EN23CS3011104)

---

## 📸 Screenshots

### Live Dashboard
![Dashboard](docs/dashboard.png)

### Rule-Based Alert Table
![Alerts](docs/alerts.png)

### ML Anomaly Detection
![ML](docs/ml_anomaly.png)

---

## ✨ Features

- **Real-time packet capture** via Scapy on any network interface
- **4 Rule-Based Detectors:**
  - 🔴 Port Scan — detects nmap-style SYN probing (15 unique ports / 10s)
  - 🟠 SYN Flood — detects DoS attacks (500 pure SYNs / 2s)
  - 🟣 ARP Spoofing — detects Man-in-the-Middle via MAC table mismatch
  - 🟡 SSH Brute Force — detects credential stuffing (30 attempts / 60s)
- **ML Anomaly Detection** via Isolation Forest trained on 200,000 baseline samples
- **5-feature ML pipeline:** packets/sec, avg packet size, unique dst ports, SYN ratio, inter-arrival time
- **Alert fatigue prevention** — 60s cooldown + max 3 alerts/IP/min
- **Live SOC-style web dashboard** at `localhost:5000` with auto-refresh every 3s
- **SQLite persistence** — all alerts stored in `sentinelids.db`
- **ML model persistence** — trained model survives restarts via pickle serialisation
- **Human-readable ML explanations** — tells you exactly which features triggered detection

---

## 🏗️ Architecture

```
Network Interface (Npcap/libpcap)
        ↓
Scapy Packet Capture → analyze_packet()
        ↓
SentinelIDS Core Engine
    ├── PortScanDetector     (10s window, 15 ports)
    ├── SYNFloodDetector     (2s window, 500 SYNs)
    ├── ARPSpoofDetector     (event-based MAC diff)
    ├── SSHBruteForceDetector(60s window, 30 SYNs to :22)
    └── ML Anomaly Pipeline  (IsolationForest, 200k baseline)
        ↓
SQLite DB ←→ Flask REST API ←→ Analyst Browser
```

---

## 🚀 Installation

### Prerequisites
- Python 3.8+
- **Windows only:** [Npcap](https://npcap.com) — install with *WinPcap API-compatible mode* enabled
- **Linux/macOS:** `libpcap` (usually pre-installed)

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/yourusername/SentinelIDS.git
cd SentinelIDS

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run as Administrator (Windows) or root (Linux/macOS)
# Windows — open terminal as Administrator:
python main.py

# Linux/macOS:
sudo python main.py
```

### Open the Dashboard
```
http://localhost:5000
```

---

## 📋 Requirements

```
scapy>=2.5
flask>=3.0
flask-sqlalchemy>=3.0
scikit-learn>=1.3
numpy>=1.24
```

---

## 🖥️ Usage

When you start `main.py`, you'll be shown a list of network interfaces:

```
Available network interfaces:
  [0] WAN Miniport (Network Monitor)
  [1] Wi-Fi
  [4] Intel(R) Wi-Fi 6E AX211 160MHz   ← pick this for WiFi
  [9] Realtek Gaming GbE                ← pick this for Ethernet
```

Select the interface number and open `http://localhost:5000` in your browser.

**To stop:** Press `Ctrl+C` — the ML model saves automatically before exit.

---

## 🧪 Testing / Simulating Attacks

Use a Kali Linux VM in **Bridged network mode** targeting your host machine's IP.

| Attack | Command | Expected Alert |
|--------|---------|----------------|
| Port Scan | `sudo nmap -sS <host-ip>` | `PORT_SCAN` within 8s |
| SYN Flood | `sudo hping3 -S --flood -p 80 <host-ip>` | `SYN_FLOOD` within 2s |
| SSH Brute Force | `hydra -l root -P pass.txt ssh://<host-ip>` | `SSH_BRUTE_FORCE` within 60s |
| ARP Spoof | `sudo arpspoof -i eth0 -t <host-ip> <gateway>` | `ARP_SPOOF` immediately |

> ⚠️ Only test against machines you own. Never attack public IPs.

---

## 📁 Project Structure

```
SentinelIDS/
├── main.py                          # Entry point — interface selector + startup
├── requirements.txt
├── sentinelids.db                   # SQLite alerts database (auto-created)
├── sentinelids.log                  # Alert log file (auto-created)
├── sentinelids_model.pkl            # Trained ML model (auto-created)
├── ids/
│   ├── core.py                      # SentinelIDS orchestrator class
│   ├── logger.py                    # NetworkLogger
│   └── detectors/
│       ├── port_scan.py             # PortScanDetector
│       ├── syn_flood.py             # SYNFloodDetector
│       ├── arp_spoof.py             # ARPSpoofDetector
│       └── ssh_brute.py             # SSHBruteForceDetector
├── ids/ml/
│   ├── feature_extractor.py         # 5-feature vector computation
│   └── anomaly_detector.py          # IsolationForest ML engine
└── dashboard/
    ├── app.py                       # Flask app + SQLAlchemy ORM
    └── templates/
        └── index.html               # SOC-style dark dashboard UI
```

---

## 🤖 ML Pipeline

The Isolation Forest model trains on **200,000 packets** of baseline traffic before becoming active. It extracts 5 features per source IP using a 60-second rolling window:

| Feature | Description |
|---------|-------------|
| `packets_per_sec` | Transmission rate |
| `avg_packet_size` | Mean byte size |
| `unique_dst_ports` | Port spread (reconnaissance indicator) |
| `syn_ratio` | Fraction of SYN packets (flood indicator) |
| `avg_inter_arrival_ms` | Timing regularity (bot indicator) |

The model **self-retrains every 5,000 new samples**, adapting to evolving traffic patterns. Anomaly alerts include plain-English explanations of which features triggered detection.

---

## ⚙️ Detection Thresholds

| Detector | Threshold | Window |
|----------|-----------|--------|
| Port Scan | 15 unique ports | 10 seconds |
| SYN Flood | 500 pure SYNs | 2 seconds |
| ARP Spoof | Any MAC mismatch | Event-based |
| SSH Brute Force | 30 SYN to port 22 | 60 seconds |
| ML Anomaly | Isolation score = -1 | Rolling 60s |

---

## 🗄️ Database Schema

```sql
CREATE TABLE alert (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   DATETIME DEFAULT CURRENT_TIMESTAMP,
    attack_type VARCHAR(50) NOT NULL,   -- PORT_SCAN, SYN_FLOOD, etc.
    src_ip      VARCHAR(50) NOT NULL,
    details     VARCHAR(255) NOT NULL,
    is_ml       BOOLEAN DEFAULT FALSE
);
```

---

## 🔮 Future Scope

- [ ] Email / Telegram push notifications for critical alerts
- [ ] PCAP export for Wireshark forensic analysis
- [ ] Multi-interface simultaneous monitoring
- [ ] Pre-trained models on NSL-KDD / CICIDS2017 datasets
- [ ] Deep packet inspection (HTTP, DNS tunnelling)
- [ ] Dashboard login and multi-user support
- [ ] PDF incident report export

---

## 📚 References

- Liu, F. T., Ting, K. M., Zhou, Z.-H. (2008). *Isolation Forest*. ICDM 2008.
- Anderson, J. P. (1980). *Computer Security Threat Monitoring and Surveillance*.
- [Scapy Documentation](https://scapy.readthedocs.io)
- [scikit-learn IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Flask Documentation](https://flask.palletsprojects.com)

---

## 📄 License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

## 👨‍💻 Author

**Vaidik Khatri**  
B.Tech Computer Science & Engineering (III Year)  
Medicaps University, Indore  
EN23CS3011104

*Guided by Prof. Ankit Gupta & Prof. Laxmi Kag*
