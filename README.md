# NIDS — Network Intrusion Detection System

**NIDS** is a real-time network intrusion detection tool built with Python.
It captures live traffic using Scapy, applies six detection heuristics, and
surfaces alerts through a Flask web dashboard with matplotlib visualizations.

> **IMPORTANT DISCLAIMER**  
> This tool is intended **ONLY** for use on networks you own or have explicit
> **written permission** to monitor. Unauthorized packet capture is illegal
> in many jurisdictions. The authors assume **no liability** for any misuse.
> By using this software you agree to abide by all applicable laws.

---

## Detection Capabilities

| Detection          | Technique                                                                 |
|--------------------|---------------------------------------------------------------------------|
| **Port Scan**      | Tracks unique destination ports per source IP over a 10 s sliding window. Alerts when >20 packets to distinct ports are seen from the same source. |
| **SYN Flood**      | Counts TCP SYN packets (no ACK flag) per source IP in a 5 s window. Alerts at ≥100 SYN packets from one sender. |
| **DNS Tunneling**  | Monitors DNS response sizes (>512 B flagged) and excessive query rates (>30 queries/30 s to the same name). |
| **ARP Spoofing**   | Builds an IP→MAC mapping from ARP replies. Alerts when the same IP is claimed by a different MAC. |
| **Suspicious Protocols** | Flags connections on known-dangerous ports (Telnet, SMB, RDP, VNC, etc.) and unusual IP protocols (GRE, ESP, AH). |
| **Bandwidth Spike**| Samples interface byte counters via `psutil` every 2 s. Alerts when throughput exceeds 3× the trailing average. |

---

## Architecture

```
nids/
├── pyproject.toml             # Package metadata & dependencies
├── README.md
└── nids/
    ├── __init__.py
    ├── main.py                 # Orchestrator (NIDS class, signal handling, CLI)
    ├── sniffer.py              # Scapy-based packet capture (background thread)
    ├── utils.py                # Alert model, SlidingWindowCounter, logger
    ├── visualizer.py           # Matplotlib chart generation (Agg backend)
    ├── webui.py                # Flask app (dashboard, REST API)
    ├── static/                 # Generated plot images
    ├── templates/
    └── detectors/
        ├── __init__.py
        ├── port_scan.py
        ├── syn_flood.py
        ├── dns_tunnel.py
        ├── arp_spoof.py
        ├── suspicious_proto.py
        └── bandwidth.py
```

### Data flow

```
NIC → Scapy sniffer (callback per packet)
              │
              v
      ┌───────┴───────┐
      │  Detector 1   │  ← port_scan.py
      │  Detector 2   │  ← syn_flood.py
      │  …            │
      │  Detector 6   │  ← bandwidth.py (timer-based)
      └───────┬───────┘
              │ Alert?
              v
        AlertStore
         (list, thread-safe)
          │        │
          v        v
      Flask UI   Visualizer (matplotlib)
      :5000       static/*.png
```

---

## Setup

### Requirements

- **Python ≥ 3.10**
- Linux (recommended) or macOS. Windows support is limited by Scapy's
  packet capture backend — use Npcap/WinPcap.
- Root / administrator privileges are required for raw socket access.

### Install

```bash
# Clone or copy the project, then:
cd nids

# Create a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate

# Install the package with dependencies
pip install .
```

Or install with development extras:

```bash
pip install -e ".[dev]"
```

### Run

```bash
# Basic usage (root required)
sudo venv/bin/nids

# Specify an interface
sudo venv/bin/nids -i eth0

# Change web dashboard host/port
sudo venv/bin/nids --web-host 0.0.0.0 --web-port 8080

# Disable the web UI (CLI-only mode)
sudo venv/bin/nids --no-web

# Show help
nids --help
```

---

## Usage

Once running:

1. **Dashboard** — open `http://127.0.0.1:5000` in a browser. The page
   auto-refreshes every 10 seconds. Alert counts, recent alerts, and four
   live-updating plots are displayed.
2. **REST API** — endpoints at `/api/alerts` and `/api/stats` return JSON.
3. **CLI output** — Alerts are logged to stdout with timestamps and
   severity levels.

### Interpreting alerts

| Severity  | Meaning                                                        |
|-----------|----------------------------------------------------------------|
| `LOW`     | Informational; e.g., a known-service port was contacted.       |
| `MEDIUM`  | Notable but not immediately dangerous; DNS rate alerts, spikes.|
| `HIGH`    | Likely malicious; port scan, ARP spoof, DNS exfiltration.      |
| `CRITICAL`| Imminent threat; SYN flood in progress.                        |

---

## Limitations

- **Heuristic only** — NIDS uses simple threshold-based heuristics, not
  machine learning or signature databases. Tuning thresholds to your
  environment is essential.
- **Single-host** — Designed for monitoring one interface / host. It does
  not correlate across multiple sensors.
- **No packet filtering** — All packets reaching the sniffer callback are
  run through every detector. On high-throughput links (>~500 Mbps) packet
  loss in Scapy is likely.
- **No stateful TCP reassembly** — Only individual packet headers are
  inspected.
- **No persistence** — Alerts exist only in memory. Restarting NIDS clears
  the alert store.
- **Not a replacement** — This is a learning / demonstration tool and
  should **not** be relied upon as a sole security measure in production.

---

## Customization

Thresholds in each detector module (e.g. `SCAN_THRESHOLD = 20` in
`port_scan.py`) can be adjusted without touching other files. Edits take
effect on the next run.

---

## License

MIT
