# Suricata NIDS — Network Intrusion Detection & Alert Dashboard

A lightweight, passive **Network Intrusion Detection System (NIDS)** built on Ubuntu using **Suricata**, **tcpdump**, **Wireshark**, and a zero-dependency **Python Alert & Severity Dashboard**. The project monitors loopback (`lo`) traffic on `192.168.56.101`, detects reconnaissance, port-scanning, and unauthorized HTTP `/admin` access using custom rules, and visualizes alerts in real time.

---

## Key Features

* **Passive Traffic Monitoring:** Inspects network traffic on the loopback interface (`lo`, `192.168.56.101`) without interrupting active services.
* **Custom Suricata Ruleset (`rules/local.rules`):**
  * **`SID 1000001` (Medium):** Detects ICMP Echo Requests (`ping` sweeps / reachability probes).
  * **`SID 1000002` (High):** Detects rapid TCP `SYN` port scanning (`5` `SYN` packets from the same source within `5` seconds).
  * **`SID 1000003` (Critical):** Detects unauthorized HTTP requests targeting `/admin` on port `8080`.
* **Forensic Packet Capture:** Records raw packets via `tcpdump` (`captures/project_traffic.pcap`) for packet-level verification in Wireshark.
* **Zero-Dependency Web Dashboard (`scripts/dashboard.py`):** Built using Python's standard library (`http.server` and `re`) to parse `logs/fast.log` and `rules/local.rules` and display KPI cards, severity badges, and triage notes at `http://127.0.0.1:8501`.

---

## Project Structure

```text
ids-project/
├── captures/               # Raw packet captures (.pcap excluded from Git via .gitignore)
├── logs/
│   ├── eve.json            # Structured JSON event logs from Suricata
│   ├── fast.log            # Human-readable alert log
│   ├── stats.log           # Suricata engine performance statistics
│   └── suricata.log        # Suricata runtime & rule-loading logs
├── report/
│   ├── alerts_fast.log     # Snapshot of triggered alerts for reporting
│   ├── local.rules         # Copy of active custom detection rules
│   └── pcap_summary.txt    # Decoded packet summary generated via tcpdump
├── rules/
│   └── local.rules         # Custom Suricata detection signatures (SIDs 1000001–1000003)
├── scripts/
│   └── dashboard.py        # Web-based Alert & Severity Dashboard (:8501)
└── .gitignore              # Excludes large .pcap files and Python/OS clutter
