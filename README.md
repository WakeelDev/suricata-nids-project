Here is a clean, ready-to-use `README.md` tailored to your exact repository structure, ruleset, workflow, and dashboard, followed by the commands to add and push it to GitHub.

```markdown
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

```

---

## Prerequisites

* **OS:** Ubuntu Linux (tested on VirtualBox VM `192.168.56.101`)
* **Tools:**
* `suricata` (tested with Suricata 8.0.8)
* `tcpdump`
* `wireshark`
* `python3` (standard library only; no external `pip` packages required)
* `curl` & `iputils-ping`



---

## Custom Detection Rules (`rules/local.rules`)

| SID | Severity | Protocol / Port | Trigger Condition | Alert Message |
| --- | --- | --- | --- | --- |
| `1000001` | Medium | ICMP (`any`) | ICMP Echo Request (`itype:8`) | `LOCAL TEST 1 - ICMP Ping Detected` |
| `1000002` | High | TCP (`any`) | `5` `SYN` packets from a single source within `5s` | `LOCAL TEST 2 - TCP SYN Port Probe` |
| `1000003` | Critical | HTTP (`8080`) | HTTP request URI containing `/admin` | `LOCAL TEST 3 - Suspicious HTTP /admin Access` |

---

## Step-by-Step Execution Guide

### 1. Validate Configuration & Rules

```bash
cd ~/ids-project
cat rules/local.rules
sudo suricata -T -c /etc/suricata/suricata.yaml -S ~/ids-project/rules/local.rules

```

### 2. Run Live Capture, Sensor & Test Traffic (4 Terminals)

* **Terminal 1 — Start Target HTTP Server (Port `8080`):**
```bash
cd ~/ids-project
python3 -m http.server 8080 --bind 192.168.56.101

```


* **Terminal 2 — Start Raw Packet Capture (`tcpdump`):**
```bash
cd ~/ids-project
sudo tcpdump -i lo -w ~/ids-project/captures/project_traffic.pcap

```


* **Terminal 3 — Start Suricata Sensor in Live Mode:**
```bash
cd ~/ids-project
sudo suricata -c /etc/suricata/suricata.yaml -S ~/ids-project/rules/local.rules -i lo -l ~/ids-project/logs/

```


* **Terminal 4 — Run Benign Baseline & Controlled Attack Tests:**
```bash
cd ~/ids-project

# Test 0: Benign baseline request (expected: 0 alerts)
curl -s [http://192.168.56.101:8080/](http://192.168.56.101:8080/) > /dev/null

# Test 1: Trigger SID 1000001 (ICMP Ping)
ping -c 3 192.168.56.101

# Test 2: Trigger SID 1000002 (Rapid TCP SYN Probe across 5 ports in <5s)
python3 -c '
import socket
for port in [8081, 8082, 8083, 8084, 8085]:
    s = socket.socket()
    s.settimeout(0.2)
    try:
        s.connect(("192.168.56.101", port))
    except:
        pass
    s.close()
'

# Test 3: Trigger SID 1000003 (Unauthorized HTTP /admin Access)
curl -s [http://192.168.56.101:8080/admin](http://192.168.56.101:8080/admin) > /dev/null

```



After all four tests finish, press **`Ctrl+C`** in **Terminals 1, 2, and 3** to stop the HTTP server, `tcpdump`, and Suricata cleanly.

---

## Inspecting Logs & Wireshark Evidence

1. **View Suricata Alerts:**
```bash
cat ~/ids-project/logs/fast.log

```


2. **Analyze Packets in Wireshark:**
```bash
wireshark ~/ids-project/captures/project_traffic.pcap &

```


Useful Wireshark display filters:
* `tcp.port == 8080` — Inspect benign `GET /` and malicious `GET /admin` HTTP traffic.
* `icmp` — Inspect ICMP Echo Request/Reply packets (`SID 1000001`).
* `tcp.flags.syn == 1 && tcp.flags.ack == 0` — Isolate outbound TCP `SYN` scan probes (`SID 1000002`).



---

## Launching the Alert & Severity Dashboard

Start the Python web dashboard in the background and open it in Firefox:

```bash
cd ~/ids-project
nohup python3 ~/ids-project/scripts/dashboard.py > /tmp/dashboard.log 2>&1 &
firefox [http://127.0.0.1:8501](http://127.0.0.1:8501) &

```

---

## License

This project was developed for academic and educational network security demonstration purposes.

```

---

### How to Add & Push `README.md` to Your GitHub Repo

Run these commands in your Ubuntu terminal inside `~/ids-project`:

```bash
cd ~/ids-project
nano README.md

```

Paste the Markdown above into `README.md`, save and exit (`Ctrl+O`, **Enter**, `Ctrl+X`), then commit and push it to GitHub:

```bash
git add README.md
git commit -m "Add project README documentation"
git push

```
