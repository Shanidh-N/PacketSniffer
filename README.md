# ⚡ Packet Sniffer & Traffic Logger

A full-featured network packet sniffer built with Python and Scapy.
Captures live packets, parses IP/TCP/UDP headers, and logs HTTP traffic.

---

## 📁 Project Structure

```
packet_sniffer/
├── gui.py            ← GUI application (dark cyberpunk theme)
├── cli.py            ← Terminal / CLI mode
├── sniffer_core.py   ← Core engine (capture + parsing + logging)
├── requirements.txt  ← Python dependencies
├── run_gui.bat       ← Windows launcher (GUI)
├── run_cli.bat       ← Windows launcher (CLI)
├── run_gui.sh        ← Linux/Mac launcher (GUI)
├── run_cli.sh        ← Linux/Mac launcher (CLI)
└── logs/
    ├── http_traffic.log   ← HTTP requests log (auto-created)
    └── all_packets.log    ← All packets log (auto-created)
```

---

## ⚙️ Requirements

- Python 3.8+
- Scapy (for live capture)
- tkinter (bundled with Python on most systems)

---

## 🚀 Installation

### Step 1 – Install Python
Download from https://www.python.org/downloads/

### Step 2 – Install Scapy
```bash
pip install scapy
```

### Step 3 – Run the app

#### Windows (GUI):
```
Double-click run_gui.bat
OR
python gui.py
```

#### Linux / macOS (GUI):
```bash
sudo python3 gui.py
```

#### CLI Mode:
```bash
# Windows (run as Administrator):
python cli.py

# Linux / macOS:
sudo python3 cli.py
```

---

## ⚠️ Permissions

Live packet capture requires elevated privileges:

| OS      | Requirement                        |
|---------|------------------------------------|
| Windows | Run as Administrator               |
| Linux   | `sudo python3 gui.py`              |
| macOS   | `sudo python3 gui.py`              |

> **Demo Mode**: If Scapy is not installed or no root access, the app
> automatically runs in Demo Mode with simulated packets so you can
> still see the interface working.

---

## 🖥️ GUI Features

| Feature              | Description                              |
|----------------------|------------------------------------------|
| Live Packet Table    | Color-coded by protocol (TCP/UDP/HTTP/ICMP) |
| Packet Detail Panel  | Full header breakdown per selected packet |
| HTTP Traffic Log     | Real-time HTTP methods, URLs, hosts      |
| Protocol Filter      | Filter view: ALL / TCP / UDP / HTTP / ICMP |
| BPF Filter Input     | Custom Berkeley Packet Filter expression |
| Interface Selector   | Choose network interface to sniff        |
| Auto-scroll          | Keep up with live traffic                |
| Export Log           | Save HTTP log to any path                |
| Stats Counter        | Live totals for each protocol            |

---

## 📋 Log Files

### `logs/http_traffic.log`
```
[14:32:01.234] HTTP | 192.168.1.10 -> 93.184.216.34
  Method/URL : GET /index.html HTTP/1.1
  Host       : example.com
  ──────────────────────────────────────────────────
```

### `logs/all_packets.log`
```
[14:32:01.234] #    1 | TCP   | 192.168.1.10         -> 93.184.216.34        | Port 54231  -> 80     | 512 bytes
```

---

## 🔍 Supported Protocols

- **IP** – Source/Destination address parsing
- **TCP** – Port parsing, flags, HTTP detection on port 80
- **UDP** – Port parsing (DNS on 53, etc.)
- **ICMP** – Ping/traceroute detection
- **HTTP** – Method, URL, Host header extraction

---

## 🎓 Academic Note

This tool is intended for educational use on networks you own or have
explicit permission to monitor. Unauthorized packet sniffing may be
illegal in your jurisdiction.

---

## 💡 Tips

- Use BPF filter `tcp port 80` to capture only HTTP
- Use `udp port 53` to see DNS queries
- Use `host 192.168.1.1` to monitor a specific IP
- Run on a local network to see real HTTP traffic
