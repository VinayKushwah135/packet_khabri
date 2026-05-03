# PacketKhabri 🛡️

> **A lightweight real-time Network Intrusion Detection System (NIDS)**  
> for zero-trust Wi-Fi environments — built for hackathons.

---

## What It Detects

| Attack | Mechanism | Severity |
|---|---|---|
| **ARP Spoofing** | Monitors MAC→IP bindings; flags conflicts | 🔴 CRITICAL |
| **DNS Poisoning** | Detects untrusted DNS servers & sudden IP changes | 🟠 HIGH |
| **DHCP Flooding** | Counts DHCP Discover/Request burst from many MACs | 🔴 CRITICAL |

---

## Project Structure

```
packetkhabri/
├── main.py                     ← Entry point (CLI args, launches UI)
├── requirements.txt
├── setup.sh                    ← Linux / macOS setup
├── setup.bat                   ← Windows setup
├── README.md
│
├── sniffer/
│   └── packet_sniffer.py       ← Scapy packet capture (daemon thread)
│
├── detection/
│   └── attack_detector.py      ← Stateful ARP / DNS / DHCP detection
│
├── ui/
│   └── dashboard.py            ← PyQt5 dark-theme dashboard
│
├── utils/
│   ├── helpers.py              ← Logging, formatting, OS checks
│   └── simulator.py            ← Demo attack injector (no real network needed)
│
└── logs/
    ├── packetkhabri_<date>.log ← System log
    └── alerts_<date>.log       ← Alert log
```

---

## Quick Start

### 1. Install Dependencies

**Linux / macOS**
```bash
bash setup.sh
source venv/bin/activate
```

**Windows** (run as Administrator)
```
setup.bat
```

### 2. Run PacketKhabri

#### Demo Mode *(no root / no Npcap required)*
```bash
python main.py --demo
```
This injects simulated ARP spoofing, DNS poisoning, and DHCP floods into the UI — perfect for a hackathon demo.

#### Live Capture Mode

**Linux:**
```bash
sudo python main.py
# Or with a specific interface:
sudo python main.py --iface wlan0
```

**Windows** (run terminal as Administrator):
```
python main.py
```
> ⚠️ **Windows requires [Npcap](https://npcap.com/#download)** — download and install before running live capture.

---

## System Requirements

| Platform | Requirement |
|---|---|
| Python | 3.10+ |
| Linux | `libpcap-dev`, root privileges |
| Windows | [Npcap](https://npcap.com/#download), Administrator |
| macOS | `libpcap` (via brew), root |

---

## How It Works

```
┌─────────────────────┐    queue     ┌──────────────────────┐
│   PacketSniffer     │ ──────────→  │   AttackDetector     │
│  (Scapy, daemon     │              │  ARP / DNS / DHCP    │
│   thread)           │              │  stateful rules      │
└─────────────────────┘              └──────────┬───────────┘
                                                │ on_alert()
                                      ┌─────────▼───────────┐
                                      │   PyQt5 Dashboard   │
                                      │  (SignalBridge for  │
                                      │   thread safety)    │
                                      └─────────────────────┘
```

1. **PacketSniffer** runs Scapy's `sniff()` in a background daemon thread using a BPF filter (`arp or port 53 or port 67/68`) for efficiency.
2. Each packet is parsed into a clean dict and pushed to a shared `queue.Queue`.
3. **The UI polls** the queue every 80 ms, runs **AttackDetector.analyze()** on each packet, and updates the live stream panel.
4. When a threat is confirmed, `on_alert()` fires — the `SignalBridge` safely emits a Qt signal from any thread to update the UI.
5. Alerts and logs are written to `logs/`.

---

## Detection Logic

### ARP Spoofing
- Tracks `{IP → set_of_MACs}` 
- If 2+ distinct MACs claim the same IP → **CRITICAL alert**
- First-seen MAC is ground truth; any new MAC triggers detection

### DNS Poisoning
- All DNS replies from servers **not in the trusted list** → **HIGH alert**
- Tracks known IPs per domain; sudden new IP → **HIGH alert**
- Trusted servers: Google (8.8.8.8), Cloudflare (1.1.1.1), Quad9 (9.9.9.9)

### DHCP Flooding
- Sliding 10-second window; counts DHCP Discover/Request packets
- ≥ 20 requests in window → **HIGH/CRITICAL alert**
- Tracks unique source MACs — high MAC diversity = starvation attack

---

## Demo Script (Scripted Sequence)

Select **"Demo / Simulation"** in the sidebar, click **Start Monitoring**, then watch:

| Phase | Duration | Attack |
|---|---|---|
| 1 | 10 s | Normal background traffic |
| 2 | 5 s  | ARP Spoofing (gateway 192.168.1.1) |
| 3 | 5 s  | DNS Poisoning (paypal.com, gmail.com) |
| 4 | 10 s | DHCP Flooding (30 burst requests) |
| 5 | 5 s  | Normal traffic (cool-down) |

---

## Configuration

Edit constants at the top of `detection/attack_detector.py`:

```python
TRUSTED_DNS_SERVERS = {"8.8.8.8", "1.1.1.1", ...}  # Add your local DNS

AttackDetector(
    arp_threshold  = 2,     # MACs per IP before alert
    dhcp_window    = 10.0,  # seconds for flood window
    dhcp_threshold = 20,    # requests in window = flood
    dns_trusted_only = True # alert on untrusted DNS servers
)
```

---

## Tech Stack

| Component | Technology |
|---|---|
| Packet Capture | [Scapy](https://scapy.net/) |
| GUI Framework | [PyQt5](https://pypi.org/project/PyQt5/) |
| Concurrency | `threading`, `queue.Queue` |
| Logging | Python `logging` + file handler |

---

## Team / Credits

Built at Hackathon — PacketKhabri Team  
*"Khabri" means "informer" in Hindi — your network's silent guardian.*

---

## License

MIT — free to use, modify, and demo.
