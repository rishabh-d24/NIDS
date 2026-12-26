# nids: a small network intrusion detection system

A learning project: a Python program that watches the network traffic of your own laptop and raises alerts for a few common attacks. It reads live traffic (with Npcap on Windows) or saved capture files (`.pcap`, `.pcapng`).

**Status:** rule-based detection works (steps 1–2 of the roadmap below). Machine learning and a dashboard are not built yet.

> **Use it only on your own laptop and network.** Capturing other people's traffic, or scanning machines that are not yours, can be illegal. To test it, attack only a machine you control (for example a virtual machine scanning your own laptop).

## What it detects

| Rule | What it looks for | Default (change in `config.toml`) |
|---|---|---|
| `port_scan` | One host probing many different ports on another host (TCP SYN/FIN/NULL/Xmas probes, and UDP packets that are not replies) | 25 ports within 10 s |
| `syn_flood` | Very many TCP connection attempts to one IP and port | 200 SYNs within 5 s |
| `icmp_flood` | Very many pings to one IP (IPv4 and IPv6) | 100 echo requests within 5 s |
| `arp_spoof` | An IP address that suddenly answers from a different MAC address (for example someone pretending to be your router) | any change |

After an alert, the same rule stays quiet about the same hosts for 60 s, so one attack gives one alert, not thousands.

## Setup (Windows)

1. Install Python 3.11 or newer from python.org.
2. Get the code and install the libraries:
   ```powershell
   git clone https://github.com/rishabh-d24/NIDS.git
   cd NIDS
   py -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements-dev.txt
   ```
3. For live capture only: install **Npcap** from https://npcap.com (the Wireshark installer includes it). Until then Scapy prints `WARNING: No libpcap provider available`; reading files and the tests still work.

## Try it without a network

`demo` writes a synthetic capture file: normal traffic plus one example of each attack. It only writes a file; nothing is sent on the network.

```powershell
.venv\Scripts\python.exe -m nids demo --out demo.pcap
.venv\Scripts\python.exe -m nids read demo.pcap
```

Output from a run on 2026-12-26 (times are shown in your own time zone):

```
[2026-01-01T05:30:20+05:30] MEDIUM port_scan: 10.0.0.66 probed 25 different ports on 10.0.0.10 within 10 s
[2026-01-01T05:30:31+05:30] HIGH   syn_flood: 200 connection attempts to 10.0.0.10:80 within 5 s from 200 source address(es)
[2026-01-01T05:30:40+05:30] MEDIUM icmp_flood: 100 pings to 10.0.0.10 within 5 s from 1 source address(es)
[2026-01-01T05:30:50+05:30] HIGH   arp_spoof: 10.0.0.1 changed from MAC 02:00:00:00:00:01 to 02:00:00:00:00:66
Packets analysed: 1157 (arp 7, icmp 310, tcp 740, udp 100)
Alerts: 4 (arp_spoof 1, icmp_flood 1, port_scan 1, syn_flood 1)
Alerts file: alerts.jsonl
```

The demo's normal traffic (40 DNS lookups, 30 HTTPS connections, pings, a QUIC conversation) gives no alerts.

## Watch live traffic

Open PowerShell **as Administrator** in the project folder, then:

```powershell
.venv\Scripts\python.exe -m nids interfaces
.venv\Scripts\python.exe -m nids live --iface "Wi-Fi"
```

`--iface` takes the Windows name of the connection (usually `Wi-Fi` or `Ethernet`) or the adapter name shown by `interfaces`. Without `--iface`, Scapy picks the interface of your default route. Press Ctrl+C to stop; the program then prints a summary. Useful options:

- `--filter "tcp or arp"`: capture filter (BPF syntax), to look at less traffic
- `--count 1000`: stop after 1000 packets
- `--alerts my_alerts.jsonl`: where to write alerts (default `alerts.jsonl`; `--alerts ""` for none)
- `--config config.toml`: your own thresholds (copy `config.example.toml`)
- `--quiet`: write alerts only to the file

To check that it works, run a port scan **from a virtual machine against your own laptop**, for example `nmap -sS <your laptop's IP>`, and watch for a `port_scan` alert.

## Alerts file

One JSON object per line, easy to load in Python or pandas:

```json
{"time": "2026-01-01T05:30:20+05:30", "ts": 1767225620.48, "rule": "port_scan", "severity": "medium", "message": "10.0.0.66 probed 25 different ports on 10.0.0.10 within 10 s", "src_ip": "10.0.0.66", "dst_ip": "10.0.0.10", "details": {"distinct_ports": 25, "window_seconds": 10.0}}
```

## How it works

```
packets (live or .pcap)
   │  nids/capture.py   Scapy packet  ->  PacketInfo (small plain record)
   ▼
nids/engine.py          passes each PacketInfo to every detector
   │  nids/rules.py     sliding time windows per host; thresholds; cooldowns
   ▼
nids/alerts.py          console line + alerts.jsonl
```

- `nids/packet.py`: `PacketInfo` and the TCP flag constants. The detectors never touch Scapy, so they are easy to test.
- `nids/config.py`: default thresholds and the optional TOML file.
- `nids/demo.py`: the synthetic demo capture.
- `nids/cli.py`: the `python -m nids` commands.

## Tests

```powershell
.venv\Scripts\python.exe -m pytest
```

40 tests (passing on 2026-12-26). They need no network and no Npcap.

## Limitations

- Simple thresholds catch noisy attacks; slow scans (for example one port every few seconds) stay below them.
- `syn_flood` counts SYNs only; a very busy server can trigger it.
- `arp_spoof` also fires for harmless MAC changes (a device that got a new IP address, a replaced router).
- It sees only the traffic that reaches your laptop's network adapter.
- It is a learning project, not a replacement for tools such as Suricata or Zeek.

## Roadmap

1. ~~Setup~~
2. ~~Rule-based detector~~
3. Machine learning: group packets into flows, compute flow features, and train a model on a public dataset (for example CIC-IDS2017 or UNSW-NB15; read each dataset's license first). The live flow builder must compute the same features as the dataset, or the model will not work on live traffic.
4. Dashboard (Streamlit or Flask).

## Privacy

Capture files show your IP addresses and the sites you visit. `.gitignore` keeps `*.pcap`, `*.pcapng`, `data/`, `models/` and `alerts*.jsonl` out of git; do not force-add them.

## License

No license chosen yet. Without one, others may read the code on GitHub but not reuse it. MIT is a common choice for learning projects.
