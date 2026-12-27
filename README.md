# Network Threat Monitor

**Real-time intrusion detection for your own laptop: rule-based detectors and a machine-learning model watch the network traffic, raise alerts, and show them on a live dashboard.**

A learning project: a Python program that watches the network traffic of your own laptop and raises alerts for a few common attacks. It reads live traffic (with Npcap on Windows) or saved capture files (`.pcap`, `.pcapng`). The Python package and its commands are called `nids` (`python -m nids ...`).

**Status:** all four roadmap steps are done: rule-based detection, flow recording, a machine-learning model trained on the public CIC-IDS2017 dataset (`--ml`), and a local dashboard in your web browser (`dashboard`). It has been tried live on the owner's laptop: 5 minutes of normal traffic and one port scan (see [ML alerts](#ml-alerts---ml)).

> **Use it only on your own laptop and network.** Capturing other people's traffic, or scanning machines that are not yours, can be illegal. To test it, attack only a machine you control (for example a virtual machine scanning your own laptop).

## What it detects

| Rule | What it looks for | Default (change in `config.toml`) |
|---|---|---|
| `port_scan` | One host probing many different ports on another host (TCP SYN/FIN/NULL/Xmas probes, and UDP packets that are not replies) | 25 ports within 10 s |
| `syn_flood` | Very many TCP connection attempts to one IP and port (in live capture, not counting those your laptop sends itself) | 200 SYNs within 5 s |
| `icmp_flood` | Very many pings to one IP (IPv4 and IPv6) | 100 echo requests within 5 s |
| `arp_spoof` | An IP address that suddenly answers from a different MAC address (for example someone pretending to be your router) | any change |

After an alert, the same rule stays quiet about the same hosts for 60 s, so one attack gives one alert, not thousands.

With `--ml`, a fifth rule, `ml_flow`, asks a trained model about every finished connection (see [Machine learning](#machine-learning-training-the-flow-classifier)).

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

Install [Npcap](https://npcap.com/#download) first (the free installer; keep its default options). Then open PowerShell in the project folder. It needs to be **as Administrator** only if you ticked "Restrict Npcap driver's access to Administrators only" (with the defaults, live capture worked without it on 2026-12-26).

```powershell
.venv\Scripts\python.exe -m nids interfaces
.venv\Scripts\python.exe -m nids live --iface "Wi-Fi"
```

`--iface` takes the Windows name of the connection (usually `Wi-Fi` or `Ethernet`) or the adapter name shown by `interfaces`. Without `--iface`, Scapy picks the interface of your default route. Press Ctrl+C to stop; the program then prints a summary. Useful options:

- `--filter "tcp or arp"`: capture filter (BPF syntax), to look at less traffic
- `--count 1000`: stop after 1000 packets; `--duration 300`: stop after 300 seconds
- `--alerts my_alerts.jsonl`: where to write alerts (default `alerts.jsonl`); `--no-alerts` for no file
- `--flows flows.csv`: also record every connection with its features (see below); add `--flow-format cic` for the CIC-IDS2017 features
- `--config config.toml`: your own thresholds (copy `config.example.toml`)
- `--quiet`: write alerts only to the file

To check that it works, run a port scan **from a virtual machine against your own laptop**, for example `nmap -sS <your laptop's IP>`, and watch for a `port_scan` alert.

## Alerts file

One JSON object per line, easy to load in Python or pandas:

```json
{"time": "2026-01-01T05:30:20+05:30", "ts": 1767225620.48, "rule": "port_scan", "severity": "medium", "message": "10.0.0.66 probed 25 different ports on 10.0.0.10 within 10 s", "src_ip": "10.0.0.66", "dst_ip": "10.0.0.10", "details": {"distinct_ports": 25, "window_seconds": 10.0}}
```

## Dashboard

See the alerts file (and, if you like, a flows file) as charts and a table in your web browser:

```powershell
.venv\Scripts\python.exe -m nids dashboard --alerts alerts.jsonl --flows flows.csv
```

Then open the address it prints, `http://127.0.0.1:8050/`. Press Ctrl+C to stop it.

- **What it shows:** a title band with the detectors, a live/paused indicator and the current threat level (the highest severity among the alerts, or "All clear"); totals by severity; alerts over time, by detector; alerts by detector; the addresses that triggered the most alerts; the latest 500 alerts (newest first, with a rule filter). With `--flows` it also shows flows by protocol and the top destination ports. Every chart has a table view and a tooltip on hover.
- **Live:** it reads the files again whenever they change and refreshes every 5 seconds, so you can leave it open next to `live` in a second terminal. Use the same `--alerts` file in both.
- **Private:** it listens on `127.0.0.1` only (no other computer can open it), answers only requests addressed to `127.0.0.1` or `localhost`, and loads nothing from the internet. It only reads the files.
- **No extra packages:** it uses Python's built-in web server, and the page draws its own charts.
- `--port 8051` if 8050 is busy. It follows your system's light or dark mode.
- **Tried live** (2026-12-27): open next to a capture on the WSL adapter while the owner ran the `nmap` scan below from Ubuntu. Both `port_scan` alerts (60 s apart, the rule's cooldown) appeared within the 5-second refresh, without reloading the page. That test also found that `--flows` files were not saved during `live` until about 8 KB of rows had piled up; flows are now written to disk as each one ends.

Try it on the demo capture:

```powershell
.venv\Scripts\python.exe -m nids demo --out data/demo.pcap
.venv\Scripts\python.exe -m nids read data/demo.pcap --alerts data/alerts_demo.jsonl --flows data/flows_demo.csv
.venv\Scripts\python.exe -m nids dashboard --alerts data/alerts_demo.jsonl --flows data/flows_demo.csv
```

For busier charts, use the **full demo** (`demo --full`): 10 minutes of synthetic normal traffic and 16 attacks from 8 different sources (6 port scans, 5 SYN floods, 3 ping floods, 2 ARP spoofs; two of them at the same time as another attack). Reading it gives exactly 16 alerts, one for each attack, and none for the normal traffic (checked by the tests). `read` adds to an existing alerts file, so use new file names, or delete the old files first:

```powershell
.venv\Scripts\python.exe -m nids demo --full --out data/full_demo.pcap
.venv\Scripts\python.exe -m nids read data/full_demo.pcap --alerts data/alerts_full.jsonl --flows data/flows_full.csv
.venv\Scripts\python.exe -m nids dashboard --alerts data/alerts_full.jsonl --flows data/flows_full.csv
```

Floods sent from many addresses at once show as "(many addresses)" under Top sources.

## Flows (input for machine learning)

`--flows FILE` (with `read` or `live`) groups packets into **flows**: all packets of one conversation between two endpoints (IP + port, one protocol), in both directions. The host that sent the first packet is the source; its packets are "forward", the replies "backward". Each flow becomes one CSV row with 30 features:

- size: `duration`, packets and bytes in each direction, packet-length min/max/mean/std in each direction
- timing: gaps between packets (`flow_iat_*`, `fwd_iat_*`, `bwd_iat_*`), `bytes_per_s`, `packets_per_s`
- shape: `down_up_ratio` (backward / forward packets), TCP flag counts (`syn_count` ... `urg_count`)

Lengths count the IP packet (IP header and everything after it), so Wi-Fi and Ethernet captures give the same numbers. A flow ends after 60 s without packets, after 300 s in total (long downloads are cut into pieces), on a TCP reset, after both sides have closed the connection (FIN), or when the capture stops; the `end_reason` column says which.

```powershell
.venv\Scripts\python.exe -m nids read demo.pcap --no-alerts --flows flows.csv
```

On the demo capture this wrote 473 flows (run on 2026-12-26). One of the HTTPS connections, as a row (some columns left out):

```
start_time  : 2026-01-01T05:30:02.000+05:30
src_ip      : 10.0.0.10        src_port : 40000
dst_ip      : 192.0.2.10       dst_port : 443
proto       : tcp              end_reason : fin
duration    : 0.13
fwd_packets : 5                bwd_packets : 3
fwd_bytes   : 400              bwd_bytes   : 920
syn_count   : 2                fin_count   : 2
```

### CIC-IDS2017 format (`--flow-format cic`)

The machine-learning model will be trained on the corrected CIC-IDS2017 dataset, whose flows were made by a tool called CICFlowMeter. A model only works on our flows if every feature is computed the same way, so `--flow-format cic` (in `nids/cicflows.py`) follows that tool's rules instead of the ones above:

- lengths are the TCP/UDP **payload** (0 for ICMP); times are in **microseconds**; standard deviations are the sample version (n − 1);
- a flow ends when a packet comes more than **120 s after the flow started** (no idle timeout), or when a new SYN arrives after a reset or after both sides closed; a flow that starts with SYN+ACK is turned round so the client is the source;
- flows with only **one packet are not written** (the dataset has none); the count is printed;
- the columns have the dataset's names (`Flow Duration`, `Total Fwd Packet`, ...): 6 identity columns and 50 features.

```powershell
.venv\Scripts\python.exe -m nids read demo.pcap --no-alerts --flows flows_cic.csv --flow-format cic
```

On the demo capture this wrote 173 flows and left out 300 one-packet flows (the SYN-flood packets), run on 2026-12-26. The same HTTPS connection as above:

```
Src Port : 40000                 Dst Port : 443        Protocol : 6
Flow Duration : 130000           (microseconds)
Total Fwd Packet : 5             Total Bwd packets : 3
Total Length of Fwd Packet : 200 Total Length of Bwd Packet : 800   (payload bytes)
Flow Bytes/s : 7692.307692       Down/Up Ratio : 0.6
SYN Flag Count : 2               FIN Flag Count : 2    ACK Flag Count : 7
```

A basic-format file and a CIC-format file cannot be mixed: writing one format into a file of the other is refused. The details and what was checked against the dataset are in [docs/DATASET_CICIDS2017.md](docs/DATASET_CICIDS2017.md).

Flow files contain IP addresses; `flows*.csv` is git-ignored.

## Machine learning: training the flow classifier

A model learns to tell normal flows from attack flows, using the corrected CIC-IDS2017 dataset (download and terms: [docs/DATASET_CICIDS2017.md](docs/DATASET_CICIDS2017.md)). The rules were written down before the first model was trained, in [docs/TRAINING_PLAN.md](docs/TRAINING_PLAN.md):

- 15 classes (normal traffic and 14 attack types). "Attempted" flows and DoS Hulk are left out, as the dataset's authors advise.
- The model only sees the 50 features from `--flow-format cic`, never IP addresses or ports.
- The model is a gradient-boosted tree classifier (scikit-learn's `HistGradientBoostingClassifier`) with default settings.
- It is tested in two ways: a **random split** (comparable to published work, but optimistic) and a **time split** (each attack is tested on flows that came after its training flows).

```powershell
.venv\Scripts\python.exe -m nids train
```

This reads `data/cicids2017_improved/*.csv`, trains both models, saves them in `models/` (git-ignored) and writes [docs/ML_RESULTS.md](docs/ML_RESULTS.md). On this laptop, training took 211 s (random split) and 116 s (time split) on 2026-12-26. Only load model files you made yourself: loading a `.joblib` file can run code.

### Results (run `20261226-100326`, 2026-12-26)

| On the test flows | Random split | Time split |
|---|---:|---:|
| Attacks caught (attack vs benign recall) | 99.98 % | 99.34 % |
| Normal flows wrongly flagged (false-alarm rate) | 0.00 % (18 of 474,769) | 0.33 % (1,570 of 474,771) |
| Macro F1 over the 15 classes | 0.9534 | 0.9091 |

All numbers are from [docs/ML_RESULTS.md](docs/ML_RESULTS.md), which has every class. What they show:
- The time split is the more honest number. Almost all of its false alarms (1,552 of 1,570) are normal flows called "Infiltration - Portscan".
- Portscan and Infiltration - Portscan are often mixed up with each other (about 1,500–2,500 flows each way). Both are port scans, so they are still counted as attacks.
- In the time split, the slow DoS attacks are the weakest: Slowloris recall 0.70 and Slowhttptest 0.57; the missed flows were called normal.
- Classes with only a few test flows (Heartbleed, Infiltration, the three web attacks) cannot be measured reliably.
- These are scores on the 2017 test network, not on your laptop. Even 0.33 % of normal flows would be a false alarm every few hundred connections.

The first training run failed: its training loss went up instead of down. It is kept in [docs/ML_RESULTS_RUN1.md](docs/ML_RESULTS_RUN1.md), and the fix is Change 1 in the training plan.

### ML alerts (`--ml`)

```powershell
.venv\Scripts\python.exe -m nids read demo.pcap --ml
.venv\Scripts\python.exe -m nids live --iface "Wi-Fi" --ml
```

Every finished connection (CIC-IDS2017-style flow with 2 or more packets) goes to the time-split model. If the model's attack probability is at least **0.9** (`--ml-threshold` changes it), an `ml_flow` alert names the most likely attack type. There is one alert per source, destination and attack type every 60 s; the flows in between are counted in the next alert. `--model FILE` uses another model file. The rules were written down before the code: [docs/LIVE_SCORING.md](docs/LIVE_SCORING.md).

On the demo capture (2026-12-26), the model scored 173 flows and **flagged none**, while the four rule-based alerts fired as before:

```
ML: 173 flows scored with cicids2017_hgb_time.joblib (threshold 0.9); 0 flagged; 0 ML alerts
```

The demo's 100 port-scan probes got an attack probability of 0.57 (most likely class: Portscan), below the threshold. Except for timing, they look like the dataset's scans. The demo answers each probe after 1 ms; the dataset's scans were answered within about 50 µs on a wired lab network. So the model relies on that network's timing, and a real scan over Wi-Fi may also be missed (not tested yet). The rule-based `port_scan` detector catches it either way. Neither the threshold nor the demo was changed to make the model look better.

How the threshold changes recall and false alarms on the 2017 test network is in [docs/ML_THRESHOLDS.md](docs/ML_THRESHOLDS.md). That page is descriptive only, because that test set had already been used.

**First live test** (2026-12-26, 5 minutes of normal use on the owner's Wi-Fi): 118 connections scored, **0 flagged** (highest attack probability 0.017), 0 rule alerts. That is too few connections to measure the false-alarm rate closely: it shows only that the rate is probably below about 2.5 %. A second 5-minute sample (2026-12-27): 83 connections, **0 flagged** (highest 0.0013), 0 rule alerts; together 0 in 201, so probably below about 1.5 %.

**Live port scan** (2026-12-27, `nmap -sS` of 1,000 ports from Ubuntu in WSL on the same laptop, Windows Firewall on): the rule-based detector raised a `port_scan` alert; **the ML model did not see the scan**. The firewall answered none of the 2,000 probes, so each one is a one-packet flow, and one-packet flows are not scored (CIC-IDS2017 has none to learn from). Details: [docs/LIVE_SCORING.md](docs/LIVE_SCORING.md).

**A SYN flood false alarm, fixed** (2026-12-27): during a 2-minute capture that the owner made to watch a visit to google.com, `syn_flood` raised a high-severity alert. The "flood" came from the laptop itself: at least 230 DNS connection attempts (TCP port 53) to two addresses on the home network, one IPv4 and one IPv6. Nothing answered them, so the laptop sent its SYNs again (2 to 6 per attempt in the flows file, which leaves out attempts with a single packet), and 200 SYNs fell within 5 seconds. Which program made them is not known. Since then, `live` reads the laptop's own addresses when it starts, and `syn_flood` does not count connection attempts sent from them; a flood aimed *at* the laptop still counts. It prints `SYN flood rule: connection attempts sent by this computer are not counted (addresses found: N)` at the start and, in the summary, how many it skipped. `read` still counts every attempt, because a capture file may come from another computer. To count your own attempts too, set `ignore_own_traffic = false` under `[syn_flood]` in `config.toml`. Checked on the laptop the same day: a 20-second Wi-Fi capture during one HTTPS request from the laptop gave 641 packets, 0 alerts and 1 skipped connection attempt (16 of the laptop's addresses found).

### Try a port scan on your own laptop

Scan only machines you own. A Linux VM in WSL 2 keeps the scan on a virtual network inside your laptop:

1. Install Ubuntu (`wsl --install -d Ubuntu`) and, inside it, nmap (`sudo apt install -y nmap`). If WSL fails with `Wsl/Service/E_UNEXPECTED`, run `wsl --update` first.
2. In Ubuntu, `ip route show default` shows your laptop's WSL address (`default via <address>`).
3. In PowerShell, start a capture on the laptop's side of the WSL network:

   ```powershell
   .venv\Scripts\python.exe -m nids live --iface "Hyper-V Virtual Ethernet Adapter" --duration 600 --ml --flows data/live/flows_scan.csv --flow-format cic --alerts data/live/alerts_scan.jsonl
   ```

4. In Ubuntu, scan that one address: `sudo nmap -sS -Pn -T4 -p 1-1000 <address>`.

## How it works

```
packets (live or .pcap)
   │  nids/capture.py   Scapy packet  ->  PacketInfo (small plain record)
   ▼
nids/engine.py          passes each PacketInfo to every detector
   │  nids/rules.py     sliding time windows per host; thresholds; cooldowns
   ▼
nids/alerts.py          console line + alerts.jsonl

nids/flows.py           (with --flows) packets -> flows -> one CSV row per flow
nids/cicflows.py        (with --flows --flow-format cic) the same, CIC-IDS2017 style
nids/train.py           (python -m nids train) CIC-IDS2017 CSVs -> model in models/
nids/ml.py              (with --ml) finished CIC flows -> model -> ml_flow alerts
nids/dashboard.py       (python -m nids dashboard) alerts.jsonl + flows CSV -> local web page
nids/dashboard_static/  the page: index.html, app.css, app.js (draws the charts in SVG)
```

- `nids/packet.py`: `PacketInfo` and the TCP flag constants. The detectors never touch Scapy, so they are easy to test.
- `nids/config.py`: default thresholds and the optional TOML file.
- `nids/demo.py`: the synthetic demo capture.
- `nids/cli.py`: the `python -m nids` commands.

## Tests

```powershell
.venv\Scripts\python.exe -m pytest
```

150 tests (passing on 2026-12-27). They need no network and no Npcap.

## Limitations

- Simple thresholds catch noisy attacks; slow scans (for example one port every few seconds) stay below them.
- `syn_flood` counts SYNs only; a very busy server can trigger it. In live capture it skips the laptop's own connection attempts, so it would not notice the laptop itself flooding another computer (for example malware on it), unless `ignore_own_traffic = false`. It reads the laptop's addresses once, at the start: after joining another network, restart the capture.
- `arp_spoof` also fires for harmless MAC changes (a device that got a new IP address, a replaced router).
- It sees only the traffic that reaches your laptop's network adapter.
- The ML model learned from a 2017 wired lab network. It relies on that network's timing and has been tried on a home network only briefly (5 minutes of normal traffic, one port scan).
- The ML model scores only flows with 2 or more packets. Probes that a firewall drops are one-packet flows, so it cannot see a scan of a firewalled host; the `port_scan` rule can.
- It is a learning project, not a replacement for tools such as Suricata or Zeek.

## Roadmap

1. ~~Setup~~
2. ~~Rule-based detector~~
3. ~~Machine learning~~ (tried live on 5 minutes of normal traffic and one firewalled port scan):
   - ~~Flow builder and flow features (`--flows`)~~
   - ~~CIC-IDS2017-compatible flows (`--flow-format cic`)~~
   - ~~Train a model on a public dataset: the corrected CIC-IDS2017~~ (`python -m nids train`; [plan](docs/TRAINING_PLAN.md), [results](docs/ML_RESULTS.md), [dataset notes](docs/DATASET_CICIDS2017.md))
   - ~~Score flows and raise ML alerts next to the rule alerts~~ (`--ml`; [rules and results](docs/LIVE_SCORING.md))
4. ~~Dashboard~~ (`python -m nids dashboard`; Python's built-in web server, no extra packages)

## Privacy

Capture files show your IP addresses and the sites you visit. `.gitignore` keeps `*.pcap`, `*.pcapng`, `data/`, `models/`, `alerts*.jsonl` and `flows*.csv` out of git; do not force-add them.

## License

No license chosen yet. Without one, others may read the code on GitHub but not reuse it. MIT is a common choice for learning projects.
