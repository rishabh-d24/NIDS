# Project instructions for Claude

A learning project: a network intrusion detection system (NIDS) in Python that runs on the owner's own Windows laptop. GitHub: https://github.com/rishabh-d24/NIDS (public; the owner's account). Commits use the project-only git identity "Rishabh Das" with the GitHub noreply address; never a personal or college email. Claude's own shell cannot show GitHub sign-in prompts: if a push needs a login, run it in the Terminal panel.

## Rules
- Only capture traffic on the owner's own laptop and network. Test attacks only against machines the owner controls (for example a virtual machine). Code in this repo never sends packets: `nids/demo.py` (`python -m nids demo`) writes synthetic packets to a file and nothing else.
- Never commit packet captures (`*.pcap`, `*.pcapng`), datasets, trained models, alert logs or secrets. `.gitignore` covers them.
- Keep this project's files separate from the owner's other projects, and never mention those projects in this repo.
- Never invent results or numbers. Anything in the README or docs that looks like a measurement must come from a real run.
- Read each dataset's license before using it (step 3) and note it in the README.

## Environment
- Windows 11, Python 3.13, virtual environment `.venv` (`.venv\Scripts\python.exe`).
- Live capture needs Npcap (https://npcap.com). The owner installed Npcap 1.90 on 2026-12-26 with the defaults (AdminOnly 0, WinPcap mode on), so capture works from Claude's shell without Administrator (`--iface "Wi-Fi"`). Reading pcap files and the tests need neither. Live captures go in `data/live/` (git-ignored); only totals, never IP addresses or site names, go into docs.
- Tests: `.venv\Scripts\python.exe -m pytest`.

## Layout
- `nids/packet.py`: `PacketInfo`, the plain record the detectors read (no Scapy).
- `nids/capture.py`: Scapy packet -> `PacketInfo`; live capture; pcap reading.
- `nids/rules.py`: the detectors and their sliding-window helpers.
- `nids/engine.py`: runs every detector on each packet.
- `nids/alerts.py`: `Alert`, console output and the JSON-lines alert file.
- `nids/config.py`: thresholds, optional `config.toml` (see `config.example.toml`).
- `nids/flows.py`: packets -> bidirectional flows -> 30 features per flow (`FEATURE_COLUMNS`); `FlowWriter` appends CSV rows (`--flows FILE` on `read` and `live`). `PacketInfo.length` is the IP packet length; `PacketInfo.payload_len` the TCP/UDP payload (no padding).
- `nids/cicflows.py`: CIC-IDS2017-compatible flows (`--flow-format cic`): `CicFlowTable` follows FlowGenerator.addPacket of the fixed CICFlowMeter; `COLUMNS` uses the dataset's column names; `DATASET_COLUMNS` is the dataset's 91-column header. Change it only together with `docs/DATASET_CICIDS2017.md`.
- `nids/train.py`: `python -m nids train`: trains the flow classifier by the rules in `docs/TRAINING_PLAN.md` (change the plan first, and list the change there); writes `models/` (git-ignored) and `docs/ML_RESULTS.md`. Test runs (`--max-rows`, `--max-iter`, `--keep-hulk`, another seed) do not write the results page. Each test set is used once: never change a setting after looking at test results without a new, labelled run.
- `nids/ml.py`: `--ml` scoring: `load_model` and `MlDetector` (rule `ml_flow`), following `docs/LIVE_SCORING.md` (change that page first). `python -m nids train --describe-thresholds MODEL` writes the descriptive `docs/ML_THRESHOLDS.md`.
- `nids/demo.py`: the synthetic demo capture (one attack of each kind plus normal traffic).
- `nids/cli.py`: `python -m nids interfaces | demo | live | read`.

## Roadmap
1. Setup (done 2026-12-26).
2. Rule-based detector: port scan, SYN flood, ICMP flood, ARP spoofing (done 2026-12-26).
3. ML (done 2026-12-26). Done 2026-12-26: flow builder and features. Owner's choice 2026-12-26: public dataset, the corrected CIC-IDS2017 (`CICIDS2017_improved.zip`, KU Leuven DistriNet, CNS 2022); terms, download and the feature mapping in `docs/DATASET_CICIDS2017.md` (read that first). Downloaded 2026-12-26 with the owner's OK (SHA-256 and checked facts in the doc): `data/raw/CICIDS2017_improved.zip`, extracted to `data/cicids2017_improved/{monday..friday}.csv`. Done 2026-12-26: CIC-compatible flow mode `nids/cicflows.py` (payload lengths, microseconds, sample std, 120 s from flow start, no idle timeout, end at the next SYN after RST or FIN+FIN+ACK, SYN+ACK-first swap, only flows with 2 or more packets). Training done 2026-12-26 (owner: "Yes, start training"; pandas 3.1.2, scikit-learn 1.10.0 installed in `.venv` and pinned): plan `docs/TRAINING_PLAN.md` committed before the first run (0c66def). Run 1 (`20261226-095918`) diverged (training loss rose to 10-27; record in `docs/ML_RESULTS_RUN1.md`, models in `models/run1_diverged/`, do not use). Change 1 (l2_regularization 1.0) committed before run 2 (59ed486). Run 2 (`20261226-100326`, `docs/ML_RESULTS.md`): time split attack recall 0.9934, false alarms 0.33 % (1,552 of 1,570 called "Infiltration - Portscan"), macro F1 0.9091; random split 0.9998 / 0.00 % / 0.9534. Both test sets are now spent. ML scoring done 2026-12-26 (owner: "Yes, build it"): rules `docs/LIVE_SCORING.md` committed with the code (8d934f5) before the threshold table; time-split model, threshold 0.9 fixed a priori. Demo: 0 of 173 flows flagged; scan probes get 0.572 because the demo answers after 1,000 µs vs 42-61 µs in the dataset (model relies on lab timing; real Wi-Fi scans UNVERIFIED). Threshold table (descriptive, spent test set): 0.9 -> 1,562 false alarms, 0.99 -> 168. Live test 2026-12-26 (owner: "Live test first"): 300 s of normal Wi-Fi use, 3,556 packets, 118 flows scored, 0 flagged (max attack probability 0.0166), 0 rule alerts; small sample (rule of three: rate probably < 2.5 %). Live port scan 2026-12-27 (owner: "Help me create one"): VirtualBox 6.1.50 had no VMs and Windows VBS/hypervisor is running, so the owner set up Ubuntu 26.04 in WSL 2 instead (WSL updated by the owner 2.3.26 -> 3.0.5, which fixed `Wsl/Service/E_UNEXPECTED`; default NAT networking; the owner's own Linux account). Capture on `--iface "Hyper-V Virtual Ethernet Adapter"` (the laptop's side of the WSL network) while the owner ran `sudo nmap -sS -Pn -T4 -p 1-1000 <laptop's WSL address>` (nmap 7.98): 2,000 SYN probes, none answered (Windows Firewall, Public profile); 1 `port_scan` alert; ML saw nothing (all probes one-packet flows, not scored; the 50 scored flows were Ubuntu's UDP background traffic, 0 flagged). Do not turn the owner's firewall off for a test. Not verified: an ML catch of a scan of a host that answers (RST); our flows vs CICFlowMeter on the same pcap; a precise false-alarm rate on the owner's network. Any dataset download needs the owner's OK; data goes in `data/` (git-ignored), never to GitHub.
4. Dashboard (Streamlit or Flask).
