# Dataset notes: CIC-IDS2017 (corrected version)

Written 2026-12-26, before the download, from the pages and source code listed under **Sources** (read that day). The section **Checked after download** adds facts measured on the downloaded files the same day. Points marked UNVERIFIED have not been checked yet.

## Which version, and why

CIC-IDS2017 was recorded in July 2017 by the Canadian Institute for Cybersecurity (University of New Brunswick): five working days of traffic in a test network, with labelled attacks. The flow features were computed with the CICFlowMeter tool (the UNB page says "more than 80 network flow features").

Later studies found errors in the original release (sources 3–5). Engelen, Rimmer and Joosen (2021) found that the original tool:
- ended a TCP flow at the first FIN packet, so one connection was split into several flows;
- ignored RST packets;
- counted TCP flags only on a flow's first packet, so the flag counts were 0 or 1.

They also relabelled or rebuilt more than 20 % of the traffic. Lanvin et al. (2022) also document labelling errors that change detection results.

**Plan: use the corrected release by Liu, Engelen et al. (IEEE CNS 2022), "CICIDS2017_improved".** It was regenerated with the fixed CICFlowMeter, and its labelling logic was reverse-engineered, corrected and published. Its TCP rules (a flow ends after both FINs, or on RST) are close to how `nids/flows.py` already works.

## Terms of use

| Source | What it says |
|---|---|
| UNB dataset page (original data) | No named license. The data are "publicly available for researchers"; "If you are using our dataset, you should cite our related paper". Commercial use and redistribution: not stated. |
| KU Leuven DistriNet pages (corrected data) | No license or terms-of-use section on the pages read. They ask users to cite their papers (BibTeX given). |

How this project uses the data:
- **Non-commercial learning and research only.** That matches "publicly available for researchers". Any commercial use would first need permission from the authors, because the terms say nothing about it.
- **Never re-uploaded.** The data stays in `data/` on the laptop, which is git-ignored. Only code, aggregate results and these notes go to GitHub.
- **Cited** in the README: the original paper and the two correction papers (Sources 1, 3 and 4).

Checked after download: the zip holds only the five CSV files, with no license or readme file inside, so the terms above are the only ones found.

## Download

| | |
|---|---|
| File | `CICIDS2017_improved.zip` |
| URL | https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip |
| Size | 343,549,013 bytes (about 328 MB; HTTP `Content-Length` header, 2026-12-26) |
| Last modified | 27 Apr 2023 (HTTP `Last-Modified` header) |
| Registration | none mentioned |
| Contents | five CSV files, one per day (see below) |

Downloaded 2026-12-26 with the owner's OK into `data/raw/` (git-ignored) and extracted into `data/cicids2017_improved/`:

| | |
|---|---|
| Bytes | 343,549,013 (same as the server's `Content-Length`) |
| SHA-256 | `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883` |
| Zip check | 5 entries, no absolute or `..` paths, CRC check ok |
| Unpacked | `monday.csv` 207,875,155 B, `tuesday.csv` 178,397,720 B, `wednesday.csv` 291,290,505 B, `thursday.csv` 189,519,159 B, `friday.csv` 285,188,226 B (1,152,270,765 B in total) |

To check a copy later, the SHA-256 of `data/raw/CICIDS2017_improved.zip` must match the value above.

## Things to handle when training

- **"Attempted" flows.** The corrected data marks flows that were meant to be part of an attack but show no malicious behaviour, with an `Attempted Category` column (-1 = not attempted). The download page says: "Under no circumstance should the 'Attempted' flows be treated as a separate label for your Machine Learning model!" The plan is to leave them out of training and evaluation, and to report how many were left out (11,979 rows; see the label table below).
- **DoS Hulk.** The WTMC 2021 page recommends not using DoS Hulk as an attack class for flow-based detection, because the tool behaves in a way that makes it nearly ineffective. It is 158,468 rows, the second-largest attack class. Decide when training, and report the choice.
- **Single-packet flows.** The data has none (see below). Live flows with one packet must not be given to the model; the rule-based detectors still see them.
- **Splitting.** Flows from one attack run look almost the same, so a random split of rows into train and test gives optimistic scores. The plan is to report a random split (comparable to published work) and also a stricter split (for example by time within each day). The exact rule will be written down before the first model is trained.
- **Class balance.** Most flows are benign. Report precision, recall and F1 for each class, not only accuracy.

## Matching our features to CICFlowMeter's

A model trained on these CSVs only works on our live flows if each feature means the same thing. From the fixed CICFlowMeter source (source 6), here is how its features are defined, what the basic mode (`nids/flows.py`) does, and what the CIC mode (`nids/cicflows.py`, `--flow-format cic`, written 2026-12-26) does:

| Topic | Fixed CICFlowMeter | Basic mode (`flows.py`) | CIC mode (`cicflows.py`) |
|---|---|---|---|
| Packet length | TCP/UDP **payload** bytes; 0 for ICMP | IP packet bytes | payload bytes (`PacketInfo.payload_len`: IPv4 total length − IP header − TCP/UDP header, so Ethernet padding is not counted) |
| Time units | duration and gaps in **microseconds** | seconds | microseconds |
| Standard deviation | Apache Commons Math `SummaryStatistics`; **sample (n−1), confirmed in the data** | population (n) | sample (n−1); `Packet Length Variance` too |
| Direction | first packet's source; a flow starting with SYN+ACK is swapped; later packets are forward if their source IP equals the flow's | first packet's source | same as the tool |
| Flow end | 120 s from the flow's start; no idle timeout; after RST, or after both FINs plus an ACK, the flow ends at the next SYN on the same ports (or at 120 s, or end of file) | 60 s idle, 300 s total, RST ends at once, FIN + 2 s | same as the tool (details below) |
| Flow Bytes/s, Packets/s | payload bytes and packets ÷ seconds. The current source writes −1 when duration is 0, but the 5 duration-0 rows in the data have non-numeric rates (the 3 on Monday are **`inf`**), so the data was made with another version of the tool (which version: UNVERIFIED) | IP bytes; 0 when duration is 0 | payload bytes; `inf` when duration is 0. Drop those rows from training |
| Flows written | (seen in the data) **only flows with 2 or more packets** | every flow | only 2 or more packets; the number left out is printed |
| Down/Up Ratio | backward ÷ forward packet counts (0 if no forward packets) | same | same |
| Flag counts | every packet, both directions | same | same, plus Fwd/Bwd PSH, URG and RST counts |
| ICMP | produces flows, ports 0; a new flow when both type and code change | produces flows, no ports | ports 0; the same type-and-code rule |
| IPv6 | read only if the tool is set to (default IPv4 only) | IPv4 and IPv6 | IPv4 and IPv6 (the dataset's IPv6 content is not checked) |

The 50 CIC-mode features use the dataset's column names: Flow Duration; Total Fwd Packet, Total Bwd packets; Total Length of Fwd/Bwd Packet; Fwd/Bwd Packet Length Max/Min/Mean/Std; Flow Bytes/s, Flow Packets/s; Flow IAT Mean/Std/Max/Min; Fwd/Bwd IAT Total/Mean/Std/Max/Min; Fwd/Bwd PSH, URG and RST Flags; Fwd/Bwd Packets/s; Packet Length Min/Max/Mean/Std/Variance; FIN/SYN/RST/PSH/ACK/URG Flag Count; Down/Up Ratio; Average Packet Size. The CSV also has 6 identity columns (Src IP, Src Port, Dst IP, Dst Port, Protocol, Timestamp) that are never model inputs. Our Timestamp is written as `YYYY-MM-DD HH:MM:SS.ffffff` in local time; the dataset's format was not compared.

**Flow-end rules in detail** (from `FlowGenerator.addPacket` in source 6, read again on 2026-12-26; `CicFlowTable.process` follows it branch by branch):
- A packet ends the current flow if it comes more than 120 s after the flow's **first** packet, or if it has SYN and the flow is "ready to end". The ending packet is not added to the old flow; it starts the next one.
- The next flow takes its source and destination from the new packet (SYN+ACK turned round) when the old flow was ready to end, when it is UDP and the gap since its last packet is over 120 s, or when the protocol is neither TCP nor UDP. Otherwise (a plain timeout) it keeps the old flow's source and destination.
- A FIN is added to the flow; the state goes to "first FIN", then to "second FIN" once both directions have sent a FIN. A RST is added and makes the flow "ready to end". An ACK after "second FIN" makes it ready to end. Packets after that which carry no SYN still join the same flow.
- Live capture only: so that flows do not wait for their next packet, flows older than 120 s are written every few seconds, and their direction is remembered (10 min) for when the connection continues. The values are those the tool would write; only the moment of writing differs.

Not reproduced: the tool's end-of-file dump writes flows with 1 packet and its timeout path has no packet-count check, yet the data has no 1-packet flows; we follow the data. Which tool version made the data: UNVERIFIED.

Left out on purpose:
- IP addresses, ports, Flow ID and timestamp. They describe the 2017 test network, not attack behaviour, and a model would learn shortcuts from them.
- Features we do not compute yet: header lengths, bulk, subflow, active/idle, TCP window, segment sizes, CWR/ECE counts, ICMP code/type columns, `Total TCP Flow Time` and retransmissions. Some can be added later.

NOT RUN: running our flow builder and the fixed CICFlowMeter on the same capture file to check that the numbers agree. Until then, "same definition" means "implemented from the source code and the checks below".

## Checked after download (2026-12-26)

Measured with throw-away scripts that print only totals (no rows).

**Rows and columns.** 2,099,976 flows: Monday 371,624, Tuesday 322,078, Wednesday 496,641, Thursday 362,076, Friday 547,557. All five files have the same 91 columns. The names are those of the fixed tool's `FlowFeature` list (for example `Total Fwd Packet`, `Total Bwd packets`, `Total Length of Fwd Packet`), with these differences: the files add `id` (row number) and `Total TCP Flow Time`; they leave out `Bwd Act Data Pkts`, `Bwd Seg Size Min`, the three TCP retransmission counts and `Total Connection Flow Time`. The last two columns are `Label` and `Attempted Category`.

**Protocols.** TCP (6) 1,098,771 flows, UDP (17) 999,092, other (0) 1,510, ICMP (1) 603.

**Definitions, checked on all 371,624 Monday rows:**
- Time unit is microseconds: the longest `Flow Duration` is 120,000,000 (the 120 s timeout).
- Standard deviation is the sample version: in every 2-packet forward direction with two different lengths (8,222 flows), `std / (max − min)` is 0.707 (= 1/√2), not 0.5.
- `Flow Bytes/s` = (`Total Length of Fwd Packet` + `Total Length of Bwd Packet`) ÷ (`Flow Duration` / 10⁶) in all 371,621 rows with a duration above 0; `Flow Packets/s` likewise. The 3 Monday rows with duration 0 have `inf` in both.
- `Down/Up Ratio` = backward ÷ forward packets in all rows.
- `Packet Length Mean` = total payload bytes ÷ packets in all rows, so "packet length" means payload.
- `Fwd IAT Total` = `Fwd IAT Mean` × (forward packets − 1) in all 309,838 rows with 2 or more forward packets.

**More definitions, checked on all 322,078 Tuesday rows (2026-12-26, before writing the CIC mode):**
- `Fwd Packets/s` = forward packets ÷ seconds in every row with a duration above 0.
- `Packet Length Variance` = `Packet Length Std`² in every row; `Average Packet Size` = `Packet Length Mean` = payload bytes ÷ packets in every row.
- `Packet Length Max` = the larger of the forward and backward maxima in every row; `Packet Length Min` = the smaller of the two minima in all but 1 of the 317,658 rows that have backward packets (that one row: cause UNVERIFIED).
- `Bwd Packet Length Min` is 0 in all 4,420 rows without backward packets.
- `Flow IAT Max` ≤ `Flow Duration` in every row with a duration above 0.
- Checked on all five days (2,099,976 rows), before training:
  - No NaN anywhere; `inf` only in the 5 duration-0 rows; no negative values.
  - Where a flow has 1 forward packet (457,095 rows), all `Fwd IAT` columns and `Fwd Packet Length Std` are 0. Where it has at most 1 backward packet (515,380 rows), all `Bwd IAT` columns and `Bwd Packet Length Std` are 0. Where it has none (55,069 rows), `Bwd Packets/s` and the backward flag counts are 0. The CIC mode writes the same zeros.
  - `PSH Flag Count` and `URG Flag Count` equal the forward plus backward counts in every row; `RST Flag Count` does in 99.89 % of rows (cause of the rest UNVERIFIED; the CIC mode always gives the sum).
  - `Timestamp` looks like `2017-07-03 11:56:34.157427`. Each day runs from about 11:42 to 20:10, which suggests UTC (UNVERIFIED). The `id` column does not follow time order.
- Payload, not padding: `Fwd Packet Length Min` is 0 in 120,855 of the 121,841 TCP flows (the empty handshake packets), and the most common UDP values are 32–48 bytes. Ethernet padding would have given small non-zero values for empty TCP packets.

**Flow sizes (all days).** No flow has fewer than 2 packets: there are 492,590 two-packet flows and no one-packet flows.

**Labels (all days).** BENIGN 1,582,566; attack flows 505,431; "Attempted" flows 11,979.

| Attack label | Flows | | "Attempted" label | Flows |
|---|---:|---|---|---:|
| Portscan | 159,066 | | Botnet - Attempted | 4,067 |
| DoS Hulk | 158,468 | | DoS Slowhttptest - Attempted | 3,368 |
| DDoS | 95,144 | | DoS Slowloris - Attempted | 1,847 |
| Infiltration - Portscan | 71,767 | | Web Attack - Brute Force - Attempted | 1,292 |
| DoS GoldenEye | 7,567 | | Web Attack - XSS - Attempted | 655 |
| FTP-Patator | 3,972 | | DoS Hulk - Attempted | 581 |
| DoS Slowloris | 3,859 | | DoS GoldenEye - Attempted | 80 |
| SSH-Patator | 2,961 | | Infiltration - Attempted | 45 |
| DoS Slowhttptest | 1,740 | | SSH-Patator - Attempted | 27 |
| Botnet | 736 | | FTP-Patator - Attempted | 12 |
| Web Attack - Brute Force | 73 | | Web Attack - SQL Injection - Attempted | 5 |
| Infiltration | 36 | | | |
| Web Attack - XSS | 18 | | | |
| Web Attack - SQL Injection | 13 | | | |
| Heartbleed | 11 | | | |

Every row with a label ending in "- Attempted" has `Attempted Category` ≠ −1, and no other row has. Several attack classes have very few flows (Heartbleed 11, SQL Injection 13), too few to learn or to measure reliably on their own.

Not checked yet: the Active/Idle and bulk columns, `Total TCP Flow Time`, and whether any IPv6 flows are present (the tool reads IPv4 only by default, per its source).

## Sources (read 2026-12-26)

1. UNB CIC, "Intrusion Detection Evaluation Dataset (CIC-IDS2017)": https://www.unb.ca/cic/datasets/ids-2017.html. Paper: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
2. KU Leuven DistriNet, WTMC 2021 pages: https://intrusion-detection.distrinet-research.be/WTMC2021/, `tools_datasets.html`, `extended_doc.html`.
3. G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study", 2021 IEEE Security and Privacy Workshops (SPW), pp. 7–12, doi:10.1109/SPW53761.2021.00009.
4. KU Leuven DistriNet, CNS 2022 pages: https://intrusion-detection.distrinet-research.be/CNS2022/index.html, `Dataset_Download.html`, `CICIDS2017.html`, `Datasets/`. Paper: L. Liu, G. Engelen, T. Lynar, D. Essam, W. Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022, pp. 254–262.
5. M. Lanvin et al., "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes", 2022: https://hal.archives-ouvertes.fr/hal-03775466.
6. Fixed CICFlowMeter source, branch `master`: https://github.com/GintsEngelen/CICFlowMeter (`BasicPacketInfo.java`, `BasicFlow.java`, `FlowGenerator.java`, `PacketReader.java`, `FlowFeature.java`, `worker/ReadPcapFileWorker.java`, `worker/TrafficFlowWorker.java`).
