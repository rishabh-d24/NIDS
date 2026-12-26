# Dataset notes: CIC-IDS2017 (corrected version)

Written 2026-12-26, before any download. Everything below comes from the pages and source code listed under **Sources**, read on 2026-12-26. Points marked UNVERIFIED have not been checked yet.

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

UNVERIFIED: whether the corrected release carries any terms beyond the pages read (for example a file inside the zip). Check after download and update this section.

## Download

| | |
|---|---|
| File | `CICIDS2017_improved.zip` |
| URL | https://intrusion-detection.distrinet-research.be/CNS2022/Datasets/CICIDS2017_improved.zip |
| Size | 343,549,013 bytes (about 328 MB; HTTP `Content-Length` header, 2026-12-26) |
| Last modified | 27 Apr 2023 (HTTP `Last-Modified` header) |
| Registration | none mentioned |
| Contents | CSV files of flows with features and labels; the layout inside the zip is not stated (UNVERIFIED) |

NOT DOWNLOADED yet: it needs the owner's OK.

## Things to handle when training

- **"Attempted" flows.** The corrected data marks flows that were meant to be part of an attack but show no malicious behaviour, with an `Attempted Category` column (-1 = not attempted). The download page says: "Under no circumstance should the 'Attempted' flows be treated as a separate label for your Machine Learning model!" The plan is to leave them out of training and evaluation, and to report how many were left out.
- **DoS Hulk.** The WTMC 2021 page recommends not using DoS Hulk as an attack class for flow-based detection, because the tool behaves in a way that makes it nearly ineffective. Decide when training, and report the choice.
- **Splitting.** Flows from one attack run look almost the same, so a random split of rows into train and test gives optimistic scores. The plan is to report a random split (comparable to published work) and also a stricter split (for example by time within each day). The exact rule will be written down before the first model is trained.
- **Class balance.** Most flows are benign. Report precision, recall and F1 for each class, not only accuracy.

## Matching our features to CICFlowMeter's

A model trained on these CSVs only works on our live flows if each feature means the same thing. From the fixed CICFlowMeter source (source 6), here is how its features are defined and what `nids/flows.py` does today:

| Topic | Fixed CICFlowMeter | `nids/flows.py` now | Plan |
|---|---|---|---|
| Packet length | TCP/UDP **payload** bytes; 0 for ICMP | IP packet bytes | add payload length and compute CIC-style features from it |
| Time units | duration and gaps in **microseconds** | seconds | convert (× 1,000,000) |
| Standard deviation | Apache Commons Math `SummaryStatistics` (sample, n−1; inference from the library's documented default) | population (n) | compute the sample version for CIC features |
| Direction | first packet's source; a flow starting with SYN+ACK is swapped | first packet's source | add the SYN+ACK swap |
| Flow end | 120 s from the flow's start; no idle timeout; after RST, or after both FINs plus an ACK, the flow ends at the next SYN on the same ports (or at 120 s, or end of file) | 60 s idle, 300 s total, RST ends at once, FIN + 2 s | add a "CIC" mode with these rules |
| Flow Bytes/s, Packets/s | payload bytes and packets ÷ seconds; **−1** when duration is 0 | IP bytes; 0 when duration is 0 | match in CIC mode |
| Down/Up Ratio | backward ÷ forward packet counts (0 if no forward packets) | same | — |
| Flag counts | every packet, both directions | same | — |
| ICMP | produces flows, ports 0 | produces flows, no ports | ports 0 in CIC mode |

Features we can then compute the same way (planned list): Flow Duration, Total Fwd/Bwd Packets, Total Length of Fwd/Bwd Packets, Fwd/Bwd Packet Length Max/Min/Mean/Std, Packet Length Min/Max/Mean/Std, Flow Bytes/s, Flow Packets/s, Fwd/Bwd Packets/s, Flow IAT Mean/Std/Max/Min, Fwd/Bwd IAT Total/Mean/Std/Max/Min, FIN/SYN/RST/PSH/ACK/URG Flag Counts, Down/Up Ratio.

Left out on purpose:
- IP addresses, ports, Flow ID and timestamp. They describe the 2017 test network, not attack behaviour, and a model would learn shortcuts from them.
- Features we do not compute yet: header lengths, bulk, subflow, active/idle, TCP window, segment sizes and retransmissions. Some can be added later.

UNVERIFIED until the download:
- the exact column names in the corrected CSVs (the fixed tool's names differ from the original CSVs', e.g. "Total Fwd Packet" vs "Total Fwd Packets");
- the time unit actually stored;
- the label names and counts.

NOT RUN: running our flow builder and the fixed CICFlowMeter on the same capture file to check that the numbers agree. Until then, "same definition" means "implemented from reading the source code".

## Sources (read 2026-12-26)

1. UNB CIC, "Intrusion Detection Evaluation Dataset (CIC-IDS2017)": https://www.unb.ca/cic/datasets/ids-2017.html. Paper: I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, "Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization", ICISSP 2018.
2. KU Leuven DistriNet, WTMC 2021 pages: https://intrusion-detection.distrinet-research.be/WTMC2021/, `tools_datasets.html`, `extended_doc.html`.
3. G. Engelen, V. Rimmer, W. Joosen, "Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study", 2021 IEEE Security and Privacy Workshops (SPW), pp. 7–12, doi:10.1109/SPW53761.2021.00009.
4. KU Leuven DistriNet, CNS 2022 pages: https://intrusion-detection.distrinet-research.be/CNS2022/index.html, `Dataset_Download.html`, `CICIDS2017.html`, `Datasets/`. Paper: L. Liu, G. Engelen, T. Lynar, D. Essam, W. Joosen, "Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018", IEEE CNS 2022, pp. 254–262.
5. M. Lanvin et al., "Errors in the CICIDS2017 dataset and the significant differences in detection performances it makes", 2022: https://hal.archives-ouvertes.fr/hal-03775466.
6. Fixed CICFlowMeter source, branch `master`: https://github.com/GintsEngelen/CICFlowMeter (`BasicPacketInfo.java`, `BasicFlow.java`, `FlowGenerator.java`, `PacketReader.java`, `FlowFeature.java`, `worker/ReadPcapFileWorker.java`, `worker/TrafficFlowWorker.java`).
