# Scoring flows with the model (ML alerts)

Written 2026-12-26, before the scoring code and before any threshold numbers were computed. Changes after that are listed under **Changes**.

`--ml` (with `read` or `live`) gives every finished flow to the trained model and raises an alert when the model thinks it is an attack. The rule-based detectors keep working as before.

## Model

- Default: `models/cicids2017_hgb_time.joblib`, trained in run `20261226-100326` on the **time split**. The numbers measured for it in [ML_RESULTS.md](ML_RESULTS.md) apply to it directly: no model is retrained for live use.
- `--model FILE` loads another model file made by `python -m nids train`. Only load files you made yourself: loading a model file can run code.
- The model file records the library versions it was made with. If the installed scikit-learn version is different, a warning is printed (the model may then load wrongly or not at all).

## Which flows are scored

- Flows built the CIC-IDS2017 way (`nids/cicflows.py`), when they end. A flow ends when a packet arrives more than 120 s after the flow started, at a new SYN after the connection closed, or when the capture stops. In live capture, flows older than 120 s are also ended every 5 s.
- Only flows with 2 or more packets (the training data has no others).
- Not scored: flows with a non-finite feature (duration 0, so the rates are infinite), because the training data left those out. They are counted.

## Decision rule

- **Attack probability** = 1 − the model's probability for BENIGN.
- A flow is **flagged** when the attack probability is at least the threshold. Default threshold **0.9**: the model must be at least nine times more sure of "attack" than of "normal". It is a round number chosen before looking at any results; it is not tuned. `--ml-threshold` changes it.
- The reported **attack type** is the attack class with the highest probability.

## Alerts

- Rule name `ml_flow`, severity `medium`. The alert time is the time of the flow's last packet.
- At most one alert per (source IP, destination IP, attack type) every 60 s, so that a port scan of 1,000 ports gives one alert, not 1,000. Flagged flows in the quiet period are counted and reported in the details of the next alert for that key, and in the summary at the end.
- The details hold: attack type, attack probability, the probability of that type, the flow's ports, protocol, duration and packet counts, and the model file.

## How flows reach the model

- `read`: flows are scored in batches of 512 (faster; same results as one at a time).
- `live`: each flow is scored when it ends.

## What will be described afterwards (not used to change anything)

After the code is written, the effect of the threshold is computed once on the time split's test set: attack recall and false-alarm rate for thresholds 0.5, 0.7, 0.9, 0.95 and 0.99. That test set was already used in run 2, so these numbers are **descriptive only**: the default of 0.9 stays as fixed above, whatever they show. They are there to help you choose a threshold for your own network, where only your own traffic can tell you how many false alarms you get.

## Results (2026-12-26, after the code was committed in 8d934f5)

**Demo capture** (`python -m nids read demo.pcap --ml`, synthetic traffic from `nids/demo.py`):
- 173 flows scored; **0 flagged, 0 ML alerts**. The four rule-based alerts fire as before. The SYN flood's 300 one-packet flows are not scored, and ARP is not a flow.
- The 100 port-scan probes all get an attack probability of **0.572**, with Portscan as the most likely class, so they stay below the 0.9 threshold. The other demo flows get at most 0.0007.
- Why, from a comparison with the training data:
  - Apart from timing, the probes look like the dataset's Portscan flows: 1 packet each way, SYN, RST and ACK counts of 1, as in 99.26 % of the 159,066 Portscan flows.
  - The timing differs. The demo answers each probe after 1,000 µs; the dataset's probes were answered within 42–61 µs (quartiles, median 47 µs) on the wired test network.
  - So the model relies on the timing of that network. A real scan over Wi-Fi, where replies take milliseconds, may be scored low as well (UNVERIFIED: no real scan was captured). The rule-based `port_scan` detector does not depend on timing and still catches it.
- The threshold and the demo were not changed because of this.

**Threshold effects** on the time split's test set (descriptive, see [ML_THRESHOLDS.md](ML_THRESHOLDS.md)):
- With this page's rule at 0.9, there are 1,562 false alarms (0.33 %), and 99.32 % of attack flows are flagged.
- At 0.99 there would be 168 false alarms (0.04 %), with 99.17 % of attacks flagged.
- Most false alarms are flows the model is very sure about: between 0.95 and 0.99 the count barely moves.
- Using these numbers to pick a new default would tune on a test set that has already been used; any change of the default goes under Changes, with that said.
- Reproduction check: the saved model gives the same 1,570 false alarms as run 2 under the run's own rule (most likely class).

**Live capture, normal traffic** (2026-12-26, the owner's laptop on its own Wi-Fi, 300 s of normal use; `live --iface "Wi-Fi" --duration 300 --ml --flows ... --flow-format cic`; the capture files stay in `data/live/`, git-ignored; totals only here):
- 3,556 packets (TCP 2,273, UDP 828, ARP 118, other 337); 118 flows with 2 or more packets scored, 41 one-packet flows not scored, none with duration 0.
- **0 flows flagged, 0 ML alerts**, and 0 rule-based alerts. The highest attack probability of any flow was 0.0166 (median 0.0; 99th percentile 0.0021), so no threshold from 0.5 to 0.99 would have flagged one.
- What this does and does not show: all of this traffic was normal, so any flag would have been a false alarm. But 118 flows is a small sample. 0 false alarms out of 118 means the false-alarm rate on this network is probably below about 2.5 % (the "rule of three": 3 ÷ 118, a rough 95 % upper bound). It cannot yet show whether the rate is near the 0.33 % measured on the 2017 test network. A longer capture would narrow that down.

**Live capture, port scan from the owner's own VM** (2026-12-27). Set-up: Ubuntu 26.04 in WSL 2 (WSL 3.0.5) on the same laptop, default NAT networking, so the scan stayed on the virtual network inside the laptop. Capture on the laptop's side of that network: `live --iface "Hyper-V Virtual Ethernet Adapter" --duration 600 --ml --flows ... --flow-format cic`. During the capture the owner ran, in Ubuntu, `sudo nmap -sS -Pn -T4 -p 1-1000 <laptop's WSL address>` (nmap 7.98). Windows Firewall was on (Public profile).
- 2,143 packets (TCP 2,000, UDP 100, ARP 42, other 1). The 2,000 TCP packets are the scan: 2 SYN probes for each of the 1,000 ports (nmap retries an unanswered probe). The laptop answered none of them, because the firewall drops unsolicited connection attempts.
- **Rule-based detector: caught it.** One `port_scan` alert (25 different ports within 10 s, the default threshold). The rule raises at most one alert per pair of addresses per 60 s.
- **ML model: did not see it.** Every probe became a one-packet flow (2,001 one-packet flows in all), and one-packet flows are not written or scored, as in CIC-IDS2017. Each retry made its own flow, so nmap must have sent it from a different source port (inferred: a retry from the same port would have made a 2-packet flow). The model scored only the 50 flows with 2 or more packets, all UDP background traffic from Ubuntu: 0 flagged, highest attack probability 0.0.
- What this shows: against a host whose firewall drops probes, the ML scoring as built cannot see a SYN scan, so the rule-based detector is the one that catches it. Scoring one-packet flows would not be a quick fix, because the model never saw such flows in training (the dataset has none). Still untested: a scan of a host that answers (closed ports reply with RST, which gives 2-packet flows the model can score), and any other attack type.

**Live capture, normal traffic, second sample** (2026-12-27, the same laptop and Wi-Fi, 300 s while the owner was asked to use the internet as usual, with the dashboard open; same command; totals only):
- 2,837 packets (TCP 1,908, UDP 521, ARP 128, other 280); 83 flows scored, 25 one-packet flows not scored, none with duration 0. Busiest destination ports: TCP 443 (23 flows), UDP 53 (20), UDP 123 (18), UDP 443 (8).
- **0 flows flagged, 0 ML alerts**, 0 rule-based alerts. Highest attack probability 0.0013 (median 0.0; 99th percentile 0.0007).
- Both normal samples together: 0 false alarms in 201 scored flows, so the false-alarm rate is probably below about 1.5 % (rule of three: 3 ÷ 201). Still too few flows to compare with the 0.33 % on the 2017 test network.

## What this cannot show

- The false-alarm rate on your own network with any precision; so far two 5-minute captures (201 flows).
- Whether the ML model catches a live scan of a host that answers, or any live attack other than the firewalled port scan above.

## Changes

None yet.
