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

## What this cannot show

- How many false alarms you get on your own network. Normal traffic there differs from the 2017 test network.
- Live capture is NOT RUN until Npcap is installed; `read` on a capture file uses the same code.

## Changes

None yet.
