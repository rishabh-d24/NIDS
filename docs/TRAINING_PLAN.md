# Training plan: flow classifier on the corrected CIC-IDS2017

Written 2026-12-26, **before the first model was trained**, and committed before the training run so that the rules below cannot have been chosen after seeing test results. Any change after that commit is listed under **Changes** at the end, with the reason.

The dataset, its terms and how our features match it are in [DATASET_CICIDS2017.md](DATASET_CICIDS2017.md).

## Data

- The five CSV files of `CICIDS2017_improved.zip` (SHA-256 in the dataset notes), 2,099,976 flows.
- Removed before anything else (counts from a check on 2026-12-26):
  - "Attempted" flows (`Attempted Category` ≠ −1): 11,979. The dataset authors say they must never be a separate label.
  - DoS Hulk: 158,468. The dataset authors (WTMC 2021) recommend not using it as an attack class, because the tool behaved in a way that made it almost ineffective. `--keep-hulk` exists for experiments, but the reported results do not use it.
  - Rows with a non-finite feature: 5 (duration 0, so `Flow Bytes/s` and `Flow Packets/s` are `inf`).
- Kept: 1,929,524 flows in 15 classes:

| Class | Flows | Day |
|---|---:|---|
| BENIGN | 1,582,561 | all |
| Portscan | 159,066 | Fri |
| DDoS | 95,144 | Fri |
| Infiltration - Portscan | 71,767 | Thu |
| DoS GoldenEye | 7,567 | Wed |
| FTP-Patator | 3,972 | Tue |
| DoS Slowloris | 3,859 | Wed |
| SSH-Patator | 2,961 | Tue |
| DoS Slowhttptest | 1,740 | Wed |
| Botnet | 736 | Fri |
| Web Attack - Brute Force | 73 | Thu |
| Infiltration | 36 | Thu |
| Web Attack - XSS | 18 | Thu |
| Web Attack - SQL Injection | 13 | Thu |
| Heartbleed | 11 | Wed |

- Known data issues, reported but not fixed: 384,584 kept rows are exact copies of another row with the same label (mostly Portscan 157,615, BENIGN 160,798 and Infiltration - Portscan 65,753); 114 feature vectors occur with more than one label.

## Features

Exactly the 50 features of `nids.cicflows.FEATURE_COLUMNS`, the ones our live capture computes the same way (see the dataset notes). Never used: IP addresses, ports, Protocol, Flow ID, Timestamp, `id`, `Label`, `Attempted Category`, and the 31 other dataset columns we cannot compute live. Values are read as 32-bit floats.

## Splits

Both splits put 70 % of the kept flows in training and 30 % in test, and both are made with seed **20261226**.

1. **Random split.** Stratified by class: each class is split 70/30 at random. This is how most published work splits, so the numbers are comparable, but flows of the same attack run land on both sides, which makes it optimistic.
2. **Time split (the stricter one).** For each day and each class, flows are sorted by `Timestamp` (the flow's start; ties by `id`). The first ⌊0.7 · n⌋ go to training, the rest to test. So every test flow of an attack started after every training flow of that attack on that day. `id` is not used for order, because it does not follow time (checked: only about 53 % of consecutive ids are in time order).

Each test set is used once, by the run that is committed with its results. No setting is changed after looking at test results; a change would mean a new, labelled run.

## Model

`sklearn.ensemble.HistGradientBoostingClassifier` (gradient-boosted trees; fast on 1.35 million rows, small model files):

| Setting | Value |
|---|---|
| learning_rate | 0.1 |
| max_iter | 300 |
| max_leaf_nodes | 31 |
| min_samples_leaf | 20 |
| l2_regularization | 0 (run 1); 1.0 from run 2 (Change 1) |
| class_weight | none |
| early_stopping | on: 10 % of the **training** part held out (scikit-learn's own stratified split), stop after 10 rounds without improvement in log-loss |
| random_state | 20261226 |

These are scikit-learn's defaults except `max_iter` (100 → 300) and the fixed seed. No tuning. No class weights, because false alarms on normal traffic are the main practical problem of an IDS; rare classes may therefore be missed, and the results will show it.

## What is reported

For each split, on its test set:
- precision, recall, F1 and the number of test flows for **each class**; classes with fewer than 30 test flows are marked "too few to measure";
- macro-averaged F1 (each class counts the same) and accuracy;
- **attack vs benign**: any attack class predicted counts as "attack". Precision, recall, F1, and the **false-alarm rate** = share of benign test flows predicted as an attack;
- the confusion matrix;
- the same metrics again on the **unseen** test flows only: those whose exact feature vector does not occur in the training part. Duplicates make the full test set optimistic; this subset shows by how much.

Also recorded per run: package versions, the SHA-256 of each CSV, the number of boosting rounds used, training time.

## Code

`nids/train.py`, run as `python -m nids train` (tested on a synthetic dataset in `tests/test_train.py`). A run with `--max-rows`, `--max-iter`, `--keep-hulk` or another seed counts as a test run: it does not write the results page.

## Outputs

- `models/cicids2017_hgb_<split>.joblib` and `.json` (model and its facts). `models/` is git-ignored: the model is derived from the dataset and is not uploaded.
- `docs/ML_RESULTS.md`: written by the training script from the run's numbers (aggregates only, no rows).

## What the results will not show

- How well the model works on a home network. The dataset is a 2017 test network; normal traffic on your laptop looks different, so expect more false alarms live. Live scoring comes in the next step.
- Attacks that are not in the dataset.
- Agreement between our flow builder and CICFlowMeter on the same capture (NOT RUN; see the dataset notes).

## Changes

### Change 1 (2026-12-26, after run 1): `l2_regularization` 0 → 1.0

- **What went wrong in run 1** (run `20261226-095918`, results kept in [ML_RESULTS_RUN1.md](ML_RESULTS_RUN1.md)): the log-loss on the model's own training data fell for one round and then rose to about 10–27, so early stopping ended training after 11 rounds. That is a broken fit, visible from training data alone.
- **Change:** `l2_regularization` = 1.0, the default of XGBoost, a common setting that limits how large one leaf's update can be. Nothing else changes: same data rules, features, splits, seed and metrics.
- **How the result is judged:** run 2 counts as a sound fit only if the training loss at the end is not above its lowest value by more than 10 % (the training script now records the loss per round and says so). If it still diverges, the run is reported as failed and no further setting is tried without writing it here first.
- **Honest note:** the test results of run 1 had been seen when this change was chosen. The change was chosen because of the training loss and was the first fix considered, not picked among several by their test scores; but run 2's test sets are not untouched in the strict sense. Both runs are reported.
- Settings for run 2: as in the Model table, except `l2_regularization` 1.0.
