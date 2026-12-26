"""Train the flow classifier on the corrected CIC-IDS2017 (see docs/TRAINING_PLAN.md).

    python -m nids train --data data/cicids2017_improved

Every rule here (rows removed, features, the two splits, model settings,
metrics) is fixed in docs/TRAINING_PLAN.md; change the plan first.
Needs numpy, pandas and scikit-learn (requirements.txt).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

from nids.cicflows import FEATURE_COLUMNS

DAYS = ["monday", "tuesday", "wednesday", "thursday", "friday"]
BENIGN = "BENIGN"
HULK = "DoS Hulk"
SEED = 20261226
TEST_FRACTION = 0.3
FEW_TEST_FLOWS = 30
# Plan version 2: Change 1 in docs/TRAINING_PLAN.md set l2_regularization 0 -> 1.0
# after run 1's training loss diverged.
PLAN_VERSION = 2
MODEL_PARAMS = dict(learning_rate=0.1, max_iter=300, max_leaf_nodes=31, min_samples_leaf=20,
                    l2_regularization=1.0, class_weight=None, early_stopping=True,
                    validation_fraction=0.1, n_iter_no_change=10, scoring="loss")
DIVERGENCE_TOLERANCE = 0.10  # final training loss may be at most 10 % above its lowest value


def loss_curve(model) -> dict:
    """Log-loss per round on the training data and on the 10 % held out of it."""
    train_loss = [float(-s) for s in model.train_score_]
    valid_loss = [float(-s) for s in getattr(model, "validation_score_", [])]
    lowest = min(train_loss)
    return {"train_loss": train_loss, "validation_loss": valid_loss,
            "diverged": bool(train_loss[-1] > lowest * (1 + DIVERGENCE_TOLERANCE))}
SPLITS = ("random", "time")


# --- data -----------------------------------------------------------------

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def load_dataset(data_dir: str | Path, keep_hulk: bool = False, max_rows: int | None = None):
    """Read the day files and apply the removal rules.

    Returns (X float32 [n, 50], labels, days, start times in ns, ids, facts).
    """
    data_dir = Path(data_dir)
    usecols = ["id", "Timestamp", "Label", "Attempted Category"] + FEATURE_COLUMNS
    frames, facts = [], {"files": {}, "rows_read": 0}
    for day in DAYS:
        path = data_dir / f"{day}.csv"
        facts["files"][path.name] = sha256_file(path)
        df = pd.read_csv(path, usecols=usecols, nrows=max_rows,
                         dtype={c: "float32" for c in FEATURE_COLUMNS})
        df["day"] = day
        frames.append(df)
    df = pd.concat(frames, ignore_index=True)
    del frames
    facts["rows_read"] = len(df)

    attempted = (df["Attempted Category"] != -1).to_numpy()
    hulk = (df["Label"] == HULK).to_numpy() & ~attempted
    X = df[FEATURE_COLUMNS].to_numpy(dtype=np.float32)
    drop_hulk = np.zeros_like(hulk) if keep_hulk else hulk
    # Each removed row is counted once: Attempted first, then DoS Hulk, then non-finite.
    nonfinite = ~np.isfinite(X).all(axis=1) & ~attempted & ~drop_hulk
    drop = attempted | drop_hulk | nonfinite
    facts["removed"] = {"attempted": int(attempted.sum()),
                        "dos_hulk": 0 if keep_hulk else int(hulk.sum()),
                        "non_finite": int(nonfinite.sum())}
    keep = ~drop
    facts["rows_kept"] = int(keep.sum())

    labels = df["Label"].to_numpy()[keep].astype(str)
    days = df["day"].to_numpy()[keep].astype(str)
    start_ns = (pd.to_datetime(df["Timestamp"], format="ISO8601")
                .to_numpy(dtype="datetime64[ns]")[keep].astype("int64"))
    ids = df["id"].to_numpy()[keep].astype("int64")
    X = np.ascontiguousarray(X[keep])
    del df
    facts["class_counts"] = {k: int(v) for k, v in
                             zip(*np.unique(labels, return_counts=True))}
    return X, labels, days, start_ns, ids, facts


# --- splits ---------------------------------------------------------------

def random_split(labels: np.ndarray, test_fraction: float = TEST_FRACTION,
                 seed: int = SEED) -> np.ndarray:
    """Boolean test mask; each class split at random (stratified)."""
    from sklearn.model_selection import train_test_split

    idx = np.arange(len(labels))
    _, test_idx = train_test_split(idx, test_size=test_fraction, random_state=seed,
                                   stratify=labels)
    mask = np.zeros(len(labels), dtype=bool)
    mask[test_idx] = True
    return mask


def time_split(labels: np.ndarray, days: np.ndarray, start_ns: np.ndarray, ids: np.ndarray,
               test_fraction: float = TEST_FRACTION) -> np.ndarray:
    """Boolean test mask: in each (day, class) the first floor(0.7 n) flows by start time train."""
    order = np.lexsort((ids, start_ns, labels, days))  # last key sorts first
    mask = np.zeros(len(labels), dtype=bool)
    sorted_days, sorted_labels = days[order], labels[order]
    boundaries = np.flatnonzero((sorted_days[1:] != sorted_days[:-1])
                                | (sorted_labels[1:] != sorted_labels[:-1])) + 1
    for group in np.split(order, boundaries):
        n_train = int(np.floor((1 - test_fraction) * len(group) + 1e-9))
        mask[group[n_train:]] = True
    return mask


def row_hashes(X: np.ndarray) -> np.ndarray:
    return pd.util.hash_pandas_object(pd.DataFrame(X), index=False).to_numpy()


# --- metrics --------------------------------------------------------------

def evaluate(y_true: np.ndarray, y_pred: np.ndarray, classes: list[str]) -> dict:
    """Per-class and overall metrics, as fixed in the training plan."""
    from sklearn.metrics import confusion_matrix, precision_recall_fscore_support

    p, r, f, s = precision_recall_fscore_support(y_true, y_pred, labels=classes,
                                                 average=None, zero_division=0)
    present = s > 0
    per_class = {c: {"precision": float(p[i]), "recall": float(r[i]), "f1": float(f[i]),
                     "test_flows": int(s[i]), "too_few": bool(s[i] < FEW_TEST_FLOWS)}
                 for i, c in enumerate(classes)}
    true_attack, pred_attack = y_true != BENIGN, y_pred != BENIGN
    tp = int((true_attack & pred_attack).sum())
    fp = int((~true_attack & pred_attack).sum())
    fn = int((true_attack & ~pred_attack).sum())
    benign = int((~true_attack).sum())
    bp = tp / (tp + fp) if tp + fp else 0.0
    br = tp / (tp + fn) if tp + fn else 0.0
    return {
        "test_flows": int(len(y_true)),
        "accuracy": float((y_true == y_pred).mean()) if len(y_true) else 0.0,
        "macro_f1": float(f[present].mean()) if present.any() else 0.0,
        "classes_in_test": int(present.sum()),
        "per_class": per_class,
        "attack_vs_benign": {
            "precision": bp, "recall": br,
            "f1": 2 * bp * br / (bp + br) if bp + br else 0.0,
            "false_alarm_rate": fp / benign if benign else 0.0,
            "false_alarms": fp, "benign_test_flows": benign,
            "missed_attacks": fn, "attack_test_flows": int(true_attack.sum()),
        },
        "confusion_matrix": {"labels": classes,
                             "rows_true_cols_pred": confusion_matrix(
                                 y_true, y_pred, labels=classes).tolist()},
    }


# --- training -------------------------------------------------------------

def make_model(seed: int = SEED, **overrides):
    from sklearn.ensemble import HistGradientBoostingClassifier

    return HistGradientBoostingClassifier(random_state=seed, **{**MODEL_PARAMS, **overrides})


def run_split(split: str, X, labels, days, start_ns, ids, seed: int, model_overrides: dict):
    if split == "random":
        test = random_split(labels, seed=seed)
    else:
        test = time_split(labels, days, start_ns, ids)
    train = ~test
    classes = sorted(set(labels.tolist()), key=lambda c: (c != BENIGN, c))
    model = make_model(seed, **model_overrides)
    t0 = time.time()
    model.fit(X[train], labels[train])
    fit_seconds = time.time() - t0
    t0 = time.time()
    pred = model.predict(X[test])
    predict_seconds = time.time() - t0

    seen = np.isin(row_hashes(X[test]), row_hashes(X[train]))
    result = {
        "split": split,
        "train_flows": int(train.sum()),
        "test_flows": int(test.sum()),
        "train_class_counts": {c: int((labels[train] == c).sum()) for c in classes},
        "boosting_rounds": int(model.n_iter_),
        "loss": loss_curve(model),
        "fit_seconds": round(fit_seconds, 1),
        "predict_seconds": round(predict_seconds, 1),
        "test": evaluate(labels[test], pred, classes),
        "test_unseen": evaluate(labels[test][~seen], pred[~seen], classes),
        "test_rows_seen_in_train": int(seen.sum()),
    }
    return model, result


def versions() -> dict:
    import joblib
    import sklearn

    return {"python": platform.python_version(), "numpy": np.__version__,
            "pandas": pd.__version__, "scikit-learn": sklearn.__version__,
            "joblib": joblib.__version__}


# --- report ---------------------------------------------------------------

def _pct(x: float) -> str:
    return f"{100 * x:.2f} %"


def _f(x: float) -> str:
    return f"{x:.4f}"


def report_markdown(run: dict) -> str:
    lines = [
        "# Machine-learning results (CIC-IDS2017, corrected)",
        "",
        f"Written by `python -m nids train` on {run['date']} (run `{run['run_id']}`, "
        f"plan version {run['plan_version']}). "
        "The rules (rows removed, features, splits, model) were fixed beforehand in "
        "[TRAINING_PLAN.md](TRAINING_PLAN.md); changes are listed there under Changes, and "
        "run 1 (training diverged) is in [ML_RESULTS_RUN1.md](ML_RESULTS_RUN1.md). "
        "Every number below comes from this run; "
        "the full numbers, including confusion matrices, are in the run's JSON file "
        "(`models/`, not uploaded).",
        "",
        f"Data: {run['data']['rows_read']:,} flows read; removed "
        f"{run['data']['removed']['attempted']:,} \"Attempted\", "
        f"{run['data']['removed']['dos_hulk']:,} DoS Hulk and "
        f"{run['data']['removed']['non_finite']:,} with non-finite values; "
        f"{run['data']['rows_kept']:,} kept in {len(run['data']['class_counts'])} classes. "
        f"Model: HistGradientBoostingClassifier, seed {run['seed']}. "
        f"Versions: " + ", ".join(f"{k} {v}" for k, v in run["versions"].items()) + ".",
        "",
        "## Summary",
        "",
        "| | Random split | Time split |",
        "|---|---:|---:|",
    ]
    res = {r["split"]: r for r in run["results"]}

    def cell(split, fn):
        return fn(res[split]) if split in res else "NOT RUN"

    rows = [
        ("Training flows", lambda r: f"{r['train_flows']:,}"),
        ("Test flows", lambda r: f"{r['test_flows']:,}"),
        ("Boosting rounds used", lambda r: str(r["boosting_rounds"])),
        ("Training loss: start → lowest → end",
         lambda r: f"{r['loss']['train_loss'][0]:.4f} → {min(r['loss']['train_loss']):.4f} → "
                   f"{r['loss']['train_loss'][-1]:.4f}"),
        ("Training diverged (end > lowest + 10 %)",
         lambda r: "**yes: do not use**" if r["loss"]["diverged"] else "no"),
        ("Training time", lambda r: f"{r['fit_seconds']:.0f} s"),
        ("Macro F1", lambda r: f"{_f(r['test']['macro_f1'])} ({r['test']['classes_in_test']} classes)"),
        ("Accuracy", lambda r: _pct(r["test"]["accuracy"])),
        ("Attack vs benign: precision", lambda r: _f(r["test"]["attack_vs_benign"]["precision"])),
        ("Attack vs benign: recall", lambda r: _f(r["test"]["attack_vs_benign"]["recall"])),
        ("Attack vs benign: F1", lambda r: _f(r["test"]["attack_vs_benign"]["f1"])),
        ("False-alarm rate (benign flows flagged)",
         lambda r: f"{_pct(r['test']['attack_vs_benign']['false_alarm_rate'])} "
                   f"({r['test']['attack_vs_benign']['false_alarms']:,} of "
                   f"{r['test']['attack_vs_benign']['benign_test_flows']:,})"),
        ("Test flows whose exact features occur in training",
         lambda r: f"{r['test_rows_seen_in_train']:,} ({_pct(r['test_rows_seen_in_train'] / r['test_flows'])})"),
        ("Unseen test flows only: macro F1", lambda r: _f(r["test_unseen"]["macro_f1"])),
        ("Unseen test flows only: false-alarm rate",
         lambda r: _pct(r["test_unseen"]["attack_vs_benign"]["false_alarm_rate"])),
    ]
    for name, fn in rows:
        lines.append(f"| {name} | {cell('random', fn)} | {cell('time', fn)} |")
    lines += ["", "Macro F1 averages over the classes present in each test set."]

    for split in SPLITS:
        if split not in res:
            continue
        r = res[split]
        lines += ["", f"## Per class: {split} split", "",
                  "| Class | Test flows | Precision | Recall | F1 | Unseen test flows | Unseen recall |",
                  "|---|---:|---:|---:|---:|---:|---:|"]
        for c, m in r["test"]["per_class"].items():
            u = r["test_unseen"]["per_class"][c]
            note = " (too few to measure)" if m["too_few"] else ""
            unseen_recall = _f(u["recall"]) if u["test_flows"] else "â€”"
            lines.append(f"| {c}{note} | {m['test_flows']:,} | {_f(m['precision'])} | "
                         f"{_f(m['recall'])} | {_f(m['f1'])} | {u['test_flows']:,} | "
                         f"{unseen_recall} |")
    lines += [
        "",
        "## How to read this",
        "",
        "- The random split is comparable to most published work but optimistic: flows of "
        "the same attack run, and exact copies, land in both training and test.",
        "- The time split tests each attack on flows that started after all of its "
        "training flows that day. It is the better guide, but it is still the same "
        "2017 test network.",
        f"- Classes with fewer than {FEW_TEST_FLOWS} test flows are marked: one flow more or "
        "less changes their scores a lot.",
        "- These numbers do not say how the model does on your own network; normal "
        "traffic there looks different. That is measured when live scoring is added.",
        "",
    ]
    return "\n".join(lines)


# --- threshold description (docs/LIVE_SCORING.md) -------------------------

THRESHOLDS = (0.5, 0.7, 0.9, 0.95, 0.99)


def threshold_table(y_true: np.ndarray, attack_p: np.ndarray,
                    thresholds=THRESHOLDS) -> list[dict]:
    """Recall and false alarms when 'attack probability >= t' flags a flow."""
    is_attack = y_true != BENIGN
    classes = sorted(set(y_true[is_attack].tolist()))
    rows = []
    for t in thresholds:
        flagged = attack_p >= t
        rows.append({
            "threshold": t,
            "attack_recall": float(flagged[is_attack].mean()) if is_attack.any() else 0.0,
            "false_alarms": int((flagged & ~is_attack).sum()),
            "false_alarm_rate": float(flagged[~is_attack].mean()) if (~is_attack).any() else 0.0,
            "recall_by_class": {c: float(flagged[y_true == c].mean()) for c in classes},
            "test_flows_by_class": {c: int((y_true == c).sum()) for c in classes},
        })
    return rows


def describe_thresholds(data_dir: Path, model_path: Path, out_md: Path | None) -> int:
    from nids.ml import ModelError, load_model

    try:
        bundle = load_model(model_path)
    except ModelError as e:
        print(f"Model error: {e}", file=sys.stderr)
        return 2
    if bundle.get("split") != "time":
        print(f"{model_path} is not a time-split model.", file=sys.stderr)
        return 2
    X, labels, days, start_ns, ids, facts = load_dataset(data_dir)
    test = time_split(labels, days, start_ns, ids)
    model = bundle["model"]
    proba = model.predict_proba(X[test])
    classes = [str(c) for c in model.classes_]
    attack_p = 1.0 - proba[:, classes.index(BENIGN)]
    y = labels[test]
    argmax_false_alarms = int(((np.asarray(classes)[proba.argmax(1)] != BENIGN)
                               & (y == BENIGN)).sum())
    rows = threshold_table(y, attack_p)
    for r in rows:
        print(f"  threshold {r['threshold']:<4}: attack recall {r['attack_recall']:.4f}, "
              f"false alarms {r['false_alarms']:,} ({100 * r['false_alarm_rate']:.2f} %)")
    if out_md is not None:
        out_md.write_text(threshold_markdown(rows, bundle.get("run_id"), int(test.sum()),
                                             argmax_false_alarms), encoding="utf-8", newline="\n")
        print(f"Threshold page: {out_md}")
    return 0


def threshold_markdown(rows: list[dict], run_id, test_flows: int, argmax_false_alarms: int) -> str:
    classes = list(rows[0]["recall_by_class"])
    lines = [
        "# Threshold effects (descriptive only)",
        "",
        f"Written by `python -m nids train --describe-thresholds` for the time-split model of "
        f"run `{run_id}`, on that split's {test_flows:,} test flows. **This test set was already "
        "used in run 2, so these numbers are descriptive:** the default threshold of 0.9 was "
        "fixed in [LIVE_SCORING.md](LIVE_SCORING.md) before they were computed, and it is not "
        "changed because of them. They show what a different `--ml-threshold` would have done "
        "on the 2017 test network; only your own traffic can show the false alarms on your "
        "network.",
        "",
        "A flow is flagged when its attack probability (1 − probability of BENIGN) is at least "
        "the threshold. Reproduction check: with the run's own rule (most likely class), the "
        f"saved model gives {argmax_false_alarms:,} false alarms on this test set.",
        "",
        "| Threshold | Attacks flagged (recall) | False alarms | False-alarm rate |",
        "|---:|---:|---:|---:|",
    ]
    for r in rows:
        lines.append(f"| {r['threshold']:g} | {r['attack_recall']:.4f} | {r['false_alarms']:,} | "
                     f"{100 * r['false_alarm_rate']:.2f} % |")
    lines += ["", "## Recall by attack type", "",
              "| Attack type | Test flows | " + " | ".join(f"t = {r['threshold']:g}" for r in rows)
              + " |",
              "|---|---:|" + "---:|" * len(rows)]
    for c in classes:
        n = rows[0]["test_flows_by_class"][c]
        note = " (too few to measure)" if n < FEW_TEST_FLOWS else ""
        lines.append(f"| {c}{note} | {n:,} | "
                     + " | ".join(f"{r['recall_by_class'][c]:.4f}" for r in rows) + " |")
    lines.append("")
    return "\n".join(lines)


# --- command line ---------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m nids train",
                                description="Train the flow classifier (docs/TRAINING_PLAN.md).")
    p.add_argument("--data", default="data/cicids2017_improved",
                   help="folder with monday.csv ... friday.csv")
    p.add_argument("--out", default="models", help="folder for the model and run files")
    p.add_argument("--report", default="docs/ML_RESULTS.md",
                   help="results page to write ('' for none)")
    p.add_argument("--split", choices=["random", "time", "both"], default="both")
    p.add_argument("--keep-hulk", action="store_true",
                   help="keep DoS Hulk flows (not used for the reported results)")
    p.add_argument("--max-rows", type=int, help="read only this many rows per day (testing)")
    p.add_argument("--max-iter", type=int, help="override max_iter (testing)")
    p.add_argument("--seed", type=int, default=SEED)
    p.add_argument("--describe-thresholds", metavar="MODEL",
                   help="instead of training: describe the effect of the ML threshold for a "
                        "time-split model on that split's (already used) test set, written to "
                        "docs/ML_THRESHOLDS.md ('--report' sets another file)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    data_dir = Path(args.data)
    missing = [d for d in DAYS if not (data_dir / f"{d}.csv").exists()]
    if missing:
        print(f"Missing dataset files in {data_dir}: {', '.join(d + '.csv' for d in missing)}. "
              "See docs/DATASET_CICIDS2017.md for the download.", file=sys.stderr)
        return 2
    if args.describe_thresholds:
        report = args.report if args.report != "docs/ML_RESULTS.md" else "docs/ML_THRESHOLDS.md"
        return describe_thresholds(data_dir, Path(args.describe_thresholds),
                                   Path(report) if report else None)
    is_test_run = bool(args.max_rows or args.max_iter or args.keep_hulk or args.seed != SEED)
    overrides = {"max_iter": args.max_iter} if args.max_iter else {}

    import joblib

    started = datetime.now(timezone.utc).astimezone()
    run_id = started.strftime("%Y%m%d-%H%M%S")
    print(f"Run {run_id}: reading {data_dir} ...", flush=True)
    X, labels, days, start_ns, ids, facts = load_dataset(data_dir, args.keep_hulk, args.max_rows)
    print(f"  {facts['rows_read']:,} flows read, {facts['rows_kept']:,} kept "
          f"({len(facts['class_counts'])} classes)", flush=True)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    run = {"run_id": run_id, "date": started.date().isoformat(), "seed": args.seed,
           "plan_version": PLAN_VERSION,
           "test_run": is_test_run, "keep_hulk": args.keep_hulk, "max_rows": args.max_rows,
           "features": FEATURE_COLUMNS, "model_params": {**MODEL_PARAMS, **overrides},
           "versions": versions(), "data": facts, "results": []}
    splits = SPLITS if args.split == "both" else (args.split,)
    for split in splits:
        print(f"Training on the {split} split ...", flush=True)
        model, result = run_split(split, X, labels, days, start_ns, ids, args.seed, overrides)
        run["results"].append(result)
        name = f"cicids2017_hgb_{split}"
        joblib.dump({"model": model, "features": FEATURE_COLUMNS, "run_id": run_id,
                     "split": split, "versions": run["versions"]}, out / f"{name}.joblib")
        t, ab = result["test"], result["test"]["attack_vs_benign"]
        print(f"  {result['boosting_rounds']} rounds, {result['fit_seconds']:.0f} s; "
              f"macro F1 {t['macro_f1']:.4f}; attack recall {ab['recall']:.4f}; "
              f"false alarms {ab['false_alarms']:,} of {ab['benign_test_flows']:,} benign "
              f"({100 * ab['false_alarm_rate']:.2f} %)", flush=True)
        loss = result["loss"]
        print(f"  training loss {loss['train_loss'][0]:.4f} -> lowest {min(loss['train_loss']):.4f}"
              f" -> end {loss['train_loss'][-1]:.4f}"
              + ("  WARNING: training diverged; do not use this model" if loss["diverged"] else ""),
              flush=True)
        print(f"  model: {out / (name + '.joblib')}", flush=True)
        del model

    run_file = out / f"run_{run_id}.json"
    run_file.write_text(json.dumps(run, indent=2), encoding="utf-8")
    print(f"Run facts and metrics: {run_file}")
    if args.report:
        if is_test_run:
            print("Not writing the results page: this was a test run (--max-rows, "
                  "--max-iter, --keep-hulk or another seed).")
        else:
            Path(args.report).write_text(report_markdown(run), encoding="utf-8", newline="\n")
            print(f"Results page: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
