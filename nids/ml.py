"""Score finished flows with the trained model and raise ML alerts.

The rules (model, which flows, threshold, alert grouping) are fixed in
docs/LIVE_SCORING.md; change that page first. Needs numpy and scikit-learn.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable
from pathlib import Path

from nids.alerts import Alert
from nids.cicflows import FEATURE_COLUMNS, CicFlow
from nids.rules import Cooldown

DEFAULT_MODEL = Path("models") / "cicids2017_hgb_time.joblib"
DEFAULT_THRESHOLD = 0.9
COOLDOWN_SECONDS = 60.0
READ_BATCH = 512
BENIGN = "BENIGN"
RULE = "ml_flow"
PRUNE_EVERY = 1000  # scored flows


class ModelError(Exception):
    """The model file is missing, unreadable or does not fit our features."""


def load_model(path: str | Path = DEFAULT_MODEL) -> dict:
    """Load a model file made by `python -m nids train`; returns its bundle."""
    path = Path(path)
    if not path.exists():
        raise ModelError(f"No model file at {path}. Train one first: python -m nids train "
                         "(see docs/TRAINING_PLAN.md).")
    try:
        import joblib
        import sklearn
    except ImportError as e:
        raise ModelError(f"{e}. Install the requirements: "
                         ".venv\\Scripts\\python.exe -m pip install -r requirements.txt") from e
    try:
        bundle = joblib.load(path)
    except Exception as e:  # unpickling can fail in many ways
        raise ModelError(f"Could not load {path}: {e}") from e
    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ModelError(f"{path} is not a model file made by python -m nids train.")
    if bundle.get("features") != FEATURE_COLUMNS:
        raise ModelError(f"{path} was trained on other features than nids/cicflows.py computes.")
    if BENIGN not in [str(c) for c in bundle["model"].classes_]:
        raise ModelError(f"{path} has no {BENIGN} class.")
    bundle = dict(bundle, path=str(path), warnings=[])
    made_with = bundle.get("versions", {}).get("scikit-learn")
    if made_with and made_with != sklearn.__version__:
        bundle["warnings"].append(
            f"{path.name} was made with scikit-learn {made_with}, installed is "
            f"{sklearn.__version__}; its predictions may be wrong. Retrain or install "
            f"scikit-learn=={made_with}.")
    return bundle


def feature_vector(record: dict) -> list[float]:
    return [float(record[c]) for c in FEATURE_COLUMNS]


class MlDetector:
    """Scores CIC-style flows; returns alerts for flows the model calls attacks."""

    def __init__(self, bundle: dict, threshold: float = DEFAULT_THRESHOLD,
                 cooldown_seconds: float = COOLDOWN_SECONDS, batch_size: int = 1):
        if not 0 < threshold <= 1:
            raise ValueError("threshold must be above 0 and at most 1")
        self.model = bundle["model"]
        self.model_name = Path(bundle.get("path", "model")).name
        self.threshold = threshold
        self.batch_size = max(1, batch_size)
        classes = [str(c) for c in self.model.classes_]
        self.classes = classes
        self._benign = classes.index(BENIGN)
        self._attacks = [i for i, c in enumerate(classes) if c != BENIGN]
        self._cooldown = Cooldown(cooldown_seconds)
        self._suppressed: Counter[tuple] = Counter()
        self._buffer: list[tuple[CicFlow, list[float]]] = []
        self.scored = 0
        self._pruned_at = 0
        self.not_scored_nonfinite = 0
        self.flagged: Counter[str] = Counter()
        self.alerts = 0

    def add(self, flows: Iterable[CicFlow]) -> list[Alert]:
        for flow in flows:
            x = feature_vector(flow.record())
            if not all(math.isfinite(v) for v in x):
                self.not_scored_nonfinite += 1
                continue
            self._buffer.append((flow, x))
        if len(self._buffer) >= self.batch_size:
            return self._score()
        return []

    def flush(self) -> list[Alert]:
        return self._score() if self._buffer else []

    def _score(self) -> list[Alert]:
        import numpy as np

        batch, self._buffer = self._buffer, []
        # float32, as in training (the CSV values were read as 32-bit floats)
        proba = self.model.predict_proba(np.asarray([x for _, x in batch], dtype=np.float32))
        alerts: list[Alert] = []
        for (flow, _), p in zip(batch, proba):
            self.scored += 1
            attack_p = 1.0 - float(p[self._benign])
            if attack_p < self.threshold:
                continue
            best = max(self._attacks, key=lambda i: p[i])
            kind = self.classes[best]
            self.flagged[kind] += 1
            ts = flow.last_us / 1_000_000
            key = (flow.src_ip, flow.dst_ip, kind)
            if not self._cooldown.ready(key, ts):
                self._suppressed[key] += 1
                continue
            alerts.append(self._alert(flow, kind, attack_p, float(p[best]),
                                      self._suppressed.pop(key, 0), ts))
        if self.scored - self._pruned_at >= PRUNE_EVERY:  # keep the cooldown table small
            self._cooldown.prune(batch[-1][0].last_us / 1_000_000)
            self._pruned_at = self.scored
        self.alerts += len(alerts)
        return alerts

    def _alert(self, flow: CicFlow, kind: str, attack_p: float, kind_p: float,
               suppressed: int, ts: float) -> Alert:
        if flow.proto in ("tcp", "udp"):
            where = f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} {flow.proto}"
        else:
            where = f"{flow.src_ip} -> {flow.dst_ip} {flow.proto}"
        message = f"{where} looks like {kind} (attack probability {attack_p:.2f})"
        if suppressed:
            message += f"; {suppressed} more such flows since the last alert"
        return Alert(
            ts=ts, rule=RULE, severity="medium", message=message,
            src_ip=flow.src_ip, dst_ip=flow.dst_ip,
            details={"attack_type": kind, "attack_probability": round(attack_p, 4),
                     "type_probability": round(kind_p, 4), "threshold": self.threshold,
                     "src_port": flow.src_port, "dst_port": flow.dst_port, "proto": flow.proto,
                     "duration_s": round((flow.last_us - flow.start_us) / 1e6, 6),
                     "fwd_packets": flow.fwd_len.n, "bwd_packets": flow.bwd_len.n,
                     "similar_flows_since_last_alert": suppressed, "model": self.model_name},
        )

    def summary(self) -> str:
        flagged = sum(self.flagged.values())
        kinds = ", ".join(f"{k} {v}" for k, v in sorted(self.flagged.items()))
        text = (f"ML: {self.scored} flows scored with {self.model_name} (threshold "
                f"{self.threshold:g}); {flagged} flagged" + (f" ({kinds})" if kinds else "")
                + f"; {self.alerts} ML alerts")
        if self.not_scored_nonfinite:
            text += f"; {self.not_scored_nonfinite} not scored (duration 0)"
        return text
