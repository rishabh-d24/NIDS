"""ML scoring rules (docs/LIVE_SCORING.md), with a fake model whose probabilities we set."""

import json

import numpy as np
import pytest

pytest.importorskip("sklearn")

from nids import ml  # noqa: E402
from nids.cicflows import FEATURE_COLUMNS, CicFlow  # noqa: E402
from nids.cli import main  # noqa: E402
from nids.packet import ACK, RST, SYN, PacketInfo  # noqa: E402

CLASSES = ["BENIGN", "DDoS", "Portscan"]


class QueueModel:
    """Returns the queued probability rows in order, one per scored flow."""

    classes_ = np.array(CLASSES)

    def __init__(self, rows):
        self.rows = [np.asarray(r, dtype=float) for r in rows]
        self.seen = []

    def predict_proba(self, X):
        assert X.dtype == np.float32 and X.shape[1] == len(FEATURE_COLUMNS)
        self.seen.append(len(X))
        out, self.rows = self.rows[:len(X)], self.rows[len(X):]
        return np.vstack(out)


def bundle(rows):
    return {"model": QueueModel(rows), "features": FEATURE_COLUMNS, "path": "models/fake.joblib"}


def flow(t, sport=40000, src="10.0.0.66", dst="10.0.0.10", dport=80, duration=0.01):
    syn = PacketInfo(ts=t, proto="tcp", src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport,
                     tcp_flags=SYN, ip_version=4)
    rst = PacketInfo(ts=t + duration, proto="tcp", src_ip=dst, dst_ip=src, src_port=dport,
                     dst_port=sport, tcp_flags=RST | ACK, ip_version=4)
    f = CicFlow.create(syn, round(t * 1e6), src, sport, dst, dport)
    f.add(rst, round((t + duration) * 1e6))
    return f


def test_threshold_and_attack_type():
    det = ml.MlDetector(bundle([[0.05, 0.90, 0.05],     # attack 0.95: flagged, DDoS
                                [0.15, 0.80, 0.05],     # attack 0.85: below 0.9
                                [0.08, 0.42, 0.50]]),   # attack 0.92: Portscan (best attack)
                        threshold=0.9)
    alerts = det.add([flow(1, 1), flow(2, 2), flow(3, 3, dst="10.0.0.11")])
    assert [a.details["attack_type"] for a in alerts] == ["DDoS", "Portscan"]
    assert alerts[1].details["attack_probability"] == pytest.approx(0.92)
    assert alerts[1].details["type_probability"] == pytest.approx(0.50)
    assert alerts[0].rule == "ml_flow" and alerts[0].severity == "medium"
    assert alerts[0].message == ("10.0.0.66:1 -> 10.0.0.10:80 tcp looks like DDoS "
                                 "(attack probability 0.95)")
    assert alerts[0].ts == pytest.approx(1.01)  # time of the flow's last packet
    assert det.scored == 3 and det.flagged == {"DDoS": 1, "Portscan": 1} and det.alerts == 2


def test_exactly_at_the_threshold_is_flagged():
    det = ml.MlDetector(bundle([[0.1, 0.9, 0.0]]), threshold=0.9)
    assert len(det.add([flow(1)])) == 1


def test_one_alert_per_source_destination_and_type_per_minute():
    rows = [[0.0, 0.0, 1.0]] * 6
    det = ml.MlDetector(bundle(rows))
    alerts = det.add([flow(t, sport=1000 + t) for t in (0, 10, 20, 30, 40)])
    assert len(alerts) == 1
    later = det.add([flow(70, sport=2000)])
    assert len(later) == 1
    assert later[0].details["similar_flows_since_last_alert"] == 4
    assert "4 more such flows since the last alert" in later[0].message
    assert det.flagged["Portscan"] == 6 and det.alerts == 2


def test_flows_with_duration_zero_are_not_scored():
    det = ml.MlDetector(bundle([[0.0, 1.0, 0.0]]))
    assert det.add([flow(1, duration=0.0)]) == []
    assert det.not_scored_nonfinite == 1 and det.scored == 0
    assert "1 not scored (duration 0)" in det.summary()


def test_batches_give_the_same_alerts():
    rows = [[0.0, 1.0, 0.0], [1.0, 0.0, 0.0], [0.0, 0.0, 1.0], [0.0, 1.0, 0.0]]
    det = ml.MlDetector(bundle(rows), batch_size=3)
    flows = [flow(i, sport=i, dst=f"10.0.0.{20 + i}") for i in range(4)]
    assert det.add(flows[:2]) == [] and det.scored == 0
    first = det.add(flows[2:3])  # the third flow fills the batch
    assert det.add(flows[3:]) == []
    rest = det.flush()
    assert det.model.seen == [3, 1]
    assert [a.details["attack_type"] for a in first + rest] == ["DDoS", "Portscan", "DDoS"]


def test_threshold_must_be_a_probability():
    with pytest.raises(ValueError):
        ml.MlDetector(bundle([]), threshold=0)
    with pytest.raises(SystemExit):
        main(["read", "x.pcap", "--ml-threshold", "1.5"])


# --- model files ---------------------------------------------------------

def small_model_file(tmp_path, versions=None):
    """A real (tiny) model: flows with many SYN flags are 'Portscan'."""
    import joblib
    from sklearn.ensemble import HistGradientBoostingClassifier

    rng = np.random.default_rng(1)
    X = rng.uniform(0, 1000, (400, len(FEATURE_COLUMNS))).astype(np.float32)
    syn = FEATURE_COLUMNS.index("SYN Flag Count")
    X[:, syn] = np.repeat([0, 1], 200)
    y = np.where(X[:, syn] > 0, "Portscan", "BENIGN")
    model = HistGradientBoostingClassifier(max_iter=20, random_state=1).fit(X, y)
    path = tmp_path / "model.joblib"
    import sklearn
    joblib.dump({"model": model, "features": FEATURE_COLUMNS, "split": "time",
                 "versions": versions or {"scikit-learn": sklearn.__version__}}, path)
    return path


def test_load_model_checks_the_file(tmp_path):
    import joblib

    with pytest.raises(ml.ModelError, match="Train one first"):
        ml.load_model(tmp_path / "missing.joblib")
    wrong = tmp_path / "wrong.joblib"
    joblib.dump({"model": QueueModel([]), "features": ["x"]}, wrong)
    with pytest.raises(ml.ModelError, match="other features"):
        ml.load_model(wrong)
    old = ml.load_model(small_model_file(tmp_path, versions={"scikit-learn": "0.1"}))
    assert old["warnings"] and "scikit-learn 0.1" in old["warnings"][0]
    assert ml.load_model(small_model_file(tmp_path))["warnings"] == []


def test_cli_scores_the_demo_capture(tmp_path, capsys):
    from nids.demo import write_demo_pcap

    model = small_model_file(tmp_path)
    pcap, alerts = tmp_path / "demo.pcap", tmp_path / "alerts.jsonl"
    write_demo_pcap(str(pcap))
    assert main(["read", str(pcap), "--quiet", "--alerts", str(alerts), "--model", str(model)]) == 0
    out = capsys.readouterr().out
    # 173 CIC flows with 2+ packets; the 300 SYN-flood packets are one-packet flows
    assert "ML: 173 flows scored with model.joblib (threshold 0.9)" in out
    records = [json.loads(line) for line in alerts.read_text(encoding="utf-8").splitlines()]
    assert {r["rule"] for r in records} >= {"port_scan", "syn_flood", "icmp_flood", "arp_spoof"}
    for r in records:
        if r["rule"] == "ml_flow":
            assert r["details"]["model"] == "model.joblib"
            assert r["details"]["attack_probability"] >= 0.9


def test_cli_ml_shares_the_cic_flow_table_or_builds_its_own(tmp_path, capsys):
    from nids.demo import write_demo_pcap

    model = small_model_file(tmp_path)
    pcap = tmp_path / "demo.pcap"
    write_demo_pcap(str(pcap))
    common = ["read", str(pcap), "--quiet", "--no-alerts", "--model", str(model)]
    assert main(common + ["--flows", str(tmp_path / "cic.csv"), "--flow-format", "cic"]) == 0
    out = capsys.readouterr().out
    assert "Flows written: 173" in out and "ML: 173 flows scored" in out
    assert main(common + ["--flows", str(tmp_path / "basic.csv")]) == 0
    out = capsys.readouterr().out
    assert "Flows written: 473" in out and "ML: 173 flows scored" in out


def test_cli_without_a_model_file(tmp_path, capsys):
    assert main(["read", "x.pcap", "--ml", "--model", str(tmp_path / "none.joblib")]) == 2
    assert "Model error" in capsys.readouterr().err
