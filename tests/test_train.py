"""Training code, checked on a small synthetic dataset (no real data needed)."""

import json
import math

import numpy as np
import pytest

pd = pytest.importorskip("pandas")
pytest.importorskip("sklearn")

from nids import train  # noqa: E402
from nids.cicflows import DATASET_COLUMNS, FEATURE_COLUMNS  # noqa: E402


def write_synthetic_dataset(folder, rows_per_day=120, seed=0):
    """Five day files with the dataset's 91 columns: benign + one attack per day,
    plus 2 'Attempted', 2 DoS Hulk and 1 inf row on Wednesday."""
    rng = np.random.default_rng(seed)
    attacks = {"monday": None, "tuesday": "SSH-Patator", "wednesday": "DoS Slowloris",
               "thursday": "Web Attack - XSS", "friday": "Portscan"}
    folder.mkdir(parents=True, exist_ok=True)
    for d, (day, attack) in enumerate(attacks.items()):
        n = rows_per_day
        df = pd.DataFrame(0.0, index=range(n), columns=DATASET_COLUMNS)
        df["id"] = rng.permutation(n) + 1  # ids not in time order, as in the real files
        start = pd.Timestamp(f"2017-07-0{3 + d} 12:00:00")
        df["Timestamp"] = [(start + pd.Timedelta(seconds=10 * i)).strftime("%Y-%m-%d %H:%M:%S.%f")
                           for i in range(n)]
        df["Label"] = "BENIGN"
        df["Attempted Category"] = -1
        df["Flow Duration"] = rng.uniform(1e5, 1e7, n)
        df["Total Fwd Packet"] = rng.integers(2, 30, n)
        df["Total Length of Fwd Packet"] = rng.uniform(100, 5000, n)
        df["Flow Bytes/s"] = rng.uniform(10, 1000, n)
        df["Flow Packets/s"] = rng.uniform(1, 100, n)
        if attack:
            a = slice(n // 2, n)  # the attack runs in the second half of the day
            df.loc[a, "Label"] = attack
            df.loc[a, "Flow Duration"] = rng.uniform(10, 1000, n - n // 2)
            df.loc[a, "SYN Flag Count"] = 1 + d
        if day == "wednesday":
            df.loc[0:1, "Label"] = "DoS Slowloris - Attempted"
            df.loc[0:1, "Attempted Category"] = 2
            df.loc[2:3, "Label"] = "DoS Hulk"
            df.loc[4, "Flow Bytes/s"] = math.inf
        df.to_csv(folder / f"{day}.csv", index=False)


@pytest.fixture
def dataset(tmp_path):
    folder = tmp_path / "data"
    write_synthetic_dataset(folder)
    return folder


def test_time_split_trains_on_the_earliest_70_percent_of_each_day_and_class():
    labels = np.array(["A"] * 10 + ["B"] * 3 + ["A"] * 1)
    days = np.array(["mon"] * 13 + ["tue"])
    start = np.array([9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 5, 5, 5, 0])
    ids = np.array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 30, 20, 10, 1])
    test = train.time_split(labels, days, start, ids)
    a = slice(0, 10)
    assert test[a].sum() == 3 and set(start[a][test[a]]) == {7, 8, 9}  # latest 3 of 10
    # three flows with the same start: floor(2.1) = 2 train, the highest id is test
    assert test[10:13].tolist() == [True, False, False]
    assert test[13]  # a group of one flow: floor(0.7) = 0 in training (the real data has none)


def test_random_split_is_stratified_and_repeatable(dataset):
    labels = np.array(["BENIGN"] * 700 + ["X"] * 300)
    t1, t2 = train.random_split(labels), train.random_split(labels)
    assert (t1 == t2).all()
    assert t1[:700].sum() == 210 and t1[700:].sum() == 90


def test_evaluate_matches_a_hand_calculation():
    y_true = np.array(["BENIGN", "BENIGN", "BENIGN", "A", "A", "X", "X"])
    y_pred = np.array(["BENIGN", "A", "BENIGN", "A", "BENIGN", "X", "A"])
    m = train.evaluate(y_true, y_pred, ["BENIGN", "A", "X"])
    ab = m["attack_vs_benign"]
    # attack flows: 3, 4, 5, 6; predicted attack: 1, 3, 5, 6 (X called A still counts as attack)
    assert (ab["false_alarms"], ab["missed_attacks"]) == (1, 1)
    assert ab["precision"] == pytest.approx(3 / 4) and ab["recall"] == pytest.approx(3 / 4)
    assert ab["false_alarm_rate"] == pytest.approx(1 / 3)
    assert m["per_class"]["A"]["precision"] == pytest.approx(1 / 3)
    assert m["per_class"]["A"]["recall"] == pytest.approx(1 / 2)
    assert m["per_class"]["X"]["recall"] == pytest.approx(1 / 2)
    assert m["accuracy"] == pytest.approx(4 / 7)
    assert m["per_class"]["X"]["too_few"]
    assert m["confusion_matrix"]["rows_true_cols_pred"][2] == [0, 1, 1]


def test_loss_curve_flags_a_training_loss_that_rises_again():
    class Fake:
        train_score_ = np.array([-0.70, -0.64, -0.78, -4.24])  # scikit-learn stores -loss
        validation_score_ = np.array([-0.70, -0.59, -0.67, -5.68])

    curve = train.loss_curve(Fake)
    assert curve["train_loss"] == pytest.approx([0.70, 0.64, 0.78, 4.24])
    assert curve["diverged"]
    Fake.train_score_ = np.array([-0.70, -0.40, -0.30, -0.32])  # 0.32 is within 10 % of 0.30
    assert not train.loss_curve(Fake)["diverged"]


def test_plan_change_1_is_in_the_code():
    assert train.PLAN_VERSION == 2 and train.MODEL_PARAMS["l2_regularization"] == 1.0


def test_load_dataset_applies_the_removal_rules(dataset):
    X, labels, days, start, ids, facts = train.load_dataset(dataset)
    assert facts["rows_read"] == 600
    assert facts["removed"] == {"attempted": 2, "dos_hulk": 2, "non_finite": 1}
    assert facts["rows_kept"] == len(labels) == len(X) == 595
    assert X.dtype == np.float32 and X.shape[1] == len(FEATURE_COLUMNS) == 50
    assert np.isfinite(X).all()
    assert "DoS Hulk" not in set(labels) and not any("Attempted" in c for c in labels)
    assert len(facts["files"]) == 5 and all(len(h) == 64 for h in facts["files"].values())
    _, labels_h, *_ , facts_h = train.load_dataset(dataset, keep_hulk=True)
    assert facts_h["removed"]["dos_hulk"] == 0 and (labels_h == "DoS Hulk").sum() == 2


def test_training_run_end_to_end(dataset, tmp_path, capsys):
    import joblib

    out, report = tmp_path / "models", tmp_path / "ML_RESULTS.md"
    assert train.main(["--data", str(dataset), "--out", str(out), "--report", str(report)]) == 0
    run = json.loads(next(out.glob("run_*.json")).read_text(encoding="utf-8"))
    assert [r["split"] for r in run["results"]] == ["random", "time"]
    assert run["features"] == FEATURE_COLUMNS and not run["test_run"]
    assert run["plan_version"] == 2 and run["model_params"]["l2_regularization"] == 1.0
    for r in run["results"]:
        assert r["train_flows"] + r["test_flows"] == 595
        assert r["test"]["attack_vs_benign"]["recall"] > 0.9  # the synthetic attacks are easy
        assert len(r["loss"]["train_loss"]) == r["boosting_rounds"] + 1
    text = report.read_text(encoding="utf-8")
    assert "| Macro F1 |" in text and "Per class: time split" in text and "NOT RUN" not in text
    assert "| Training diverged (end > lowest + 10 %) |" in text and "plan version 2" in text

    saved = joblib.load(out / "cicids2017_hgb_time.joblib")
    assert saved["features"] == FEATURE_COLUMNS and saved["split"] == "time"
    assert len(saved["model"].predict(np.zeros((3, 50), dtype=np.float32))) == 3


def test_test_runs_do_not_write_the_results_page(dataset, tmp_path):
    report = tmp_path / "ML_RESULTS.md"
    assert train.main(["--data", str(dataset), "--out", str(tmp_path / "m"), "--report",
                       str(report), "--max-iter", "3", "--split", "time"]) == 0
    assert not report.exists()


def test_report_marks_a_split_that_was_not_run(dataset, tmp_path):
    report = tmp_path / "ML_RESULTS.md"
    assert train.main(["--data", str(dataset), "--out", str(tmp_path / "m"), "--report",
                       str(report), "--split", "time"]) == 0
    assert "NOT RUN" in report.read_text(encoding="utf-8")


def test_threshold_table_matches_a_hand_calculation():
    y = np.array(["BENIGN", "BENIGN", "BENIGN", "BENIGN", "A", "A", "B"])
    p = np.array([0.95, 0.60, 0.10, 0.00, 0.99, 0.80, 0.50])
    rows = {r["threshold"]: r for r in train.threshold_table(y, p, thresholds=(0.5, 0.9))}
    assert rows[0.5]["attack_recall"] == pytest.approx(1.0)
    assert (rows[0.5]["false_alarms"], rows[0.5]["false_alarm_rate"]) == (2, 0.5)
    assert rows[0.9]["attack_recall"] == pytest.approx(1 / 3)
    assert rows[0.9]["false_alarms"] == 1
    assert rows[0.9]["recall_by_class"] == {"A": 0.5, "B": 0.0}


def test_describe_thresholds_writes_its_page(dataset, tmp_path):
    out = tmp_path / "m"
    train.main(["--data", str(dataset), "--out", str(out), "--report", "", "--split", "time"])
    page = tmp_path / "ML_THRESHOLDS.md"
    assert train.main(["--data", str(dataset), "--describe-thresholds",
                       str(out / "cicids2017_hgb_time.joblib"), "--report", str(page)]) == 0
    text = page.read_text(encoding="utf-8")
    assert "descriptive" in text and "| 0.9 |" in text and "Reproduction check" in text
    assert train.main(["--data", str(dataset), "--describe-thresholds",
                       str(out / "missing.joblib"), "--report", str(page)]) == 2


def test_missing_dataset_files(tmp_path, capsys):
    assert train.main(["--data", str(tmp_path)]) == 2
    assert "monday.csv" in capsys.readouterr().err


def test_cli_dispatches_train(tmp_path, capsys):
    from nids.cli import main

    assert main(["train", "--data", str(tmp_path)]) == 2


def test_model_scores_flows_from_our_own_flow_builder(dataset, tmp_path):
    """Rows from --flow-format cic go straight into the model, column for column."""
    import csv

    import joblib

    from nids.cli import main
    from nids.demo import write_demo_pcap

    out = tmp_path / "m"
    train.main(["--data", str(dataset), "--out", str(out), "--report", "", "--split", "time"])
    pcap, flows = tmp_path / "demo.pcap", tmp_path / "flows_cic.csv"
    write_demo_pcap(str(pcap))
    main(["read", str(pcap), "--no-alerts", "--quiet", "--flows", str(flows), "--flow-format", "cic"])
    with flows.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    X = np.array([[float(r[c]) for c in FEATURE_COLUMNS] for r in rows], dtype=np.float32)
    saved = joblib.load(out / "cicids2017_hgb_time.joblib")
    assert len(saved["model"].predict(X)) == len(rows) == 173
