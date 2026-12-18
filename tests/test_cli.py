import json
from pathlib import Path

from lucid_triage.cli import main
from lucid_triage.data import load_csvs
from lucid_triage.detectors import DETECTORS
from lucid_triage.scoring import score

FIXTURE = Path(__file__).parent / "fixtures" / "sample_flows.csv"


def test_baselines_bracket_the_problem():
    flows = load_csvs([FIXTURE])
    benign = score(flows["is_attack"], DETECTORS["always-benign"]().predict(flows))
    attack = score(flows["is_attack"], DETECTORS["always-attack"]().predict(flows))
    assert benign.false_negative_rate == 1.0 and benign.false_positives == 0
    assert attack.false_positive_rate == 1.0 and attack.false_negatives == 0


def test_threshold_rule_catches_port_scans():
    flows = load_csvs([FIXTURE])
    preds = DETECTORS["threshold"]().predict(flows)
    s = score(flows["is_attack"], preds, labels=flows["label"])
    assert s.per_label_recall["PortScan"] == 1.0


def test_evaluate_command_writes_json(tmp_path, capsys):
    out = tmp_path / "score.json"
    assert main(["evaluate", "--data", str(FIXTURE), "--detector", "threshold",
                 "--json", str(out)]) == 0
    payload = json.loads(out.read_text())
    assert payload["detector"] == "threshold"
    assert payload["flows"] == 8
    assert "False negative rate" in capsys.readouterr().out
