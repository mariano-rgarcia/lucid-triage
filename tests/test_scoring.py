import pytest

from lucid_triage.scoring import score


def test_confusion_counts_and_rates():
    truth = [True, True, True, False, False, False, False, False]
    preds = [True, True, False, True, False, False, False, False]
    s = score(truth, preds)
    assert (s.true_positives, s.false_positives, s.true_negatives, s.false_negatives) == (2, 1, 4, 1)
    assert s.precision == pytest.approx(2 / 3)
    assert s.recall == pytest.approx(2 / 3)
    assert s.false_positive_rate == pytest.approx(1 / 5)
    assert s.false_negative_rate == pytest.approx(1 / 3)


def test_per_label_recall():
    labels = ["DDoS", "DDoS", "PortScan", "BENIGN"]
    s = score([True, True, True, False], [True, False, True, False], labels=labels)
    assert s.per_label_recall == {"DDoS": 0.5, "PortScan": 1.0}


def test_no_predictions_does_not_divide_by_zero():
    s = score([False, False], [False, False])
    assert s.precision == 0.0 and s.recall == 0.0 and s.f1 == 0.0


def test_shape_mismatch():
    with pytest.raises(ValueError):
        score([True], [True, False])
