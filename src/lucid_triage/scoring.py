"""Score a detector's predictions against ground truth.

This is the yardstick for the whole project: every change to the
detector or the AI reviewer is judged by how it moves the false
positive and false negative counts here.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

import numpy as np
import pandas as pd


def _ratio(num: int, den: int) -> float:
    return num / den if den else 0.0


@dataclass
class Score:
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    per_label_recall: dict[str, float] = field(default_factory=dict)

    @property
    def total(self) -> int:
        return (self.true_positives + self.false_positives
                + self.true_negatives + self.false_negatives)

    @property
    def precision(self) -> float:
        """Of the flows we flagged, how many were real attacks."""
        return _ratio(self.true_positives, self.true_positives + self.false_positives)

    @property
    def recall(self) -> float:
        """Of the real attacks, how many we caught."""
        return _ratio(self.true_positives, self.true_positives + self.false_negatives)

    @property
    def false_positive_rate(self) -> float:
        """Share of benign flows we wrongly flagged."""
        return _ratio(self.false_positives, self.false_positives + self.true_negatives)

    @property
    def false_negative_rate(self) -> float:
        """Share of attacks we missed."""
        return _ratio(self.false_negatives, self.false_negatives + self.true_positives)

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return _ratio(2 * p * r, p + r) if (p + r) else 0.0

    def to_dict(self) -> dict:
        data = asdict(self)
        for name in ("total", "precision", "recall", "false_positive_rate",
                     "false_negative_rate", "f1"):
            data[name] = getattr(self, name)
        return data

    def report(self) -> str:
        lines = [
            f"Flows scored         {self.total:>10,}",
            f"True positives       {self.true_positives:>10,}",
            f"False positives      {self.false_positives:>10,}",
            f"True negatives       {self.true_negatives:>10,}",
            f"False negatives      {self.false_negatives:>10,}",
            "",
            f"Precision            {self.precision:>10.2%}",
            f"Recall               {self.recall:>10.2%}",
            f"False positive rate  {self.false_positive_rate:>10.2%}",
            f"False negative rate  {self.false_negative_rate:>10.2%}",
            f"F1                   {self.f1:>10.3f}",
        ]
        if self.per_label_recall:
            lines += ["", "Recall by attack type"]
            width = max(len(k) for k in self.per_label_recall)
            for label, value in sorted(self.per_label_recall.items()):
                lines.append(f"  {label:<{width}}  {value:>8.2%}")
        return "\n".join(lines)


def score(y_true, y_pred, labels=None) -> Score:
    """Compare boolean predictions with boolean ground truth.

    ``labels`` (optional) holds the attack name for each row, used to show
    which attack types the detector catches or misses.
    """
    y_true = np.asarray(y_true, dtype=bool)
    y_pred = np.asarray(y_pred, dtype=bool)
    if y_true.shape != y_pred.shape:
        raise ValueError(f"shape mismatch: {y_true.shape} vs {y_pred.shape}")

    result = Score(
        true_positives=int(np.sum(y_true & y_pred)),
        false_positives=int(np.sum(~y_true & y_pred)),
        true_negatives=int(np.sum(~y_true & ~y_pred)),
        false_negatives=int(np.sum(y_true & ~y_pred)),
    )

    if labels is not None:
        frame = pd.DataFrame({"label": np.asarray(labels), "truth": y_true, "pred": y_pred})
        attacks = frame[frame["truth"]]
        result.per_label_recall = {
            str(label): float(group["pred"].mean())
            for label, group in attacks.groupby("label")
        }
    return result
