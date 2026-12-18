"""Trivial detectors that set the floor any real detector must beat."""

from __future__ import annotations

import pandas as pd

from .base import Detector


class AlwaysBenign(Detector):
    """Flags nothing. Every attack becomes a false negative."""

    name = "always-benign"

    def predict(self, flows: pd.DataFrame) -> pd.Series:
        return pd.Series(False, index=flows.index)


class AlwaysAttack(Detector):
    """Flags everything. Every benign flow becomes a false positive."""

    name = "always-attack"

    def predict(self, flows: pd.DataFrame) -> pd.Series:
        return pd.Series(True, index=flows.index)


class ThresholdRule(Detector):
    """One hand-written rule: very short flows with few packets look like
    scanning. Crude on purpose; it shows how a single rule trades false
    positives against false negatives."""

    name = "threshold"

    def __init__(self, max_duration_us: float = 100.0, max_packets: int = 2):
        self.max_duration_us = max_duration_us
        self.max_packets = max_packets

    def predict(self, flows: pd.DataFrame) -> pd.Series:
        packets = flows.get("total_fwd_packets", 0) + flows.get("total_backward_packets", 0)
        return (flows["flow_duration"] <= self.max_duration_us) & (packets <= self.max_packets)
