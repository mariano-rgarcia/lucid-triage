from .base import Detector
from .baselines import AlwaysAttack, AlwaysBenign, ThresholdRule

DETECTORS: dict[str, type[Detector]] = {
    "always-benign": AlwaysBenign,
    "always-attack": AlwaysAttack,
    "threshold": ThresholdRule,
}

__all__ = ["Detector", "DETECTORS", "AlwaysAttack", "AlwaysBenign", "ThresholdRule"]
