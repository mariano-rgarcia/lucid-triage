from __future__ import annotations

from abc import ABC, abstractmethod

import pandas as pd


class Detector(ABC):
    """Anything that looks at flows and says which ones are suspicious.

    Later steps add the rules+ML detector and the AI reviewer; they all
    share this interface so the scorer can compare them fairly.
    """

    name: str = "detector"

    def fit(self, flows: pd.DataFrame) -> "Detector":
        """Learn from labeled flows. Detectors that need no training skip this."""
        return self

    @abstractmethod
    def predict(self, flows: pd.DataFrame) -> pd.Series:
        """Return a boolean Series: True means 'flag as suspicious'."""
