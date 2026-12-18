"""Load labeled network-flow datasets into a common shape.

Every loader returns a DataFrame with numeric feature columns plus two
label columns:

* ``label``      - the original attack name ("BENIGN", "PortScan", ...)
* ``is_attack``  - boolean ground truth used for scoring
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

import numpy as np
import pandas as pd

BENIGN_LABEL = "BENIGN"
LABEL_COLUMNS = ("label", "is_attack")


def normalize_column(name: str) -> str:
    """Turn ' Flow Bytes/s' into 'flow_bytes_s'."""
    name = name.strip().lower()
    name = re.sub(r"[^a-z0-9]+", "_", name)
    return name.strip("_")


def normalize_label(label: str) -> str:
    """Clean up label text. CIC-IDS2017 has stray whitespace and an en dash
    in the web attack labels that shows up as mojibake depending on how the
    file is decoded (e.g. 'Web Attack \x96 Brute Force'). Any run of
    non-ASCII characters becomes a plain hyphen."""
    label = str(label).strip()
    label = re.sub(r"[^\x00-\x7f]+", "-", label)
    label = re.sub(r"\s+", " ", label)
    return label


def prepare_frame(df: pd.DataFrame) -> pd.DataFrame:
    """Normalize column names, labels and bad numeric values."""
    df = df.rename(columns=normalize_column)
    if "label" not in df.columns:
        raise ValueError("dataset has no 'Label' column")

    # Some CIC-IDS2017 files repeat the header row mid-file; drop those rows.
    df = df[df["label"].astype(str).str.strip().str.lower() != "label"].copy()

    df["label"] = df["label"].map(normalize_label)
    df["is_attack"] = df["label"].str.upper() != BENIGN_LABEL

    feature_cols = [c for c in df.columns if c not in LABEL_COLUMNS]
    df[feature_cols] = df[feature_cols].apply(pd.to_numeric, errors="coerce")
    # 'Flow Bytes/s' and 'Flow Packets/s' contain inf when duration is 0.
    df[feature_cols] = df[feature_cols].replace([np.inf, -np.inf], np.nan).fillna(0)

    # Duplicate column names exist in the raw data (fwd_header_length twice).
    df = df.loc[:, ~df.columns.duplicated()]
    return df.reset_index(drop=True)


def load_csvs(paths: Iterable[str | Path], sample: int | None = None,
              seed: int = 42) -> pd.DataFrame:
    """Load one or more flow CSV files (CIC-IDS2017 'MachineLearningCVE' format).

    ``sample`` keeps a random subset of rows, which is handy because the
    full dataset is roughly 2.8 million flows.
    """
    frames = []
    for path in paths:
        frames.append(pd.read_csv(path, low_memory=False, encoding="latin-1"))
    if not frames:
        raise ValueError("no CSV files given")
    df = prepare_frame(pd.concat(frames, ignore_index=True))
    if sample is not None and sample < len(df):
        df = df.sample(n=sample, random_state=seed).reset_index(drop=True)
    return df


def find_csvs(directory: str | Path) -> list[Path]:
    """All CSV files directly inside ``directory``, sorted for repeatability."""
    paths = sorted(Path(directory).glob("*.csv"))
    if not paths:
        raise FileNotFoundError(f"no .csv files found in {directory}")
    return paths


def feature_columns(df: pd.DataFrame) -> list[str]:
    return [c for c in df.columns if c not in LABEL_COLUMNS]
