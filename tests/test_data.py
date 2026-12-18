from pathlib import Path

import numpy as np

from lucid_triage.data import feature_columns, load_csvs, normalize_column, normalize_label

FIXTURE = Path(__file__).parent / "fixtures" / "sample_flows.csv"


def test_normalize_column():
    assert normalize_column(" Flow Bytes/s") == "flow_bytes_s"
    assert normalize_column("Total Fwd Packets") == "total_fwd_packets"


def test_normalize_label_fixes_broken_dash():
    assert normalize_label(" Web Attack \ufffd Brute Force ") == "Web Attack - Brute Force"


def test_load_csvs_shape_and_labels():
    df = load_csvs([FIXTURE])
    assert len(df) == 8
    assert df["is_attack"].sum() == 4
    assert "Web Attack - Brute Force" in set(df["label"])
    # duplicated header column collapsed into one
    assert list(df.columns).count("fwd_header_length") == 1


def test_load_csvs_cleans_inf_and_nan():
    df = load_csvs([FIXTURE])
    values = df[feature_columns(df)].to_numpy(dtype=float)
    assert np.isfinite(values).all()


def test_sampling_is_repeatable():
    a = load_csvs([FIXTURE], sample=5, seed=1)
    b = load_csvs([FIXTURE], sample=5, seed=1)
    assert len(a) == 5
    assert a.equals(b)
