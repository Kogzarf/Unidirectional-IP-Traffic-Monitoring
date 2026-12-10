"""Tests for the leakage-safe UniShield flow dataset v2 builder.

The tests cover the label contract, schema safety, canonical cleaning,
deduplication, capture-group splitting, train-only imputation, balanced-test
construction, and a small end-to-end build of every required output.
"""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import numpy as np
import polars as pl
import pytest
import yaml

from src.datasets import build_v2 as builder
from src.datasets.schema_v2 import (
    CUSTOM_CLASSES,
    EXCLUDED_SOURCE_FEATURES,
    FEATURE_NAMES,
    FEATURE_SPECS,
    METADATA_COLUMNS,
    RAW_ALIASES_2017,
    assert_schema_safe,
    map_label,
    schema_document,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]

POLARS_DTYPE = {
    "int8": pl.Int8,
    "int32": pl.Int32,
    "int64": pl.Int64,
    "float64": pl.Float64,
}

STAGING_SCHEMA: dict[str, pl.DataType] = {
    "source_dataset": pl.String,
    "capture_group": pl.String,
    "source_file": pl.String,
    "label_raw": pl.String,
    "label_family": pl.String,
    "label_model_candidate": pl.String,
    "label_model": pl.String,
    "feature_hash": pl.UInt64,
    "label_raw_hash": pl.UInt64,
    "exclusion_reason": pl.String,
    "is_clean": pl.Boolean,
}
STAGING_SCHEMA.update({spec.name: POLARS_DTYPE[spec.dtype] for spec in FEATURE_SPECS})


# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def _base_features() -> dict[str, object]:
    values: dict[str, object] = {}
    for spec in FEATURE_SPECS:
        if spec.dtype == "int8":
            values[spec.name] = 0
        elif spec.dtype == "int32":
            values[spec.name] = 1
        elif spec.dtype == "int64":
            values[spec.name] = 2
        else:
            values[spec.name] = 1.0
    values.update(
        {
            "protocol_is_tcp": 1,
            "protocol_is_udp": 0,
            "protocol_is_other": 0,
            "packet_count": 2,
            "byte_count": 300,
            "s2d_packet_count": 1,
            "s2d_byte_count": 100,
            "d2s_packet_count": 1,
            "d2s_byte_count": 200,
            "outbound_ratio": 100.0 / 201.0,
            "packets_per_second": 2.0,
            "bytes_per_second": 300.0,
            "min_packet_size": 64,
            "max_packet_size": 200,
            "mean_packet_size": 150.0,
            "std_packet_size": 25.0,
            "iat_mean_seconds": 0.25,
            "iat_std_seconds": 0.001,
            "iat_min_seconds": 0.0,
            "iat_max_seconds": 0.5,
            "iat_range_seconds": 0.5,
            "iat_cv": 0.004,
            "syn_count": 1,
            "ack_count": 2,
            "rst_count": 0,
            "fin_count": 1,
            "syn_ack_ratio": 1.0,
            "active_mean_seconds": 0.1,
            "active_std_seconds": 0.01,
            "active_max_seconds": 0.2,
            "active_min_seconds": 0.0,
            "idle_mean_seconds": 0.1,
            "idle_std_seconds": 0.01,
            "idle_max_seconds": 0.2,
            "idle_min_seconds": 0.0,
        }
    )
    return values


def _row(**overrides: object) -> dict[str, object]:
    features = _base_features()
    features.update(overrides.pop("features", {}))
    record: dict[str, object] = {
        "source_dataset": "cicids2017",
        "capture_group": "g1",
        "source_file": "g1.parquet",
        "label_raw": "Benign",
        "label_family": "BENIGN",
        "label_model_candidate": "BENIGN",
        "label_model": "BENIGN",
        "feature_hash": 1,
        "label_raw_hash": 1,
        "exclusion_reason": None,
        "is_clean": True,
    }
    record.update(overrides)
    if "label_raw" in overrides:
        family, reason = map_label(overrides["label_raw"])
        if "label_family" not in overrides:
            record["label_family"] = family
        if "label_model_candidate" not in overrides:
            record["label_model_candidate"] = family if reason is None else None
        if "label_model" not in overrides:
            record["label_model"] = record["label_model_candidate"]
    record.update(features)
    return record


def _staging_frame(rows: list[dict[str, object]]) -> pl.DataFrame:
    return pl.DataFrame(rows, schema=STAGING_SCHEMA, strict=False)


def _make_config(tmp_path: Path, *, groups: int = 3, **overrides: object) -> builder.BuildConfig:
    source_dir = tmp_path / "src"
    source_dir.mkdir(parents=True, exist_ok=True)
    files = []
    for index in range(1, groups + 1):
        name = f"g{index}.parquet"
        (source_dir / name).write_bytes(b"placeholder")
        files.append({"file": name, "capture_group": f"g{index}"})
    raw = {
        "dataset": {
            "name": "test_flows",
            "version": "2.0.0",
            "seed": 7,
            "output_dir": str(tmp_path / "out"),
            "staging_dir": str(tmp_path / "stage"),
            "overwrite": True,
        },
        "sources": {
            "cicids2017": {
                "root": str(source_dir),
                "format": "parquet",
                "label_column": "Label",
                "files": files,
            }
        },
        "classes": {
            "target_classes": ["BENIGN", "DDOS", "WEB_ATTACK", "PORT_SCAN"],
            "min_rows": 2,
            "min_capture_groups": 2,
            "custom_classes": list(CUSTOM_CLASSES),
        },
        "split": {
            "policy": "group_optimised",
            "seed": 7,
            "search_iterations": 300,
            "target_fractions": {"train": 0.70, "validation": 0.15, "test": 0.15},
            "min_train_rows_per_class": 1,
            "min_test_rows_per_class": 1,
            "max_test_fraction": 0.5,
        },
        "test_balanced": {"strategy": "undersample_to_min_class", "seed": 7},
        "dedupe": {"feature_hash_seed": 7, "label_hash_seed": 8},
        "imputation": {"strategy": "train_median", "fallback_value": 0.0},
        "manifest": {"compute_source_sha256": False, "compute_output_sha256": False},
        "report": {"regeneration_command": "python scripts/build_ml_dataset_v2.py --config config/dataset_v2.yaml"},
    }
    path = tmp_path / "dataset_v2.yaml"
    path.write_text(yaml.safe_dump(raw, sort_keys=False), encoding="utf-8")
    config = builder.load_config(path)
    return replace(config, **overrides)


def _write_staging(
    tmp_path: Path, frames: list[tuple[str, pl.DataFrame]]
) -> list[tuple[builder.SourceSpec, Path]]:
    staging: list[tuple[builder.SourceSpec, Path]] = []
    for group, frame in frames:
        path = tmp_path / f"{group}.parquet"
        frame.write_parquet(path)
        staging.append(
            (
                builder.SourceSpec(
                    source_dataset="cicids2017",
                    source_format="parquet",
                    root=tmp_path,
                    file=path.name,
                    capture_group=group,
                    label_column="Label",
                ),
                path,
            )
        )
    return staging


def _source_row(
    label: str,
    duration_us: float,
    *,
    protocol: float = 6.0,
    fwd_bytes: float = 100.0,
    bwd_bytes: float = 200.0,
) -> dict[str, object]:
    row = {
        "Protocol": protocol,
        "Flow Duration": duration_us,
        "Total Fwd Packets": 2.0,
        "Total Backward Packets": 2.0,
        "Fwd Packets Length Total": fwd_bytes,
        "Bwd Packets Length Total": bwd_bytes,
        "Packet Length Min": 10.0,
        "Packet Length Max": 200.0,
        "Packet Length Mean": 75.0,
        "Packet Length Std": 25.0,
        "Flow IAT Mean": duration_us / 4.0,
        "Flow IAT Std": 1000.0,
        "Flow IAT Max": duration_us / 2.0,
        "Flow IAT Min": 0.0,
        "SYN Flag Count": 1.0,
        "ACK Flag Count": 2.0,
        "RST Flag Count": 0.0,
        "FIN Flag Count": 1.0,
        "Active Mean": 100000.0,
        "Active Std": 1000.0,
        "Active Max": 200000.0,
        "Active Min": 0.0,
        "Idle Mean": 100000.0,
        "Idle Std": 1000.0,
        "Idle Max": 200000.0,
        "Idle Min": 0.0,
        "Label": label,
    }
    return row


def _write_source(path: Path, rows: list[dict[str, object]]) -> None:
    pl.DataFrame(rows).write_parquet(path)


# ---------------------------------------------------------------------------
# Label contract and schema safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "family"),
    [
        ("Benign", "BENIGN"),
        ("DDoS", "DDOS"),
        ("DDoS attacks-LOIC-HTTP", "DDOS"),
        ("DDoS attack-LOIC-UDP", "DDOS"),
        ("DDoS attack-HOIC", "DDOS"),
        ("DoS Hulk", "DOS_OR_DDOS"),
        ("DoS GoldenEye", "DOS_OR_DDOS"),
        ("DoS slowloris", "DOS_OR_DDOS"),
        ("DoS Slowhttptest", "DOS_OR_DDOS"),
        ("FTP-Patator", "BRUTE_FORCE"),
        ("SSH-Patator", "BRUTE_FORCE"),
        ("FTP-BruteForce", "BRUTE_FORCE"),
        ("SSH-Bruteforce", "BRUTE_FORCE"),
        ("Web Attack \ufffd Brute Force", "WEB_ATTACK"),
        ("Brute Force -Web", "WEB_ATTACK"),
        ("Brute Force -XSS", "WEB_ATTACK"),
        ("Web Attack \ufffd XSS", "WEB_ATTACK"),
        ("SQL Injection", "WEB_ATTACK"),
        ("Bot", "BOTNET"),
        ("Infiltration", "INFILTRATION"),
        ("Infilteration", "INFILTRATION"),
        ("Heartbleed", "HEARTBLEED"),
        ("PortScan", "PORT_SCAN"),
    ],
)
def test_label_mapping_is_explicit(raw: str, family: str) -> None:
    assert map_label(raw) == (family, None)


def test_label_mapping_never_invents_custom_classes() -> None:
    assert map_label("Bot") == ("BOTNET", None)
    assert map_label("DNS") == ("UNKNOWN", "UNMAPPED_LABEL")
    assert map_label("C2 Beacon") == ("UNKNOWN", "UNMAPPED_LABEL")
    assert map_label("DGA") == ("UNKNOWN", "UNMAPPED_LABEL")
    assert map_label("Exfiltration") == ("UNKNOWN", "UNMAPPED_LABEL")


@pytest.mark.parametrize("raw", [None, "", "   ", "\t"])
def test_blank_labels_are_rejected(raw: object) -> None:
    assert map_label(raw) == (None, "BLANK_LABEL")


def test_repeated_csv_header_is_rejected() -> None:
    assert map_label("Label") == (None, "MALFORMED_REPEATED_HEADER")
    assert map_label(" label ") == (None, "MALFORMED_REPEATED_HEADER")


def test_schema_is_safe_and_documented() -> None:
    assert len(FEATURE_NAMES) == 36
    assert len(set(FEATURE_NAMES)) == len(FEATURE_NAMES)
    assert_schema_safe()
    assert not set(FEATURE_NAMES) & set(METADATA_COLUMNS)

    document = schema_document()
    assert document["model_feature_count"] == len(FEATURE_NAMES)
    assert len(document["model_features"]) == len(FEATURE_NAMES)
    for entry in document["model_features"]:
        assert entry["unit"]
        assert entry["missing_value_policy"]
        assert entry["live_unishield"]["status"]
        assert set(entry["source_mapping"]) == {"cicids2017", "cse_cic_ids2018", "derivation"}
    assert "Src IP" in EXCLUDED_SOURCE_FEATURES
    assert "Dst IP" in EXCLUDED_SOURCE_FEATURES
    assert "Flow ID" in EXCLUDED_SOURCE_FEATURES
    assert "Timestamp" in EXCLUDED_SOURCE_FEATURES

    inactive = {
        entry["name"]
        for entry in document["model_features"]
        if not entry["live_unishield"]["available"]
    }
    assert inactive == {
        "active_mean_seconds",
        "active_std_seconds",
        "active_max_seconds",
        "active_min_seconds",
        "idle_mean_seconds",
        "idle_std_seconds",
        "idle_max_seconds",
        "idle_min_seconds",
    }


# ---------------------------------------------------------------------------
# Canonical cleaning
# ---------------------------------------------------------------------------


def test_canonical_cleaning_maps_labels_and_rejects_bad_rows(tmp_path: Path) -> None:
    rows = [
        _source_row("Benign", 1_000_000.0),
        _source_row("Web Attack \ufffd XSS", 2_000_000.0),
        _source_row("Infilteration", 3_000_000.0),
        _source_row("Bot", 4_000_000.0),
        _source_row("DDoS", 5_000_000.0),
        _source_row("DoS Hulk", 6_000_000.0),
        _source_row("FTP-Patator", 7_000_000.0),
        _source_row("Benign", 8_000_000.0, protocol=17.0),
        _source_row("Benign", -1.0),
        _source_row("Benign", float("inf")),
        _source_row("Benign", 9_000_000.0, fwd_bytes=float("nan")),
        _source_row("Label", 10_000_000.0),
        _source_row("", 11_000_000.0),
        _source_row("Mystery Attack", 12_000_000.0),
    ]
    source = tmp_path / "cleaning.parquet"
    _write_source(source, rows)
    spec = builder.SourceSpec(
        source_dataset="cicids2017",
        source_format="parquet",
        root=tmp_path,
        file=source.name,
        capture_group="cleaning_group",
        label_column="Label",
    )

    frame = builder.build_canonical_frame(
        spec, feature_hash_seed=7, label_hash_seed=8
    ).collect()

    assert frame.height == len(rows)
    reasons = frame["exclusion_reason"].value_counts().to_dicts()
    reason_counts = {row["exclusion_reason"]: row["count"] for row in reasons}
    assert reason_counts["CLEANING_NEGATIVE_CORE_FEATURE"] == 1
    assert reason_counts["CLEANING_NONFINITE_CORE_FEATURE"] == 2
    assert reason_counts["MALFORMED_REPEATED_HEADER"] == 1
    assert reason_counts["BLANK_LABEL"] == 1
    assert reason_counts["UNMAPPED_LABEL"] == 1

    clean = frame.filter(pl.col("is_clean"))
    assert clean.height == 8
    families = dict(
        zip(clean["label_raw"].to_list(), clean["label_family"].to_list())
    )
    assert families["Web Attack \ufffd XSS"] == "WEB_ATTACK"
    assert families["Infilteration"] == "INFILTRATION"
    assert families["Bot"] == "BOTNET"
    assert families["DDoS"] == "DDOS"
    assert families["DoS Hulk"] == "DOS_OR_DDOS"
    assert families["FTP-Patator"] == "BRUTE_FORCE"

    benign = clean.filter(pl.col("label_raw") == "Benign").row(0, named=True)
    assert benign["flow_duration_seconds"] == pytest.approx(1.0)
    assert benign["packet_count"] == 4
    assert benign["byte_count"] == 300
    assert benign["outbound_ratio"] == pytest.approx(100.0 / 201.0)
    assert benign["packets_per_second"] == pytest.approx(4.0)
    assert benign["bytes_per_second"] == pytest.approx(300.0)
    assert benign["mean_packet_size"] == pytest.approx(75.0)
    assert benign["iat_mean_seconds"] == pytest.approx(0.25)
    assert benign["iat_cv"] == pytest.approx(0.004)
    assert benign["syn_ack_ratio"] == pytest.approx(1.0)
    assert benign["protocol_is_tcp"] == 1
    assert benign["protocol_is_udp"] == 0

    udp = clean.filter(pl.col("protocol_is_udp") == 1)
    assert udp.height == 1
    assert udp["protocol_is_tcp"].item() == 0
    assert udp["protocol_is_other"].item() == 0

    excluded = frame.filter(~pl.col("is_clean"))
    assert excluded["feature_hash"].null_count() == 0
    assert set(excluded["exclusion_reason"].to_list()) == {
        "CLEANING_NEGATIVE_CORE_FEATURE",
        "CLEANING_NONFINITE_CORE_FEATURE",
        "MALFORMED_REPEATED_HEADER",
        "BLANK_LABEL",
        "UNMAPPED_LABEL",
    }


# ---------------------------------------------------------------------------
# Deduplication and class thresholds
# ---------------------------------------------------------------------------


def test_dedupe_keeps_one_copy_and_excludes_label_conflicts(tmp_path: Path) -> None:
    frame_a = _staging_frame(
        [
            _row(feature_hash=100, label_raw_hash=1, capture_group="g1", label_raw="Benign"),
            _row(feature_hash=100, label_raw_hash=1, capture_group="g1", label_raw="Benign"),
            _row(feature_hash=100, label_raw_hash=2, capture_group="g1", label_raw="DDoS"),
            _row(feature_hash=100, label_raw_hash=2, capture_group="g1", label_raw="DDoS"),
        ]
    )
    frame_b = _staging_frame(
        [
            _row(feature_hash=200, label_raw_hash=1, capture_group="g2", label_raw="Benign"),
            _row(feature_hash=200, label_raw_hash=1, capture_group="g2", label_raw="Benign"),
            _row(feature_hash=400, label_raw_hash=1, capture_group="g2", label_raw="Benign"),
            _row(
                feature_hash=300,
                label_raw_hash=1,
                capture_group="g2",
                is_clean=False,
                exclusion_reason="MALFORMED_REPEATED_HEADER",
            ),
        ]
    )
    staging = _write_staging(tmp_path, [("g1", frame_a), ("g2", frame_b)])
    config = _make_config(tmp_path)

    result = builder.dedupe_staging(staging, config)

    assert result.total_rows == 8
    assert result.eligible_rows == 7
    assert result.kept_rows == 2
    assert result.duplicate_rows == 1
    assert result.conflict_rows == 4
    assert result.unique_kept_feature_hashes == 2
    assert result.conflict_hashes.tolist() == [100]
    assert result.keep_mask.tolist() == [
        False, False, False, False, True, False, True, False
    ]
    assert result.conflict_mask.tolist() == [
        True, True, True, True, False, False, False, False
    ]
    assert result.per_file["g1"] == {
        "source_file": "g1.parquet",
        "raw_rows": 4,
        "clean_rows": 4,
        "kept_rows": 0,
        "conflict_rows": 4,
        "duplicate_rows": 0,
    }
    assert result.per_file["g2"]["kept_rows"] == 2
    assert result.per_file["g2"]["duplicate_rows"] == 1
    assert result.per_file["g2"]["conflict_rows"] == 0


def test_class_thresholds_require_rows_and_capture_groups(tmp_path: Path) -> None:
    staging = _write_staging(
        tmp_path,
        [
            (
                "g1",
                _staging_frame(
                    [
                        _row(feature_hash=100, capture_group="g1", label_family="BENIGN"),
                        _row(feature_hash=102, capture_group="g1", label_family="DDOS"),
                        _row(feature_hash=104, capture_group="g1", label_family="PORT_SCAN"),
                    ]
                ),
            ),
            (
                "g2",
                _staging_frame(
                    [
                        _row(feature_hash=101, capture_group="g2", label_family="BENIGN"),
                        _row(feature_hash=103, capture_group="g2", label_family="DDOS"),
                    ]
                ),
            ),
        ],
    )
    config = _make_config(tmp_path, min_rows=1, min_capture_groups=2)
    dedupe = builder.dedupe_staging(staging, config)

    summary, group_class, group_totals = builder.summarize_classes(
        staging, dedupe, config
    )
    by_family = {row["label_family"]: row for row in summary}

    assert by_family["BENIGN"]["included"] is True
    assert by_family["BENIGN"]["rows_after_dedupe"] == 2
    assert by_family["BENIGN"]["capture_groups"] == 2
    assert by_family["DDOS"]["included"] is True
    assert by_family["PORT_SCAN"]["included"] is False
    assert by_family["PORT_SCAN"]["exclusion_reason"] == "CLASS_NOT_INCLUDED_INSUFFICIENT_CAPTURE_GROUPS"
    assert group_class["g1"]["BENIGN"] == 1
    assert group_totals["g1"] == 3
    assert group_totals["g2"] == 2


# ---------------------------------------------------------------------------
# Capture-group split assignment
# ---------------------------------------------------------------------------


def test_split_assignment_is_deterministic_and_covers_every_class(tmp_path: Path) -> None:
    config = _make_config(
        tmp_path,
        min_rows=1,
        min_capture_groups=2,
        split_search_iterations=300,
        min_train_rows_per_class=1,
        min_test_rows_per_class=1,
    )
    from collections import Counter

    group_class = {
        "g1": Counter({"BENIGN": 100, "DDOS": 10}),
        "g2": Counter({"BENIGN": 90, "DDOS": 20}),
        "g3": Counter({"BENIGN": 80, "DDOS": 30}),
    }
    group_totals = Counter({"g1": 110, "g2": 110, "g3": 110})

    first, details = builder.choose_split_assignment(
        group_class, group_totals, ["BENIGN", "DDOS"], config
    )
    second, _ = builder.choose_split_assignment(
        group_class, group_totals, ["BENIGN", "DDOS"], config
    )

    assert first == second
    assert set(first.values()) == {0, 1, 2}
    for cls in ("BENIGN", "DDOS"):
        assert all(details["split_class_counts"][cls][split] > 0 for split in builder.SPLIT_NAMES)
    assert details["split_totals"]["train"] > 0
    assert details["split_totals"]["validation"] > 0
    assert details["split_totals"]["test"] > 0


def test_split_assignment_rejects_a_class_without_enough_groups(tmp_path: Path) -> None:
    from collections import Counter

    config = _make_config(tmp_path, min_rows=1, min_capture_groups=3)
    group_class = {
        "g1": Counter({"BENIGN": 100, "DDOS": 10}),
        "g2": Counter({"BENIGN": 100, "DDOS": 10}),
        "g3": Counter({"BENIGN": 100}),
    }
    group_totals = Counter({"g1": 110, "g2": 110, "g3": 100})
    with pytest.raises(ValueError, match="capture-group coverage"):
        builder.choose_split_assignment(
            group_class, group_totals, ["BENIGN", "DDOS"], config
        )


# ---------------------------------------------------------------------------
# Split staging and excluded audit
# ---------------------------------------------------------------------------


def test_write_split_staging_keeps_splits_disjoint_and_audits_exclusions(
    tmp_path: Path,
) -> None:
    g1 = _staging_frame(
        [
            _row(feature_hash=100, label_raw_hash=1, capture_group="g1", label_raw="Benign"),
            _row(feature_hash=101, label_raw_hash=2, capture_group="g1", label_raw="DDoS"),
            _row(feature_hash=102, label_raw_hash=3, capture_group="g1", label_raw="PortScan", label_family="PORT_SCAN", label_model_candidate="PORT_SCAN", label_model="PORT_SCAN"),
            _row(feature_hash=200, label_raw_hash=4, capture_group="g1", label_raw="Benign"),
            _row(feature_hash=200, label_raw_hash=5, capture_group="g1", label_raw="DDoS", label_family="DDOS", label_model_candidate="DDOS", label_model="DDOS"),
        ]
    )
    g2 = _staging_frame(
        [
            _row(feature_hash=110, label_raw_hash=1, capture_group="g2", label_raw="Benign"),
            _row(feature_hash=111, label_raw_hash=2, capture_group="g2", label_raw="DDoS"),
            _row(
                feature_hash=112,
                label_raw_hash=6,
                capture_group="g2",
                label_raw="Mystery",
                label_family="UNKNOWN",
                label_model_candidate=None,
                label_model=None,
                is_clean=False,
                exclusion_reason="UNMAPPED_LABEL",
            ),
        ]
    )
    g3 = _staging_frame(
        [
            _row(feature_hash=120, label_raw_hash=1, capture_group="g3", label_raw="Benign"),
            _row(feature_hash=121, label_raw_hash=2, capture_group="g3", label_raw="DDoS"),
            _row(feature_hash=120, label_raw_hash=1, capture_group="g3", label_raw="Benign"),
        ]
    )
    staging = _write_staging(tmp_path, [("g1", g1), ("g2", g2), ("g3", g3)])
    config = _make_config(tmp_path, min_rows=1, min_capture_groups=3)
    dedupe = builder.dedupe_staging(staging, config)
    summary, _, _ = builder.summarize_classes(staging, dedupe, config)
    mapping = {"g1": 0, "g2": 1, "g3": 2}

    result = builder.write_split_staging(staging, dedupe, summary, mapping, config)

    out = Path(result["split_paths"]["train"]).parent
    train = pl.read_parquet(result["split_paths"]["train"])
    validation = pl.read_parquet(result["split_paths"]["validation"])
    test = pl.read_parquet(result["split_paths"]["test_natural"])
    excluded = pl.read_parquet(result["excluded_path"])

    assert train.height == 2
    assert validation.height == 2
    assert test.height == 2
    assert set(train["label_model"].to_list()) == {"BENIGN", "DDOS"}
    assert set(validation["label_model"].to_list()) == {"BENIGN", "DDOS"}
    assert set(test["label_model"].to_list()) == {"BENIGN", "DDOS"}
    assert {tuple(sorted(set(frame["capture_group"].to_list()))) for frame in (train, validation, test)} == {("g1",), ("g2",), ("g3",)}
    assert excluded.height == 4
    assert set(excluded["exclusion_reason"].to_list()) == {
        "FEATURE_HASH_LABEL_CONFLICT",
        "CLASS_NOT_INCLUDED_INSUFFICIENT_CAPTURE_GROUPS",
        "UNMAPPED_LABEL",
    }
    assert excluded.filter(pl.col("exclusion_reason") == "FEATURE_HASH_LABEL_CONFLICT").height == 2
    assert excluded.filter(pl.col("label_family") == "PORT_SCAN").height == 1
    assert excluded.filter(pl.col("exclusion_reason") == "UNMAPPED_LABEL").height == 1
    assert excluded["label_model"].null_count() == excluded.height

    assert result["row_audit"]["g1"]["model_rows"] == 2
    assert result["row_audit"]["g1"]["class_excluded_rows"] == 1
    assert result["row_audit"]["g1"]["label_conflict_rows"] == 2
    assert result["row_audit"]["g3"]["duplicate_feature_rows"] == 1
    assert (out / "row_audit.json").exists()
    assert (out / "split_assignment.json").exists()


# ---------------------------------------------------------------------------
# Train-only imputation and balanced test construction
# ---------------------------------------------------------------------------


def test_imputation_uses_training_median_only(tmp_path: Path) -> None:
    train = _staging_frame(
        [
            _row(feature_hash=1, label_model="BENIGN", features={"iat_mean_seconds": 1.0}),
            _row(feature_hash=2, label_model="BENIGN", features={"iat_mean_seconds": None}),
            _row(feature_hash=3, label_model="DDOS", features={"iat_mean_seconds": 3.0}),
        ]
    )
    validation = _staging_frame(
        [
            _row(feature_hash=4, label_model="BENIGN", features={"iat_mean_seconds": 100.0}),
            _row(feature_hash=5, label_model="DDOS", features={"iat_mean_seconds": None}),
        ]
    )
    train_path = tmp_path / "train_staging.parquet"
    validation_path = tmp_path / "validation_staging.parquet"
    train.write_parquet(train_path)
    validation.write_parquet(validation_path)
    config = _make_config(tmp_path)

    medians, pre_nulls = builder.compute_imputation_values(train_path, config)
    assert medians["iat_mean_seconds"] == pytest.approx(2.0)
    assert pre_nulls["iat_mean_seconds"] == 1

    output = tmp_path / "validation.parquet"
    builder.write_final_split(validation_path, output, "validation", medians)
    frame = pl.read_parquet(output)
    assert frame["iat_mean_seconds"].null_count() == 0
    assert sorted(frame["iat_mean_seconds"].to_list()) == [2.0, 100.0]
    assert set(frame.columns) == set(builder.MODEL_COLUMNS)


def test_balanced_test_undersamples_only_the_natural_test(tmp_path: Path) -> None:
    rows: list[dict[str, object]] = []
    row_id = 0
    for label, count in (("BENIGN", 5), ("DDOS", 2), ("WEB_ATTACK", 3)):
        for _ in range(count):
            rows.append(
                _row(
                    feature_hash=1000 + row_id,
                    label_model=label,
                    label_family=label,
                    row_id=row_id,
                )
            )
            row_id += 1
    natural = pl.DataFrame(rows)
    natural_path = tmp_path / "test_natural.parquet"
    natural.write_parquet(natural_path)
    before = hashlib.sha256(natural_path.read_bytes()).hexdigest()
    config = _make_config(tmp_path)

    info = builder.make_balanced_test(natural_path, tmp_path / "test_balanced.parquet", config)

    after = hashlib.sha256(natural_path.read_bytes()).hexdigest()
    balanced = pl.read_parquet(tmp_path / "test_balanced.parquet")
    assert before == after
    assert info["rows_per_class"] == 2
    assert info["total_rows"] == 6
    assert balanced.group_by("label_model").len().sort("label_model")["len"].to_list() == [2, 2, 2]
    assert set(balanced["row_id"].to_list()).issubset(set(natural["row_id"].to_list()))
    assert balanced["row_id"].n_unique() == balanced.height


# ---------------------------------------------------------------------------
# End-to-end mini build
# ---------------------------------------------------------------------------


def test_end_to_end_build_writes_every_required_output(tmp_path: Path) -> None:
    config = _make_config(
        tmp_path,
        groups=6,
        min_rows=3,
        min_capture_groups=3,
        split_search_iterations=500,
    )
    source_dir = tmp_path / "src"
    duration = 1_000_000.0

    for index in range(1, 6):
        rows = []
        for label in ("Benign", "DDoS", "Web Attack \ufffd XSS"):
            duration += 10_000.0
            rows.append(_source_row(label, duration))
        if index == 1:
            for _ in range(3):
                duration += 10_000.0
                rows.append(_source_row("PortScan", duration))
        _write_source(source_dir / f"g{index}.parquet", rows)

    heavy_rows = []
    for _ in range(20):
        duration += 10_000.0
        heavy_rows.append(_source_row("Benign", duration))
    _write_source(source_dir / "g6.parquet", heavy_rows)

    result = builder.build_dataset(config.path)
    assert result["acceptance_all_passed"] is True
    assert result["included_classes"] == ["BENIGN", "DDOS", "WEB_ATTACK"]

    output_dir = Path(result["output_dir"])
    for name in builder.OUTPUT_FILENAMES:
        assert (output_dir / name).exists(), name

    manifest = __import__("json").loads(
        (output_dir / "dataset_manifest_v2.json").read_text(encoding="utf-8")
    )
    assert manifest["no_model_trained"] is True
    assert manifest["synthetic_rows_created"] == 0
    assert manifest["acceptance"]["all_passed"] is True
    assert manifest["included_classes"] == ["BENIGN", "DDOS", "WEB_ATTACK"]
    assert manifest["classes"]
    assert manifest["split"]["group_assignments"]

    schema = __import__("json").loads(
        (output_dir / "feature_schema_v2.json").read_text(encoding="utf-8")
    )
    assert schema["model_feature_count"] == 36
    assert len(schema["model_features"]) == 36
    assert set(schema["feature_order"]) == set(FEATURE_NAMES)

    label_mapping = __import__("json").loads(
        (output_dir / "label_mapping_v2.json").read_text(encoding="utf-8")
    )
    custom = {
        entry["class"]: entry["status"]
        for entry in label_mapping["custom_classes_without_source"]
    }
    assert set(custom) == set(CUSTOM_CLASSES)
    assert set(custom.values()) == {"NO_GENUINE_LABELLED_SOURCE"}

    split_frames = {
        name: pl.read_parquet(output_dir / f"{name}.parquet")
        for name in ("train", "validation", "test_natural", "test_balanced")
    }
    group_sets = {
        name: set(frame["capture_group"].to_list())
        for name, frame in split_frames.items()
    }
    assert group_sets["train"].isdisjoint(group_sets["validation"])
    assert group_sets["train"].isdisjoint(group_sets["test_natural"])
    assert group_sets["validation"].isdisjoint(group_sets["test_natural"])
    assert group_sets["test_balanced"].issubset(group_sets["test_natural"])

    feature_dtypes = {spec.name: spec.dtype for spec in FEATURE_SPECS}
    for name, frame in split_frames.items():
        assert frame["label_model"].null_count() == 0, name
        for feature in FEATURE_NAMES:
            assert frame[feature].null_count() == 0, (name, feature)
            if feature_dtypes[feature] == "float64":
                assert np.isfinite(frame[feature].to_numpy()).all(), (name, feature)

    natural = split_frames["test_natural"]
    balanced = split_frames["test_balanced"]
    assert balanced.height <= natural.height
    assert balanced.group_by("label_model").len()["len"].n_unique() == 1

    excluded = pl.read_parquet(output_dir / "excluded_ambiguous_rows.parquet")
    assert excluded.height > 0
    assert excluded["label_model"].null_count() == excluded.height
    assert "CLASS_NOT_INCLUDED_INSUFFICIENT_CAPTURE_GROUPS" in excluded["exclusion_reason"].to_list()

    row_audit = pl.read_csv(output_dir / "row_count_audit.csv")
    assert row_audit.height == 6
    assert row_audit["raw_rows"].sum() == 38
    assert row_audit["model_rows"].sum() == natural.height + split_frames["train"].height + split_frames["validation"].height

    class_distribution = pl.read_csv(output_dir / "class_distribution.csv")
    assert set(class_distribution["split"].unique().to_list()) == {
        "train", "validation", "test_natural", "test_balanced"
    }
    missingness = pl.read_csv(output_dir / "missingness_report.csv")
    assert set(missingness["scope"].unique().to_list()) == {
        "source_file_clean_rows", "model_split"
    }
    assert (output_dir / "dataset_report.md").read_text(encoding="utf-8").startswith(
        "# UniShield ML Flow Dataset v2"
    )
    assert (output_dir / "leakage_audit.md").read_text(encoding="utf-8").startswith(
        "# Leakage Audit"
    )
