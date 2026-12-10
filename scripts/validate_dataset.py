"""Validate dataset quality — §68 of blueprint.

Runs data quality checks before training.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
import pandas as pd


def validate_dataset(parquet_path: Path) -> dict[str, Any]:
    """Run all quality checks on a feature dataset.

    Returns a dict of check_name → passed (bool).
    """
    df = pd.read_parquet(parquet_path)
    results: dict[str, Any] = {}

    # 1. Missing values
    # Expected missing values:
    # - visibility-gated: syn_ack_ratio, outbound_ratio (unidirectional flows)
    # - timing: iat_* features (single-packet flows have no inter-arrival times)
    # - TLS: tls_version_*, tls_sni_* (no TLS in synthetic data)
    expected_missing_cols = {
        "syn_ack_ratio", "outbound_ratio", "_visibility_limited",
        "iat_mean", "iat_median", "iat_std", "iat_cv", "iat_min",
        "iat_max", "iat_range", "burstiness", "periodicity_score", "iat_count",
        "tls_version", "tls_version_is_weak", "tls_version_is_13",
        "tls_version_is_12", "tls_sni", "tls_sni_has_ip",
        "tls_sni_is_localhost", "tls_no_sni", "tls_weak_version_no_sni",
    }
    missing_per_col = df.isnull().sum()
    unexpected_missing = sum(v for k, v in missing_per_col.items() if k not in expected_missing_cols)
    total_missing = missing_per_col.sum()
    results["missing_values_total"] = int(total_missing)
    results["missing_values_unexpected"] = int(unexpected_missing)
    results["missing_values_passed"] = unexpected_missing == 0

    # 2. Class balance
    if "label" in df.columns:
        label_counts = df["label"].value_counts()
        results["class_distribution"] = label_counts.to_dict()
        min_class = label_counts.min()
        max_class = label_counts.max()
        results["class_imbalance_ratio"] = max_class / min_class if min_class > 0 else float("inf")

    # 3. Duplicate rows
    n_duplicates = df.duplicated().sum()
    results["duplicate_rows"] = int(n_duplicates)
    results["duplicates_passed"] = n_duplicates == 0

    # 4. Infinite values
    numeric_cols = df.select_dtypes(include=[np.number]).columns
    inf_count = 0
    for col in numeric_cols:
        inf_count += np.isinf(df[col]).sum()
    results["infinite_values"] = int(inf_count)
    results["infinite_passed"] = inf_count == 0

    # 5. Impossible durations
    if "duration" in df.columns:
        neg_duration = (df["duration"] < 0).sum()
        results["negative_durations"] = int(neg_duration)
        results["durations_passed"] = neg_duration == 0
    else:
        results["negative_durations"] = 0
        results["durations_passed"] = True

    # 6. Invalid IP/port values
    if "src_port" in df.columns:
        invalid_ports = ((df["src_port"] < 0) | (df["src_port"] > 65535)).sum()
        results["invalid_ports"] = int(invalid_ports)
    else:
        results["invalid_ports"] = 0

    # 7. Feature leakage check
    leakage_cols = ["filename", "file_name", "dataset_source", "label_source"]
    found_leakage = [c for c in leakage_cols if c in df.columns]
    results["feature_leakage"] = found_leakage
    results["leakage_passed"] = len(found_leakage) == 0

    # 8. Check label is present
    results["has_label"] = "label" in df.columns

    # Summary
    all_passed = all([
        results["missing_values_passed"],
        results["duplicates_passed"],
        results["infinite_passed"],
        results["durations_passed"],
        results["leakage_passed"],
        results["has_label"],
    ])
    results["overall_passed"] = all_passed

    return results


if __name__ == "__main__":
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/processed/flows.parquet")
    if not path.exists():
        print(f"Dataset not found: {path}")
        sys.exit(1)

    print(f"Validating: {path}")
    results = validate_dataset(path)

    for key, value in results.items():
        status = "PASS" if value is True or key.endswith("_passed") else "INFO"
        if key.endswith("_passed") and value is False:
            status = "FAIL"
        print(f"  [{status}] {key}: {value}")

    if results["overall_passed"]:
        print("\nAll checks passed.")
    else:
        print("\nSome checks FAILED. Review above.")
        sys.exit(1)
