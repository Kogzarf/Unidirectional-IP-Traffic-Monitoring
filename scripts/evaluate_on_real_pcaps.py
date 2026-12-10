"""Evaluate a trained classifier on the bundled real-scenario PCAPs.

The synthetic dataset is generated from the same flow/feature pipeline, but
metrics on it can still be optimistic. This script replays every labelled PCAP
in ``data/raw_pcaps`` through ``scripts.prepare_dataset.process_pcap`` and
reports accuracy on those independently generated captures.

Usage:
    python scripts/evaluate_on_real_pcaps.py
    python scripts/evaluate_on_real_pcaps.py --model models/threat_classifier_latest.joblib
"""

from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import pandas as pd

from scripts.prepare_dataset import SCENARIO_LABELS, process_pcap


def _vectorize(features: dict[str, Any], feature_names: list[str], category_maps: dict[str, dict[str, int]]) -> dict[str, float]:
    """Convert raw extracted features to the model's numeric frame.

    Mirrors ``src.ml.runtime.ShadowClassifier`` so offline and live inference
    agree on categorical sentinels and missing-value handling.
    """
    row: dict[str, float] = {}
    for name in feature_names:
        value = features.get(name)
        category_map = category_maps.get(name)
        if category_map:
            row[name] = (
                float(category_map.get(str(value), -1)) if value is not None else -1.0
            )
            continue
        if isinstance(value, bool):
            row[name] = 1.0 if value else 0.0
            continue
        try:
            numeric = float(value) if value is not None else 0.0
        except (TypeError, ValueError):
            numeric = 0.0
        if not pd.notna(numeric) or numeric in (float("inf"), float("-inf")):
            numeric = 0.0
        row[name] = numeric
    return row


def evaluate(model_path: Path, pcap_root: Path) -> dict[str, Any]:
    bundle = joblib.load(model_path)
    model = bundle["model"]
    label_encoder = bundle["label_encoder"]
    feature_names: list[str] = bundle["feature_names"]
    category_maps: dict[str, dict[str, int]] = bundle.get("categorical_encodings", {})

    rows: list[dict[str, Any]] = []
    for pcap_path in sorted(pcap_root.glob("*/*.pcap")):
        label = SCENARIO_LABELS.get(pcap_path.name)
        if label is None:
            continue
        for features in process_pcap(pcap_path, label):
            rows.append(
                {
                    "pcap": pcap_path.name,
                    "truth": label,
                    "vector": _vectorize(features, feature_names, category_maps),
                }
            )

    if not rows:
        raise SystemExit(f"No labelled PCAPs found under {pcap_root}")

    frame = pd.DataFrame([row["vector"] for row in rows], columns=feature_names)
    predictions = label_encoder.inverse_transform(model.predict(frame))

    results = pd.DataFrame(
        {
            "pcap": [row["pcap"] for row in rows],
            "truth": [row["truth"] for row in rows],
            "prediction": predictions,
        }
    )
    accuracy = float((results["truth"] == results["prediction"]).mean())

    per_capture = []
    for pcap_name, group in results.groupby("pcap", sort=True):
        per_capture.append(
            {
                "pcap": pcap_name,
                "rows": len(group),
                "accuracy": float((group["truth"] == group["prediction"]).mean()),
                "predictions": {
                    str(label): int(count)
                    for label, count in group["prediction"].value_counts().items()
                },
            }
        )

    confusion = pd.crosstab(results["truth"], results["prediction"])

    return {
        "model": str(model_path),
        "model_version": bundle.get("version"),
        "rows": len(results),
        "accuracy": accuracy,
        "per_capture": per_capture,
        "confusion_matrix": {
            str(truth): {str(pred): int(count) for pred, count in row.items()}
            for truth, row in confusion.iterrows()
        },
    }


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--model",
        type=Path,
        default=Path("models/threat_classifier_latest.joblib"),
    )
    parser.add_argument(
        "--pcaps",
        type=Path,
        default=Path("data/raw_pcaps"),
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        help="Optional path to write the full evaluation JSON.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    warnings.filterwarnings("ignore")
    report = evaluate(args.model, args.pcaps)
    print(f"Model: {report['model']} (version {report['model_version']})")
    print(f"Rows: {report['rows']}  Accuracy: {report['accuracy']:.4f}")
    print()
    print("Per capture:")
    for entry in report["per_capture"]:
        predictions = ", ".join(
            f"{label}={count}" for label, count in entry["predictions"].items()
        )
        print(
            f"  {entry['pcap']:<28} n={entry['rows']:>4} "
            f"acc={entry['accuracy']:.3f}  {predictions}"
        )
    print()
    print("Confusion matrix (rows=truth):")
    print(pd.DataFrame(report["confusion_matrix"]).fillna(0).astype(int).to_string())
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nWrote {args.json}")
    return 0 if report["accuracy"] >= 0.9 else 1


if __name__ == "__main__":
    raise SystemExit(main())
