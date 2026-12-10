#!/usr/bin/env python
"""Train and honestly evaluate a candidate classifier on UniShield dataset v2.

The candidate is deliberately not promoted to the live dashboard.  It uses
only dataset-v2 fields marked live-compatible and reports metrics separately
for the capture-held-out natural test split and the evaluation-only balanced
test split.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import polars as pl
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix
from sklearn.utils.class_weight import compute_sample_weight


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset-dir", type=Path, default=Path("data/processed/ml_v2"))
    parser.add_argument("--output-dir", type=Path, default=Path("models"))
    parser.add_argument("--max-train-per-class", type=int, default=100_000)
    parser.add_argument("--seed", type=int, default=42)
    return parser.parse_args()


def load_live_features(dataset_dir: Path) -> list[str]:
    schema = json.loads((dataset_dir / "feature_schema_v2.json").read_text(encoding="utf-8"))
    features = [
        entry["name"]
        for entry in schema["model_features"]
        if entry["live_unishield"]["available"]
    ]
    if not features:
        raise ValueError("feature_schema_v2.json contains no live-compatible features")
    return features


def sample_training_data(
    train_path: Path,
    features: list[str],
    *,
    maximum_per_class: int,
    seed: int,
) -> tuple[np.ndarray, np.ndarray, dict[str, int]]:
    scan = pl.scan_parquet(train_path)
    labels = sorted(scan.select("label_model").unique().collect()["label_model"].to_list())
    samples: list[pl.DataFrame] = []
    counts: dict[str, int] = {}
    for index, label in enumerate(labels):
        frame = (
            scan.filter(pl.col("label_model") == label)
            .select([*features, "label_model"])
            .collect()
        )
        if frame.height > maximum_per_class:
            frame = frame.sample(n=maximum_per_class, seed=seed + index, shuffle=True)
        samples.append(frame)
        counts[str(label)] = frame.height
    sampled = pl.concat(samples, how="vertical").sample(fraction=1.0, seed=seed, shuffle=True)
    return sampled.select(features).to_numpy(), sampled["label_model"].to_numpy(), counts


def metrics_from_confusion(matrix: np.ndarray, labels: list[str]) -> dict[str, Any]:
    total = int(matrix.sum())
    diagonal = np.diag(matrix).astype(float)
    precision = np.divide(diagonal, matrix.sum(axis=0), out=np.zeros_like(diagonal), where=matrix.sum(axis=0) != 0)
    recall = np.divide(diagonal, matrix.sum(axis=1), out=np.zeros_like(diagonal), where=matrix.sum(axis=1) != 0)
    f1 = np.divide(2 * precision * recall, precision + recall, out=np.zeros_like(diagonal), where=(precision + recall) != 0)
    return {
        "rows": total,
        "accuracy": float(diagonal.sum() / total) if total else 0.0,
        "f1_macro": float(f1.mean()) if len(f1) else 0.0,
        "per_class": {
            label: {
                "support": int(matrix[index].sum()),
                "precision": float(precision[index]),
                "recall": float(recall[index]),
                "f1": float(f1[index]),
            }
            for index, label in enumerate(labels)
        },
        "confusion_matrix": matrix.tolist(),
    }


def evaluate(
    model: HistGradientBoostingClassifier,
    path: Path,
    features: list[str],
    labels: list[str],
) -> dict[str, Any]:
    matrix = np.zeros((len(labels), len(labels)), dtype=np.int64)
    for batch in pl.read_parquet(path).iter_slices(n_rows=250_000):
        y_true = batch["label_model"].to_numpy()
        y_pred = model.predict(batch.select(features).to_numpy())
        matrix += confusion_matrix(y_true, y_pred, labels=labels)
    return metrics_from_confusion(matrix, labels)


def main() -> int:
    args = parse_args()
    train_path = args.dataset_dir / "train.parquet"
    validation_path = args.dataset_dir / "validation.parquet"
    natural_test_path = args.dataset_dir / "test_natural.parquet"
    balanced_test_path = args.dataset_dir / "test_balanced.parquet"
    for path in (train_path, validation_path, natural_test_path, balanced_test_path):
        if not path.exists():
            raise FileNotFoundError(path)

    features = load_live_features(args.dataset_dir)
    x_train, y_train, sampled_counts = sample_training_data(
        train_path, features, maximum_per_class=args.max_train_per_class, seed=args.seed
    )
    weights = compute_sample_weight(class_weight="balanced", y=y_train)
    model = HistGradientBoostingClassifier(
        learning_rate=0.08,
        max_iter=250,
        max_leaf_nodes=31,
        min_samples_leaf=30,
        l2_regularization=1.0,
        early_stopping=True,
        random_state=args.seed,
    )
    model.fit(x_train, y_train, sample_weight=weights)
    labels = sorted(str(label) for label in model.classes_)
    metrics = {
        "schema_version": "2.0",
        "algorithm": "hist_gradient_boosting",
        "live_compatible_features": features,
        "training_rows": int(len(y_train)),
        "training_sample_by_class": sampled_counts,
        "validation": evaluate(model, validation_path, features, labels),
        "test_natural": evaluate(model, natural_test_path, features, labels),
        "test_balanced": evaluate(model, balanced_test_path, features, labels),
        "created_at": datetime.now(UTC).isoformat(),
        "status": "candidate_only_not_promoted_to_live_runtime",
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    version = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    model_path = args.output_dir / f"threat_classifier_v2_candidate_{version}.joblib"
    metrics_path = args.output_dir / f"metrics_v2_candidate_{version}.json"
    joblib.dump({"model": model, "feature_names": features, "labels": labels, "metrics": metrics, "version": version}, model_path)
    metrics_path.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps({
        "model": str(model_path),
        "metrics": str(metrics_path),
        "natural_accuracy": metrics["test_natural"]["accuracy"],
        "natural_f1_macro": metrics["test_natural"]["f1_macro"],
        "balanced_accuracy": metrics["test_balanced"]["accuracy"],
        "balanced_f1_macro": metrics["test_balanced"]["f1_macro"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
