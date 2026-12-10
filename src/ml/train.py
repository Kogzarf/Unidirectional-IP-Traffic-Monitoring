"""ML training pipeline — §67 of blueprint.

Trains a Random Forest classifier on labeled flow features.
"""

from __future__ import annotations

import json
import logging
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score, train_test_split
from sklearn.preprocessing import LabelEncoder

from src.features.pipeline import FEATURE_SCHEMA_VERSION

logger = logging.getLogger(__name__)


def _load_dataset_with_encodings(
    parquet_path: Path,
) -> tuple[pd.DataFrame, pd.Series, list[str], dict[str, dict[str, int]]]:
    """Load training data and retain categorical encodings for inference.

    The classifier consumes a numeric feature frame, while live flow extraction
    naturally produces fields such as ``protocol`` and ``tls_version`` as
    strings. Persisting the fitted category-to-code map alongside the model is
    essential: recreating pandas category codes at prediction time can silently
    change their meaning.
    """
    df = pd.read_parquet(parquet_path)

    # Separate features and labels. Identifiers, absolute timestamps and the
    # capture name are excluded so the model learns flow behaviour instead of
    # memorising where a row came from.
    exclude_cols = {
        "flow_id",
        "src_ip",
        "dst_ip",
        "tls_sni",
        "label",
        "source_pcap",
        "visibility",
        "_visibility_limited",
        "first_seen",
        "last_seen",
        "src_ip_int",
        "dst_ip_int",
        "original_src_ip",
        "original_src_port",
        "original_dst_ip",
        "original_dst_port",
        "scan_source_ip",
        "feature_schema_version",
    }
    feature_cols = [c for c in df.columns if c not in exclude_cols]

    X = df[feature_cols].copy()
    y = df["label"].copy()

    # Handle infinities and NaNs.
    X = X.replace([np.inf, -np.inf], np.nan)
    categorical_encodings: dict[str, dict[str, int]] = {}

    # Ensure all numeric
    for col in X.columns:
        if pd.api.types.is_bool_dtype(X[col]):
            X[col] = X[col].astype(int)
        else:
            converted = pd.to_numeric(X[col], errors="coerce")
            if converted.isna().all() and X[col].notna().any():
                # All values became NaN from coercion, so encode categories and
                # save their exact mapping for runtime shadow inference.
                categories = X[col].astype("category").cat.categories
                categorical_encodings[col] = {
                    str(category): index for index, category in enumerate(categories)
                }
                X[col] = X[col].astype("category").cat.codes
            else:
                X[col] = converted

    X = X.fillna(0)
    return X, y, feature_cols, categorical_encodings


def load_dataset(parquet_path: Path) -> tuple[pd.DataFrame, pd.Series, list[str]]:
    """Load and prepare the dataset for training (public compatibility API)."""
    X, y, feature_cols, _categorical_encodings = _load_dataset_with_encodings(parquet_path)
    return X, y, feature_cols


def _capture_groups(parquet_path: Path, expected_rows: int) -> pd.Series | None:
    """Return PCAP provenance when it is available for leakage-safe splits."""
    source = pd.read_parquet(parquet_path, columns=["source_pcap"])
    if "source_pcap" not in source.columns or len(source) != expected_rows:
        return None
    return source["source_pcap"].astype(str).reset_index(drop=True)


def _capture_split_available(labels: np.ndarray, groups: pd.Series | None) -> bool:
    """Only group-split when every label has independent capture sources."""
    if groups is None or groups.nunique() < 3:
        return False
    coverage = pd.DataFrame({"label": labels, "group": groups}).drop_duplicates()
    return bool((coverage.groupby("label")["group"].nunique() >= 2).all())


def train_model(
    parquet_path: Path,
    output_dir: Path | None = None,
    model_type: str = "random_forest",
) -> dict[str, Any]:
    """Train a threat classifier and save the model + metrics."""
    if output_dir is None:
        output_dir = Path("models")
    output_dir.mkdir(parents=True, exist_ok=True)

    X, y, feature_names, categorical_encodings = _load_dataset_with_encodings(parquet_path)
    groups = _capture_groups(parquet_path, len(X))

    # Encode labels
    le = LabelEncoder()
    y_encoded = le.fit_transform(y)

    # Split by independent captures when the dataset has enough captures for
    # every class. The bundled corpus does not yet meet that criterion, so its
    # fallback is named explicitly in the output instead of hiding leakage risk.
    min_class_count = min(Counter(y_encoded).values())
    if _capture_split_available(y_encoded, groups):
        split_strategy = "capture_separated_stratified_group"
        outer_split = StratifiedGroupKFold(n_splits=3, shuffle=True, random_state=42)
        train_val_idx, test_idx = next(outer_split.split(X, y_encoded, groups))
        train_val_X = X.iloc[train_val_idx].reset_index(drop=True)
        train_val_y = y_encoded[train_val_idx]
        train_val_groups = groups.iloc[train_val_idx].reset_index(drop=True)
        inner_split = StratifiedGroupKFold(n_splits=2, shuffle=True, random_state=42)
        train_idx, val_idx = next(inner_split.split(train_val_X, train_val_y, train_val_groups))
        X_train, X_val, X_test = train_val_X.iloc[train_idx], train_val_X.iloc[val_idx], X.iloc[test_idx]
        y_train, y_val, y_test = train_val_y[train_idx], train_val_y[val_idx], y_encoded[test_idx]
    else:
        split_strategy = "random_split_insufficient_capture_coverage"
        stratify = y_encoded if min_class_count >= 2 else None
        X_train, X_temp, y_train, y_temp = train_test_split(
            X, y_encoded, test_size=0.3, random_state=42, stratify=stratify
        )
        stratify_temp = y_temp if min(Counter(y_temp).values()) >= 2 else None
        X_val, X_test, y_val, y_test = train_test_split(
            X_temp, y_temp, test_size=0.5, random_state=42, stratify=stratify_temp
        )

    logger.info("Train: %d, Val: %d, Test: %d", len(X_train), len(X_val), len(X_test))
    logger.info("Classes: %s", list(le.classes_))

    # Train model
    if model_type == "gradient_boosting":
        model = GradientBoostingClassifier(
            n_estimators=100, random_state=42, max_depth=5,
        )
    else:
        model = RandomForestClassifier(
            n_estimators=100, random_state=42, max_depth=10,
            class_weight="balanced", n_jobs=-1,
        )

    model.fit(X_train, y_train)

    # Evaluate
    y_pred = model.predict(X_test)
    y_val_pred = model.predict(X_val)

    metrics = {
        "split_strategy": split_strategy,
        "capture_split_available": _capture_split_available(y_encoded, groups),
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "validation_f1_macro": float(
            f1_score(y_val, y_val_pred, labels=list(range(len(le.classes_))), average="macro", zero_division=0)
        ),
        "precision_macro": float(
            precision_score(
                y_test,
                y_pred,
                labels=list(range(len(le.classes_))),
                average="macro",
                zero_division=0,
            )
        ),
        "recall_macro": float(
            recall_score(
                y_test,
                y_pred,
                labels=list(range(len(le.classes_))),
                average="macro",
                zero_division=0,
            )
        ),
        "f1_macro": float(
            f1_score(
                y_test,
                y_pred,
                labels=list(range(len(le.classes_))),
                average="macro",
                zero_division=0,
            )
        ),
        "classification_report": classification_report(
            y_test,
            y_pred,
            labels=list(range(len(le.classes_))),
            target_names=le.classes_.tolist(),
            zero_division=0,
            output_dict=True,
        ),
        "confusion_matrix": confusion_matrix(
            y_test, y_pred, labels=list(range(len(le.classes_)))
        ).tolist(),
    }

    # Do not compute a misleading CV score if a rare label cannot appear in
    # each fold. The previous implementation emitted a warning-backed metric.
    if min_class_count >= 2:
        folds = min(5, min_class_count)
        if _capture_split_available(y_encoded, groups):
            cv = StratifiedGroupKFold(n_splits=folds, shuffle=True, random_state=42)
            cv_scores = cross_val_score(model, X, y_encoded, cv=cv, groups=groups, scoring="f1_macro")
        else:
            cv_scores = cross_val_score(model, X, y_encoded, cv=folds, scoring="f1_macro")
        metrics["cv_f1_mean"] = float(cv_scores.mean())
        metrics["cv_f1_std"] = float(cv_scores.std())
        metrics["cv_folds"] = folds
    else:
        metrics["cv_f1_mean"] = None
        metrics["cv_f1_std"] = None
        metrics["cv_folds"] = 0
        metrics["cv_unavailable_reason"] = "At least one class has fewer than two samples"

    # Feature importance
    if hasattr(model, "feature_importances_"):
        importance = dict(zip(feature_names, model.feature_importances_.tolist()))
        metrics["feature_importance"] = dict(sorted(importance.items(), key=lambda x: -x[1])[:20])

    # Save model
    version = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
    model_path = output_dir / f"threat_classifier_{version}.joblib"
    joblib.dump({
        "model": model,
        "label_encoder": le,
        "feature_names": feature_names,
        "categorical_encodings": categorical_encodings,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "metrics": {
            "accuracy": metrics["accuracy"],
            "f1_macro": metrics["f1_macro"],
            "cv_f1_mean": metrics["cv_f1_mean"],
        },
        "version": version,
        "model_type": model_type,
    }, model_path)

    # Save metrics
    metrics_path = output_dir / f"metrics_{version}.json"
    with open(metrics_path, "w") as f:
        json.dump(metrics, f, indent=2, default=str)

    # Save model card
    card = {
        "model_name": f"threat_classifier_{version}",
        "purpose": "Multi-class network threat classification",
        "algorithm": model_type,
        "features": feature_names,
        "training_samples": len(X_train),
        "test_samples": len(X_test),
        "validation_samples": len(X_val),
        "split_strategy": split_strategy,
        "classes": le.classes_.tolist(),
        "metrics": {
            "accuracy": metrics["accuracy"],
            "f1_macro": metrics["f1_macro"],
            "cv_f1_mean": metrics["cv_f1_mean"],
        },
        "version": version,
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "runtime_inference": "shadow_only",
        "training_date": datetime.now(UTC).isoformat(),
        "limitations": [
            "Trained on synthetic scenario data with deliberate benign hard negatives; not a guarantee of real-world accuracy",
            "10 flow-observable classes; ARP_SPOOFING and IP_SPOOFING remain Layer 2 rule detectors",
            "Benign inventory, admin, backup and legacy-TLS traffic can resemble attacks; deploy with allowlists",
            "Capture-separated evaluation requires at least two independent captures per class",
            "Thresholds require environment-specific tuning",
        ],
    }
    card_path = output_dir / f"model_card_{version}.json"
    with open(card_path, "w") as f:
        json.dump(card, f, indent=2)

    logger.info("Model saved: %s", model_path)
    logger.info("Accuracy: %.4f, F1 Macro: %.4f", metrics["accuracy"], metrics["f1_macro"])

    return {
        "model_path": str(model_path),
        "metrics": metrics,
        "model_card": card,
    }


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("data/processed/flows.parquet")
    result = train_model(path)
    print(json.dumps(result["metrics"], indent=2, default=str))
