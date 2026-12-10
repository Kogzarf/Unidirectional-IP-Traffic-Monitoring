"""Safe runtime access to the optional trained classifier.

Rule detectors remain the only source of security alerts. The classifier is
run on *closed* flows in shadow mode so its independently generated prediction
can be reviewed in the dashboard without changing alerting behaviour.
"""

from __future__ import annotations

import json
import math
import threading
from pathlib import Path
from typing import Any

import joblib
import pandas as pd

from src.config import PROJECT_ROOT, get_config
from src.features.pipeline import FEATURE_SCHEMA_VERSION


def _resolve_project_path(value: str | None) -> Path | None:
    if not value:
        return None
    candidate = Path(value)
    return candidate if candidate.is_absolute() else PROJECT_ROOT / candidate


def classifier_model_path() -> Path | None:
    """Return the configured classifier path without loading it."""
    config = get_config().get("models", {}).get("models", {}).get("threat_classifier", {})
    return _resolve_project_path(config.get("path"))


def _numeric_value(value: Any) -> float:
    """Return a finite value; model input must never contain NaN or infinity."""
    if value is None:
        return 0.0
    if isinstance(value, bool):
        return float(int(value))
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return 0.0
    return numeric if math.isfinite(numeric) else 0.0


class ShadowClassifier:
    """Lazily load and evaluate a locally trained classifier.

    The cache is invalidated when the model file changes, allowing a newly
    trained artifact to be promoted without restarting the backend.
    """

    def __init__(self) -> None:
        self._bundle: dict[str, Any] | None = None
        self._signature: tuple[str, int, int] | None = None
        self._error: str | None = None
        self._lock = threading.Lock()

    @staticmethod
    def _file_signature(path: Path) -> tuple[str, int, int]:
        stat = path.stat()
        return (str(path.resolve()), stat.st_mtime_ns, stat.st_size)

    @staticmethod
    def _validate_bundle(bundle: Any) -> dict[str, Any]:
        if not isinstance(bundle, dict):
            raise TypeError("model artifact is not a classifier bundle")
        if not callable(getattr(bundle.get("model"), "predict", None)):
            raise TypeError("model artifact has no predict method")
        if not callable(getattr(bundle.get("label_encoder"), "inverse_transform", None)):
            raise TypeError("model artifact has no label encoder")
        if not isinstance(bundle.get("feature_names"), list):
            raise TypeError("model artifact has no feature schema")
        if not isinstance(bundle.get("categorical_encodings"), dict):
            raise TypeError("model artifact has no categorical encodings")
        return bundle

    def _load(self) -> tuple[dict[str, Any] | None, str | None]:
        path = classifier_model_path()
        if path is None or not path.is_file():
            return None, "Classifier artifact is unavailable"
        try:
            signature = self._file_signature(path)
        except OSError:
            return None, "Classifier artifact cannot be read"

        with self._lock:
            if self._bundle is not None and self._signature == signature:
                return self._bundle, None
            if self._bundle is None and self._signature == signature and self._error:
                return None, self._error
            try:
                bundle = self._validate_bundle(joblib.load(path))
            except (AttributeError, EOFError, ImportError, OSError, TypeError, ValueError):
                self._bundle = None
                self._signature = signature
                self._error = "Classifier artifact could not be loaded"
                return None, self._error
            self._bundle = bundle
            self._signature = signature
            self._error = None
            return bundle, None

    def predict(self, features: dict[str, Any]) -> dict[str, Any]:
        """Produce one observation-only prediction for a completed flow."""
        bundle, error = self._load()
        if bundle is None:
            return {
                "ml_status": "UNAVAILABLE",
                "ml_prediction": None,
                "ml_confidence": None,
                "ml_model_version": None,
                "ml_error": error,
            }

        feature_names = bundle["feature_names"]
        category_maps = bundle.get("categorical_encodings", {})
        row: dict[str, float] = {}
        for name in feature_names:
            value = features.get(name)
            category_map = category_maps.get(name)
            if category_map:
                # Training encodes missing categories as -1. Unknown runtime
                # categories use the same sentinel instead of borrowing code 0,
                # which would silently mean a real category. This prediction is
                # dashboard evidence only; it can never influence alerts.
                row[name] = (
                    float(category_map.get(str(value), -1)) if value is not None else -1.0
                )
            else:
                row[name] = _numeric_value(value)

        try:
            frame = pd.DataFrame([row], columns=feature_names)
            model = bundle["model"]
            encoded_prediction = model.predict(frame)[0]
            label = str(bundle["label_encoder"].inverse_transform([encoded_prediction])[0])
            confidence: float | None = None
            if callable(getattr(model, "predict_proba", None)):
                confidence = float(max(model.predict_proba(frame)[0]))
            return {
                "ml_status": "PREDICTED",
                "ml_prediction": label,
                "ml_confidence": confidence,
                "ml_model_version": str(bundle.get("version") or "unknown"),
                "ml_error": None,
            }
        except (AttributeError, KeyError, TypeError, ValueError):
            return {
                "ml_status": "ERROR",
                "ml_prediction": None,
                "ml_confidence": None,
                "ml_model_version": str(bundle.get("version") or "unknown"),
                "ml_error": "Classifier prediction failed",
            }


shadow_classifier = ShadowClassifier()


def predict_features(features: dict[str, Any]) -> dict[str, Any]:
    """Classify one flow without allowing ML output to make alert decisions."""
    return shadow_classifier.predict(features)


def _read_json_object(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _model_metrics(model_path: Path | None, bundle: dict[str, Any] | None) -> dict[str, Any]:
    """Merge the artifact metrics with its versioned model card and metrics file."""
    metrics = dict(bundle.get("metrics", {})) if isinstance((bundle or {}).get("metrics"), dict) else {}
    version = str((bundle or {}).get("version") or "")
    if model_path is None or not version:
        return metrics

    card = _read_json_object(model_path.parent / f"model_card_{version}.json")
    detailed = _read_json_object(model_path.parent / f"metrics_{version}.json")
    for key in (
        "accuracy",
        "f1_macro",
        "precision_macro",
        "recall_macro",
        "validation_f1_macro",
        "cv_f1_mean",
        "cv_f1_std",
    ):
        value = detailed.get(key)
        if isinstance(value, (int, float)):
            metrics[key] = float(value)

    for key in ("training_samples", "validation_samples", "test_samples"):
        value = card.get(key)
        if isinstance(value, int):
            metrics[key] = value

    if all(isinstance(metrics.get(key), int) for key in ("training_samples", "validation_samples", "test_samples")):
        metrics["dataset_size"] = (
            metrics["training_samples"] + metrics["validation_samples"] + metrics["test_samples"]
        )

    feature_names = (bundle or {}).get("feature_names")
    if isinstance(feature_names, list):
        metrics["feature_count"] = len(feature_names)

    classes = card.get("classes")
    if isinstance(classes, list):
        metrics["class_count"] = len(classes)
    else:
        encoder = (bundle or {}).get("label_encoder")
        classes_ = getattr(encoder, "classes_", None)
        if classes_ is not None:
            metrics["class_count"] = len(classes_)

    split_strategy = card.get("split_strategy") or detailed.get("split_strategy")
    if isinstance(split_strategy, str):
        metrics["split_strategy"] = split_strategy
    return metrics


def _latest_candidate_evaluation(model_path: Path | None) -> dict[str, Any] | None:
    """Read v2 evaluation metrics without loading or promoting its model."""
    model_dir = model_path.parent if model_path is not None else PROJECT_ROOT / "models"
    candidates = sorted(model_dir.glob("metrics_v2_candidate_*.json"), key=lambda path: path.stat().st_mtime_ns)
    if not candidates:
        return None
    try:
        metrics = json.loads(candidates[-1].read_text(encoding="utf-8"))
        return {
            "available": True,
            "status": metrics.get("status", "candidate_only_not_promoted_to_live_runtime"),
            "path": str(candidates[-1]),
            "balanced_test": {
                "accuracy": metrics.get("test_balanced", {}).get("accuracy"),
                "f1_macro": metrics.get("test_balanced", {}).get("f1_macro"),
            },
            "natural_test": {
                "accuracy": metrics.get("test_natural", {}).get("accuracy"),
                "f1_macro": metrics.get("test_natural", {}).get("f1_macro"),
            },
        }
    except (OSError, TypeError, ValueError, json.JSONDecodeError):
        return None


def classifier_status() -> dict[str, Any]:
    """Expose transparent classifier state for the API and dashboard."""
    config = get_config().get("models", {}).get("models", {}).get("threat_classifier", {})
    model_path = classifier_model_path()
    artifact_available = bool(model_path and model_path.is_file())
    bundle, load_error = shadow_classifier._load() if artifact_available else (None, None)
    metrics = _model_metrics(model_path, bundle)

    return {
        "name": "threat_classifier",
        "artifact_available": artifact_available,
        "path": str(model_path) if model_path else None,
        "configured_version": config.get("version"),
        "artifact_version": (bundle or {}).get("version"),
        "feature_schema": FEATURE_SCHEMA_VERSION,
        "artifact_feature_schema": (bundle or {}).get("feature_schema_version"),
        "runtime_enabled": False,
        "runtime_mode": "shadow_evaluation",
        "inference_enabled": artifact_available and bundle is not None,
        "decisioning_enabled": False,
        "model_card_available": bool(model_path and any(model_path.parent.glob("model_card_*.json"))),
        "load_error": load_error,
        "metrics": metrics,
        "candidate_evaluation": _latest_candidate_evaluation(model_path),
    }
