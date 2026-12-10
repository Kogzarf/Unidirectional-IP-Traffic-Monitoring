"""Anomaly detector — §71 of blueprint.

Isolation Forest for detecting unknown/unusual traffic patterns.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

import numpy as np

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass

logger = logging.getLogger(__name__)


class AnomalyDetector(BaseDetector):
    """Isolation Forest anomaly detector for unknown threats.

    Trained on benign traffic. Flags unusual patterns not seen in training.
    """

    name = "anomaly_iforest_v1"
    threat_class = ThreatClass.BENIGN  # Anomaly = unusual, not necessarily a specific class

    def __init__(self, contamination: float = 0.1, threshold: float = -0.5):
        self.contamination = contamination
        self.threshold = threshold
        self._model = None
        self._feature_names: list[str] = []
        self._fitted = False

    def fit(self, X: np.ndarray, feature_names: list[str]) -> None:
        """Train the Isolation Forest on benign features."""
        from sklearn.ensemble import IsolationForest

        self._feature_names = feature_names
        self._model = IsolationForest(
            contamination=self.contamination,
            random_state=42,
            n_estimators=100,
        )
        self._model.fit(X)
        self._fitted = True
        logger.info("Anomaly detector trained on %d samples, %d features", X.shape[0], X.shape[1])

    def predict(self, features: dict[str, Any]) -> Optional[float]:
        """Predict anomaly score for a single feature vector.

        Returns anomaly score (more negative = more anomalous) or None if not fitted.
        """
        if not self._fitted or self._model is None:
            return None

        vector = self._features_to_vector(features)
        if vector is None:
            return None

        score = self._model.decision_function([vector])[0]
        return float(score)

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        """Detect anomalous traffic."""
        alerts = []

        score = self.predict(features)
        if score is None:
            return alerts

        if score < self.threshold:
            confidence = min(1.0, abs(score - self.threshold) / abs(self.threshold))

            evidence = {
                "anomaly_score": round(score, 4),
                "threshold": self.threshold,
                "deviation": round(abs(score - self.threshold), 4),
            }

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.BENIGN,  # Unknown — flagged as anomalous
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.3),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=features.get("visibility", "UNKNOWN"),
                limitations=["Anomaly detection — specific threat class unknown"],
            ))

        return alerts

    def _features_to_vector(self, features: dict[str, Any]) -> Optional[np.ndarray]:
        """Convert feature dict to numeric vector for the model."""
        if not self._feature_names:
            return None

        vector = []
        for name in self._feature_names:
            val = features.get(name)
            if val is None or val is True:
                vector.append(1.0 if val is True else 0.0)
            elif val is False:
                vector.append(0.0)
            elif isinstance(val, (int, float)):
                vector.append(float(val))
            elif isinstance(val, str):
                vector.append(0.0)  # Categorical — encode elsewhere
            else:
                vector.append(0.0)

        return np.array(vector, dtype=np.float64)
