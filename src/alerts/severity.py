"""Severity scoring — §25 of blueprint."""

from __future__ import annotations

from src.detectors.base import Severity


def compute_severity_score(
    confidence: float,
    traffic_impact: float = 0.5,
    persistence: float = 0.0,
    weights: dict[str, float] | None = None,
) -> float:
    """Compute a 0-100 severity score from component factors."""
    if weights is None:
        weights = {
            "threat_score": 0.3,
            "traffic_impact": 0.25,
            "confidence": 0.25,
            "persistence": 0.2,
        }

    score = (
        confidence * weights["confidence"] * 100 +
        traffic_impact * weights["traffic_impact"] * 100 +
        persistence * weights["persistence"] * 100
    )

    return min(100.0, max(0.0, score))


def score_to_severity(score: float) -> Severity:
    """Map a 0-100 severity score to a severity level."""
    if score >= 75:
        return Severity.CRITICAL
    elif score >= 50:
        return Severity.HIGH
    elif score >= 25:
        return Severity.MEDIUM
    else:
        return Severity.LOW
