"""Timing features — §11.2 of blueprint.

Inter-arrival statistics, coefficient of variation, burstiness, periodicity.
"""

from __future__ import annotations

import math
from typing import Any, Optional

from src.flows.flow import FlowState


def extract_timing_features(flow: FlowState) -> dict[str, Any]:
    """Extract timing features from a flow's inter-arrival times.

    Returns features useful for C2 beaconing, DDoS, and anomaly detection.
    """
    features: dict[str, Any] = {}
    iats = flow.stats.inter_arrivals

    if not iats or len(iats) < 1:
        features["iat_count"] = 0
        features["iat_mean"] = None
        features["iat_median"] = None
        features["iat_std"] = None
        features["iat_cv"] = None
        features["iat_min"] = None
        features["iat_max"] = None
        features["iat_range"] = None
        features["burstiness"] = None
        features["periodicity_score"] = None
        return features

    features["iat_count"] = len(iats)

    # Basic statistics
    mean_iat = sum(iats) / len(iats)
    features["iat_mean"] = mean_iat
    features["iat_min"] = min(iats)
    features["iat_max"] = max(iats)
    features["iat_range"] = max(iats) - min(iats)

    # Median
    sorted_iats = sorted(iats)
    n = len(sorted_iats)
    if n % 2 == 0:
        features["iat_median"] = (sorted_iats[n // 2 - 1] + sorted_iats[n // 2]) / 2
    else:
        features["iat_median"] = sorted_iats[n // 2]

    # Standard deviation
    if len(iats) >= 2:
        variance = sum((x - mean_iat) ** 2 for x in iats) / (len(iats) - 1)
        features["iat_std"] = math.sqrt(variance)
    else:
        features["iat_std"] = 0.0

    # Coefficient of variation (CV) — key metric for C2 beaconing
    if features["iat_std"] is not None and mean_iat > 0:
        features["iat_cv"] = features["iat_std"] / mean_iat
    else:
        features["iat_cv"] = None

    # Burstiness: ratio of std to mean (similar to CV but different interpretation)
    # High burstiness = many small gaps + some large gaps
    if features["iat_std"] is not None and mean_iat > 0:
        features["burstiness"] = features["iat_std"] / mean_iat
    else:
        features["burstiness"] = None

    # Periodicity score using autocorrelation at the dominant period
    features["periodicity_score"] = _compute_periodicity(iats)

    return features


def _compute_periodicity(iats: list[float]) -> Optional[float]:
    """Compute a periodicity score using autocorrelation.

    Returns a value between 0 and 1 where:
    - 0 = no periodicity
    - 1 = perfectly periodic (constant interval)

    Uses the coefficient of variation as the primary indicator:
    very low CV = very periodic.
    """
    if len(iats) < 3:
        return None

    mean = sum(iats) / len(iats)
    if mean <= 0:
        return 0.0

    # Use inverse CV as periodicity proxy
    # CV near 0 → periodicity near 1
    # CV > 1 → periodicity near 0
    variance = sum((x - mean) ** 2 for x in iats) / len(iats)
    std = math.sqrt(variance)

    cv = std / mean if mean > 0 else float("inf")

    # Map CV to periodicity: CV=0 → score=1, CV=0.5 → score=0.5, CV>=1 → score≈0
    if cv >= 1.0:
        return 0.0
    elif cv <= 0.0:
        return 1.0
    else:
        return 1.0 - cv


def compute_autocorrelation(values: list[float], lag: int) -> Optional[float]:
    """Compute autocorrelation at a given lag.

    Used for detecting regular intervals in C2 beaconing.
    """
    n = len(values)
    if n <= lag:
        return None

    mean = sum(values) / n
    if mean == 0:
        return 0.0

    # Numerator: sum of (x[i] - mean)(x[i+lag] - mean)
    num = sum((values[i] - mean) * (values[i + lag] - mean) for i in range(n - lag))
    # Denominator: sum of (x[i] - mean)^2
    den = sum((x - mean) ** 2 for x in values)

    if den == 0:
        return 0.0
    return num / den
