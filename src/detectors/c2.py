"""C2 beaconing detector — §14 of blueprint.

Three-stage detection: candidate generation, timing analysis, correlation.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass


class C2BeaconDetector(BaseDetector):
    """Detects C2 beaconing using periodicity and repeated destination analysis."""

    name = "c2_beacon_v1"
    threat_class = ThreatClass.C2_BEACON

    def __init__(
        self,
        min_connections: int = 5,
        cv_max: float = 0.2,
        periodicity_threshold: float = 0.6,
        min_iat_mean: float = 1.0,
    ):
        self.min_connections = min_connections
        self.cv_max = cv_max
        self.periodicity_threshold = periodicity_threshold
        self.min_iat_mean = min_iat_mean

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        packet_count = features.get("packet_count", 0)
        iat_cv = features.get("iat_cv")
        periodicity = features.get("periodicity_score")
        iat_mean = features.get("iat_mean")
        visibility = features.get("visibility", "UNKNOWN")

        # Need multiple connections and timing data
        if packet_count < self.min_connections or iat_cv is None or periodicity is None:
            return alerts

        # C2 beacons have multi-second intervals, not sub-second transfers
        if iat_mean is not None and iat_mean < self.min_iat_mean:
            return alerts

        # Stage 1: Check if timing is regular (low CV)
        timing_regular = iat_cv < self.cv_max

        # Stage 2: Check periodicity score
        is_periodic = periodicity > self.periodicity_threshold

        if timing_regular and is_periodic:
            # Stage 3: Confidence based on multiple signals
            cv_score = max(0, 1 - iat_cv / self.cv_max)
            periodicity_score = periodicity

            confidence = (cv_score * 0.4 + periodicity_score * 0.4 +
                         min(1.0, packet_count / 20) * 0.2)

            evidence = {
                "inter_arrival_mean_seconds": round(iat_mean, 4) if iat_mean else None,
                "inter_arrival_cv": round(iat_cv, 4),
                "periodicity_score": round(periodicity, 4),
                "connection_count": packet_count,
            }

            limitations = []
            if visibility != "BIDIRECTIONAL":
                limitations.append("Response patterns not fully observable")
                confidence *= 0.85

            if confidence > 0.3:
                alerts.append(AlertCandidate(
                    threat_class=ThreatClass.C2_BEACON,
                    confidence=round(min(confidence, 1.0), 4),
                    severity=self._compute_severity(confidence, traffic_impact=0.7),
                    detector=self.name,
                    evidence=evidence,
                    flow_id=features.get("flow_id"),
                    source_ip=features.get("src_ip"),
                    destination_ip=features.get("dst_ip"),
                    visibility=visibility,
                    limitations=limitations,
                ))

        return alerts
