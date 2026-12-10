"""Data exfiltration detector — §17 of blueprint.

Baseline + anomaly approach for detecting abnormal outbound transfers.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass


class ExfiltrationDetector(BaseDetector):
    """Detects data exfiltration using outbound/inbound ratio and volume anomalies."""

    name = "exfiltration_v1"
    threat_class = ThreatClass.EXFILTRATION

    def __init__(
        self,
        outbound_ratio_threshold: float = 5.0,
        volume_threshold_bytes: int = 1_000_000,
        unidirectional_volume_multiplier: float = 2.0,
    ):
        self.outbound_ratio_threshold = outbound_ratio_threshold
        self.volume_threshold_bytes = volume_threshold_bytes
        self.unidirectional_volume_multiplier = unidirectional_volume_multiplier

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        outbound_ratio = features.get("outbound_ratio")
        byte_count = features.get("byte_count", 0)
        s2d_bytes = features.get("s2d_byte_count", 0)
        duration = features.get("duration", 0)
        visibility = features.get("visibility", "UNKNOWN")

        bidirectional = visibility == "BIDIRECTIONAL"
        outbound_only = visibility == "UNIDIRECTIONAL_S2D"

        if bidirectional:
            if outbound_ratio is None:
                return alerts
            high_ratio = outbound_ratio > self.outbound_ratio_threshold
            large_volume = byte_count > self.volume_threshold_bytes
            if not (high_ratio and large_volume):
                return alerts
            confidence = min(1.0, (outbound_ratio / self.outbound_ratio_threshold) * 0.4 +
                           min(1.0, byte_count / self.volume_threshold_bytes) * 0.4 +
                           (0.2 if duration > 60 else 0.1))
            limitations = ["Cannot confirm data content — volume anomaly only"]
            evidence = {
                "outbound_inbound_ratio": round(outbound_ratio, 4),
                "total_bytes": byte_count,
                "outbound_bytes": s2d_bytes,
                "duration_seconds": round(duration, 2),
            }
        elif outbound_only:
            # In a true one-way feed the inbound baseline is unobservable.
            # Fall back to a deliberately conservative volume threshold.
            large_volume = s2d_bytes > (
                self.volume_threshold_bytes * self.unidirectional_volume_multiplier
            )
            if not large_volume:
                return alerts
            confidence = min(1.0, 0.45 + min(1.0, s2d_bytes / (
                self.volume_threshold_bytes * self.unidirectional_volume_multiplier * 2
            )) * 0.35)
            evidence = {
                "outbound_bytes": s2d_bytes,
                "total_bytes": byte_count,
                "duration_seconds": round(duration, 2),
                "visibility": visibility,
            }
            limitations = [
                "One-way visibility — inbound baseline unavailable",
                "Cannot confirm data content — volume anomaly only",
            ]
        else:
            return alerts

        alerts.append(AlertCandidate(
            threat_class=ThreatClass.EXFILTRATION,
            confidence=round(confidence, 4),
            severity=self._compute_severity(confidence, traffic_impact=0.8),
            detector=self.name,
            evidence=evidence,
            flow_id=features.get("flow_id"),
            source_ip=features.get("src_ip"),
            destination_ip=features.get("dst_ip"),
            visibility=visibility,
            limitations=limitations,
        ))

        return alerts
