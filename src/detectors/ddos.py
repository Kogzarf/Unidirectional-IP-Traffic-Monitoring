"""DDoS detector — §16 of blueprint.

Detects SYN flood and UDP volumetric attacks using window-based features.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, Severity, ThreatClass


class SYNFloodDetector(BaseDetector):
    """Detects SYN flood attacks using rate and completion ratio."""

    name = "syn_flood_v1"
    threat_class = ThreatClass.DDOS

    def __init__(
        self,
        syn_rate_threshold: float = 500,
        syn_ack_ratio_max: float = 0.1,
        unique_sources_min: int = 5,
    ):
        self.syn_rate_threshold = syn_rate_threshold
        self.syn_ack_ratio_max = syn_ack_ratio_max
        self.unique_sources_min = unique_sources_min

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        syn_count = features.get("syn_count", 0)
        ack_count = features.get("ack_count", 0)
        w5_pps = features.get("w5_pps", 0)
        w5_sources = features.get("w5_unique_sources", 0)
        visibility = features.get("visibility", "UNKNOWN")

        if syn_count == 0:
            return alerts

        syn_ack_ratio = ack_count / syn_count if syn_count > 0 else 1.0

        # Check indicators
        high_syn_rate = w5_pps > self.syn_rate_threshold
        low_completion = syn_ack_ratio < self.syn_ack_ratio_max
        many_sources = w5_sources >= self.unique_sources_min

        if high_syn_rate and (low_completion or many_sources):
            confidence = min(1.0, (w5_pps / self.syn_rate_threshold) * 0.4 +
                           (1 - syn_ack_ratio) * 0.3 +
                           (w5_sources / 10) * 0.3)

            evidence = {
                "syn_count": syn_count,
                "ack_count": ack_count,
                "syn_ack_ratio": round(syn_ack_ratio, 4),
                "packets_per_second_5s": round(w5_pps, 2),
                "unique_sources_5s": w5_sources,
            }

            limitations = []
            if visibility != "BIDIRECTIONAL":
                limitations.append("Response traffic not fully observed")
                confidence *= 0.8

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.DDOS,
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.9),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=visibility,
                limitations=limitations,
            ))

        return alerts


class UDPFloodDetector(BaseDetector):
    """Detects UDP volumetric flood attacks."""

    name = "udp_flood_v1"
    threat_class = ThreatClass.DDOS

    def __init__(
        self,
        udp_rate_threshold: float = 300,
        unique_sources_min: int = 5,
    ):
        self.udp_rate_threshold = udp_rate_threshold
        self.unique_sources_min = unique_sources_min

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        protocol = features.get("protocol", "")
        if protocol != "UDP":
            return alerts

        w5_pps = features.get("w5_pps", 0)
        w5_sources = features.get("w5_unique_sources", 0)
        byte_count = features.get("byte_count", 0)
        duration = features.get("duration", 0)

        if w5_pps > self.udp_rate_threshold and w5_sources >= self.unique_sources_min:
            confidence = min(1.0, (w5_pps / self.udp_rate_threshold) * 0.5 +
                           (w5_sources / 10) * 0.5)

            evidence = {
                "udp_packets_per_second_5s": round(w5_pps, 2),
                "unique_sources_5s": w5_sources,
                "total_bytes": byte_count,
                "duration": round(duration, 2),
            }

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.DDOS,
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.8),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=features.get("visibility", "UNKNOWN"),
            ))

        return alerts
