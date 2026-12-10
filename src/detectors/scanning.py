"""Port scan detector — §15 of blueprint.

Detects reconnaissance using fan-out analysis and scan scoring.
"""

from __future__ import annotations

from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass
from src.features.scan import compute_scan_score


class PortScanDetector(BaseDetector):
    """Detects port scanning using window-based fan-out metrics."""

    name = "port_scan_v1"
    threat_class = ThreatClass.PORT_SCAN

    def __init__(
        self,
        unique_ports_threshold: int = 25,
        unique_hosts_threshold: int = 10,
        attempts_threshold: int = 50,
        scan_score_threshold: float = 0.5,
    ):
        self.unique_ports_threshold = unique_ports_threshold
        self.unique_hosts_threshold = unique_hosts_threshold
        self.attempts_threshold = attempts_threshold
        self.scan_score_threshold = scan_score_threshold

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        alerts = []

        # Scan fan-out must be measured from the initiating source alone.
        # Falling back preserves compatibility with unit-level feature inputs.
        w10_ports = features.get("source_window_unique_ports", features.get("w60_unique_ports", 0))
        w10_destinations = features.get(
            "source_window_unique_destinations", features.get("w60_unique_destinations", 0)
        )
        source_syns = features.get("source_window_syn_count", features.get("connection_attempts", 0))
        connection_attempts = features.get("connection_attempts", 0)
        rst_ratio = features.get("rst_ratio", 0)
        syn_only_ratio = features.get("syn_only_ratio", 0)

        # Ordinary browser traffic can contain RST replies and many packets.
        # Require actual source-originated SYN probes plus fan-out before
        # considering score or response behaviour.
        if source_syns < 5:
            return alerts
        if w10_ports < self.unique_ports_threshold and w10_destinations < self.unique_hosts_threshold:
            return alerts
        if rst_ratio < 0.5 and syn_only_ratio < 0.5:
            return alerts

        # Calculate scan score over the same 60s window the features use
        score = compute_scan_score(
            unique_ports=w10_ports,
            unique_hosts=w10_destinations,
            attempts=source_syns,
            window_seconds=60.0,
            thresholds={
                "unique_ports": self.unique_ports_threshold,
                "unique_hosts": self.unique_hosts_threshold,
                "attempts": self.attempts_threshold,
            },
        )

        if score >= self.scan_score_threshold:
            confidence = score

            evidence = {
                "unique_ports_60s": w10_ports,
                "unique_destinations_60s": w10_destinations,
                "source_syn_probes_60s": source_syns,
                "flow_connection_attempts": connection_attempts,
                "rst_ratio": round(rst_ratio, 4),
                "syn_only_ratio": round(syn_only_ratio, 4),
                "scan_score": round(score, 4),
            }

            limitations = []
            visibility = features.get("visibility", "UNKNOWN")
            if visibility == "UNIDIRECTIONAL_S2D":
                limitations.append("Only outbound scan probes visible")

            alerts.append(AlertCandidate(
                threat_class=ThreatClass.PORT_SCAN,
                confidence=round(confidence, 4),
                severity=self._compute_severity(confidence, traffic_impact=0.4),
                detector=self.name,
                evidence=evidence,
                flow_id=features.get("flow_id"),
                source_ip=features.get("scan_source_ip") or features.get("src_ip"),
                destination_ip=features.get("dst_ip"),
                visibility=visibility,
                limitations=limitations,
            ))

        return alerts
