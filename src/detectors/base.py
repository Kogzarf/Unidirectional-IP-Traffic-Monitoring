"""Base detector interface — all detectors implement this."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Optional


class ThreatClass(str, enum.Enum):
    BENIGN = "BENIGN"
    DDOS = "DDOS"
    PORT_SCAN = "PORT_SCAN"
    C2_BEACON = "C2_BEACON"
    DNS_TUNNEL = "DNS_TUNNEL"
    DGA = "DGA"
    ENCRYPTED_ANOMALY = "ENCRYPTED_ANOMALY"
    EXFILTRATION = "EXFILTRATION"
    HOST_DISCOVERY = "HOST_DISCOVERY"
    ARP_SPOOFING = "ARP_SPOOFING"
    IP_SPOOFING = "IP_SPOOFING"
    LATERAL_MOVEMENT = "LATERAL_MOVEMENT"


class Severity(str, enum.Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class AlertCandidate:
    """A candidate alert produced by a detector."""

    threat_class: ThreatClass
    confidence: float  # 0.0 to 1.0
    severity: Severity
    detector: str  # Name of the detector that produced this
    evidence: dict[str, Any] = field(default_factory=dict)
    flow_id: Optional[str] = None
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    visibility: Optional[str] = None
    payload_inspected: bool = False
    limitations: list[str] = field(default_factory=list)
    timestamp: Optional[float] = None  # capture/event time, not wall-clock


class BaseDetector:
    """Abstract base class for all detectors.

    Each detector implements detect() which receives feature dicts
    and returns zero or more AlertCandidates.
    """

    name: str = "base"
    threat_class: ThreatClass = ThreatClass.BENIGN

    # Telemetry metadata surfaced by the backend so operators can tell which
    # detectors are applicable to the current capture.
    data_source: str = "flow_metadata"
    requires_l2: bool = False
    observes_packets: bool = False
    observes_l2: bool = False
    flow_based: bool = True

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        """Run detection on a feature dict. Return alert candidates."""
        raise NotImplementedError

    def observe_packet(self, event: Any) -> list[AlertCandidate]:
        """Observe a single IP packet when packet-level evidence is required."""
        return []

    def observe_l2(self, frame: Any) -> list[AlertCandidate]:
        """Observe a Layer 2 ARP frame when ARP evidence is required."""
        return []

    def reset(self) -> None:
        """Clear detector state between independent capture runs."""
        return None

    def _compute_severity(self, confidence: float, traffic_impact: float = 0.5) -> Severity:
        """Compute severity from confidence and traffic impact."""
        score = confidence * 60 + traffic_impact * 40
        if score >= 75:
            return Severity.CRITICAL
        elif score >= 50:
            return Severity.HIGH
        elif score >= 25:
            return Severity.MEDIUM
        else:
            return Severity.LOW
