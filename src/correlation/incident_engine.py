"""Correlation engine — §28, §57, §58 of blueprint.

Groups related alerts under incident IDs, applies cooldown deduplication,
and manages incident states.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Optional

from src.detectors.base import AlertCandidate, Severity


@dataclass
class Incident:
    """A correlated incident grouping related alerts."""

    incident_id: str
    alerts: list[dict[str, Any]] = field(default_factory=list)
    first_seen: float = 0.0
    last_seen: float = 0.0
    state: str = "NEW"  # NEW, ACTIVE, ESCALATED, RESOLVED, CLOSED
    threat_classes: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    peak_severity: Severity = Severity.LOW
    occurrence_count: int = 0

    def add_alert(self, alert: dict[str, Any]) -> None:
        self.alerts.append(alert)
        self.occurrence_count += 1
        ts = alert.get("timestamp", time.time())
        if self.first_seen == 0 or ts < self.first_seen:
            self.first_seen = ts
        if ts > self.last_seen:
            self.last_seen = ts
        self.threat_classes.add(alert.get("threat_class", "UNKNOWN"))
        source_ip = alert.get("source_ip")
        if source_ip:
            self.sources.add(str(source_ip))
        severity_order = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
        alert_sev = Severity(alert.get("severity", "LOW"))
        if severity_order.get(alert_sev, 0) > severity_order.get(self.peak_severity, 0):
            self.peak_severity = alert_sev
        if self.state == "NEW":
            self.state = "ACTIVE"


class DeduplicationManager:
    """Alert deduplication using suppression keys and cooldowns."""

    def __init__(self, cooldown_seconds: float = 30.0):
        self.cooldown_seconds = cooldown_seconds
        self._last_alert: dict[str, float] = {}  # key -> last alert timestamp

    def should_suppress(self, alert: AlertCandidate) -> bool:
        """Check if this alert should be suppressed (duplicate within cooldown).

        Uses the capture/event timestamp when available so replaying a PCAP
        at high speed does not collapse the whole capture into a single
        wall-clock cooldown window.
        """
        key = self._make_key(alert)
        now = alert.timestamp if alert.timestamp is not None else time.time()
        last = self._last_alert.get(key, 0)
        if now - last < self.cooldown_seconds:
            return True
        self._last_alert[key] = now
        return False

    def _make_key(self, alert: AlertCandidate) -> str:
        return f"{alert.threat_class.value}:{alert.source_ip}:{alert.destination_ip}:{alert.detector}"


class CorrelationEngine:
    """Groups related alerts into incidents and manages deduplication."""

    def __init__(
        self,
        cooldown_seconds: float = 30.0,
        correlation_window_seconds: float = 300.0,
    ):
        self.dedup = DeduplicationManager(cooldown_seconds)
        self.correlation_window = correlation_window_seconds
        self._incidents: dict[str, Incident] = {}
        self._incident_counter = 0

    def process_alert(self, alert: AlertCandidate) -> Optional[dict[str, Any]]:
        """Process an alert candidate. Returns the final alert dict or None if suppressed."""
        if self.dedup.should_suppress(alert):
            return None

        alert_dict = self._candidate_to_dict(alert)

        # Find or create incident
        incident_id = self._find_or_create_incident(alert)
        alert_dict["incident_id"] = incident_id

        incident = self._incidents[incident_id]
        incident.add_alert(alert_dict)

        return alert_dict

    def _candidate_to_dict(self, alert: AlertCandidate) -> dict[str, Any]:
        return {
            "threat_class": alert.threat_class.value,
            "confidence": alert.confidence,
            "severity": alert.severity.value,
            "detector": alert.detector,
            "evidence": alert.evidence,
            "flow_id": alert.flow_id,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "source_port": alert.source_port,
            "destination_port": alert.destination_port,
            "protocol": alert.protocol,
            "visibility": alert.visibility,
            "payload_inspected": alert.payload_inspected,
            "limitations": alert.limitations,
            "timestamp": alert.timestamp if alert.timestamp is not None else time.time(),
        }

    def _find_or_create_incident(self, alert: AlertCandidate) -> str:
        """Find an existing incident or create a new one."""
        now = alert.timestamp if alert.timestamp is not None else time.time()

        # Check for existing incidents within correlation window
        for iid, incident in self._incidents.items():
            if now - incident.last_seen > self.correlation_window:
                continue
            # Same source IP suggests related activity
            if alert.source_ip and str(alert.source_ip) in incident.sources:
                return iid

        # Create new incident
        self._incident_counter += 1
        iid = f"INC-{self._incident_counter:06d}"
        self._incidents[iid] = Incident(incident_id=iid)
        return iid

    def get_incidents(self) -> list[Incident]:
        return list(self._incidents.values())

    def get_incident(self, incident_id: str) -> Optional[Incident]:
        return self._incidents.get(incident_id)
