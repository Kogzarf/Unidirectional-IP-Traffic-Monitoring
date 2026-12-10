"""Alert manager — creates, deduplicates, and stores alerts."""

from __future__ import annotations

import logging
import uuid
from typing import Any, Optional

from src.alerts.schema import AlertEvent
from src.correlation.incident_engine import CorrelationEngine
from src.detectors.base import AlertCandidate

logger = logging.getLogger(__name__)

def _next_alert_id() -> str:
    """Return a process-independent identifier safe for persistent storage."""
    return f"ALR-{uuid.uuid4().hex[:16].upper()}"


class AlertManager:
    """Manages the lifecycle of alerts from detection to storage."""

    def __init__(
        self,
        correlation_engine: Optional[CorrelationEngine] = None,
        cooldown_seconds: float = 30.0,
    ):
        self.correlation = correlation_engine or CorrelationEngine(
            cooldown_seconds=cooldown_seconds,
        )
        self._alerts: list[AlertEvent] = []
        self._alert_callbacks: list = []

    def register_callback(self, callback) -> None:
        """Register a callback for new alerts (used by WebSocket)."""
        self._alert_callbacks.append(callback)

    def reset(self) -> None:
        """Clear stored alerts and correlation state (new capture run)."""
        self._alerts.clear()
        self.correlation = CorrelationEngine(
            cooldown_seconds=self.correlation.dedup.cooldown_seconds,
            correlation_window_seconds=self.correlation.correlation_window,
        )

    def process_candidate(self, candidate: AlertCandidate) -> Optional[AlertEvent]:
        """Process a detector's alert candidate.

        Returns an AlertEvent if the alert passes deduplication, None if suppressed.
        """
        alert_dict = self.correlation.process_alert(candidate)
        if alert_dict is None:
            return None

        alert = AlertEvent(
            alert_id=_next_alert_id(),
            timestamp=alert_dict["timestamp"],
            flow_id=alert_dict.get("flow_id"),
            source_ip=alert_dict.get("source_ip"),
            destination_ip=alert_dict.get("destination_ip"),
            source_port=alert_dict.get("source_port"),
            destination_port=alert_dict.get("destination_port"),
            protocol=alert_dict.get("protocol"),
            threat_class=alert_dict["threat_class"],
            severity=alert_dict["severity"],
            confidence=alert_dict["confidence"],
            detector=alert_dict["detector"],
            evidence=alert_dict.get("evidence", {}),
            incident_id=alert_dict.get("incident_id"),
            visibility=alert_dict.get("visibility"),
            payload_inspected=alert_dict.get("payload_inspected", False),
            limitations=alert_dict.get("limitations", []),
            occurrence_count=alert_dict.get("occurrence_count", 1),
        )

        self._alerts.append(alert)
        logger.info("Alert: %s | %s | %s | conf=%.2f",
                     alert.alert_id, alert.threat_class, alert.severity, alert.confidence)

        # Notify callbacks
        for cb in self._alert_callbacks:
            try:
                cb(alert)
            except Exception:
                logger.exception("Alert callback error")

        return alert

    def get_alerts(
        self,
        limit: int = 100,
        offset: int = 0,
        threat_class: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> list[AlertEvent]:
        """Retrieve alerts with optional filtering."""
        filtered = self._alerts
        if threat_class:
            filtered = [a for a in filtered if a.threat_class == threat_class]
        if severity:
            filtered = [a for a in filtered if a.severity == severity]
        return filtered[offset:offset + limit]

    def get_alert(self, alert_id: str) -> Optional[AlertEvent]:
        for alert in self._alerts:
            if alert.alert_id == alert_id:
                return alert
        return None

    def get_stats(self) -> dict[str, Any]:
        """Get alert statistics."""
        if not self._alerts:
            return {"total": 0}

        severity_counts = {}
        class_counts = {}
        for alert in self._alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1
            class_counts[alert.threat_class] = class_counts.get(alert.threat_class, 0) + 1

        return {
            "total": len(self._alerts),
            "by_severity": severity_counts,
            "by_threat_class": class_counts,
            "avg_confidence": sum(a.confidence for a in self._alerts) / len(self._alerts),
        }
