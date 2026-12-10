"""Alert schema — §26 of blueprint.

Structured JSON alert format with timestamp, flow ID, threat class,
confidence, severity, and evidence.
"""

from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field


class AlertEvent(BaseModel):
    """Structured alert — every detection produces one of these."""

    alert_id: str = Field(description="Unique alert identifier")
    timestamp: float = Field(description="Alert creation timestamp (epoch seconds)")
    recorded_at: float = Field(
        default_factory=time.time,
        description="Time UniShield recorded the alert, used for activity-log ordering",
    )
    flow_id: str | None = Field(default=None, description="Flow that triggered the alert")
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    threat_class: str = Field(description="Threat category")
    severity: str = Field(description="LOW, MEDIUM, HIGH, CRITICAL")
    confidence: float = Field(ge=0.0, le=1.0, description="Model confidence score")
    detector: str = Field(description="Name of the detector")
    evidence: dict[str, Any] = Field(default_factory=dict, description="Supporting evidence")
    incident_id: str | None = Field(default=None, description="Correlated incident ID")
    visibility: str | None = Field(default=None, description="Traffic visibility")
    payload_inspected: bool = Field(default=False, description="Always False — no decryption")
    limitations: list[str] = Field(default_factory=list, description="Known limitations")
    occurrence_count: int = Field(default=1, description="How many times seen in this incident")

    model_config = {"frozen": True}
