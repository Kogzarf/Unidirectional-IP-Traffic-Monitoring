"""Lateral movement detector — flow metadata only.

The detector looks for one internal host making successful connections to
multiple distinct internal hosts on a small set of remote-administration
service ports (SMB, RDP, SSH, WinRM, database ports by default) inside a time
window.

This is *flow metadata only*: the detector sees 5-tuples, TCP flags, timing
and directional visibility. It cannot see authentication, credential use,
command execution, file access or application success. "Successful" means a
reverse packet was observed (the flow was bidirectional), not that a login
succeeded.

Port scanning is intentionally a different shape: a scan touches many ports on
few hosts, while lateral movement touches many hosts on a few service ports.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any, Deque

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass
from src.detectors.common import (
    as_str_list,
    clamp_confidence,
    ip_in_networks,
    matches_entries,
    parse_networks,
)

DEFAULT_SERVICE_PORTS = [22, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986]

LIMITATIONS = [
    "Flow metadata only: authentication, credential use, command execution and file access are not observable.",
    "Bidirectional traffic is used as the success signal; it does not prove an application-level login succeeded.",
    "Unidirectional capture points cannot confirm success and therefore do not produce this alert.",
    "Administrative jump hosts, vulnerability scanners and backup systems must be allowlisted.",
]


@dataclass
class _TargetFlow:
    flow_id: str
    first_seen: float
    last_seen: float
    dst_ip: str
    dst_port: int
    successful: bool
    packet_count: int


class LateralMovementDetector(BaseDetector):
    """Detects internal fan-out to remote-administration service ports."""

    name = "lateral_movement_v1"
    threat_class = ThreatClass.LATERAL_MOVEMENT
    data_source = "flow_metadata"

    def __init__(
        self,
        internal_cidrs: list[str] | None = None,
        service_ports: list[int] | None = None,
        unique_internal_hosts_min: int = 5,
        min_successful_connections: int = 3,
        success_ratio_min: float = 0.6,
        max_distinct_service_ports: int = 3,
        window_seconds: float = 300.0,
        allowlist_sources: list[str] | None = None,
        allowlist_destinations: list[str] | None = None,
        alert_cooldown_seconds: float = 60.0,
        max_flows_per_source: int = 20000,
    ):
        configured_cidrs = as_str_list(internal_cidrs)
        if not configured_cidrs:
            configured_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        self.internal_networks = parse_networks(configured_cidrs)
        ports = service_ports if service_ports is not None else DEFAULT_SERVICE_PORTS
        self.service_ports = {int(port) for port in ports}
        self.unique_internal_hosts_min = max(2, int(unique_internal_hosts_min))
        self.min_successful_connections = max(1, int(min_successful_connections))
        self.success_ratio_min = max(0.0, min(1.0, float(success_ratio_min)))
        self.max_distinct_service_ports = max(1, int(max_distinct_service_ports))
        self.window_seconds = max(1.0, float(window_seconds))
        self.allowlist_sources = as_str_list(allowlist_sources)
        self.allowlist_destinations = as_str_list(allowlist_destinations)
        self.alert_cooldown_seconds = max(0.0, float(alert_cooldown_seconds))
        self.max_flows_per_source = max(100, int(max_flows_per_source))

        self._flows: dict[str, _TargetFlow] = {}
        self._sources: dict[str, Deque[_TargetFlow]] = {}
        self._last_alert: dict[str, float] = {}

    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        source_ip = str(features.get("original_src_ip") or features.get("src_ip") or "")
        destination_ip = str(
            features.get("original_dst_ip") or features.get("dst_ip") or ""
        )
        if not source_ip or not destination_ip or source_ip == destination_ip:
            return []
        if str(features.get("protocol") or "") != "TCP":
            return []
        if matches_entries(source_ip, self.allowlist_sources):
            return []
        dst_port = self._optional_int(
            features.get("original_dst_port") or features.get("dst_port")
        )
        if dst_port is None or dst_port not in self.service_ports:
            return []
        if matches_entries(destination_ip, self.allowlist_destinations):
            return []
        if not ip_in_networks(source_ip, self.internal_networks):
            return []
        if not ip_in_networks(destination_ip, self.internal_networks):
            return []

        flow_id = features.get("flow_id")
        if not flow_id:
            return []
        # Only a flow initiated by the source is relevant. A reply flow whose
        # first observed packet came from the target is not lateral fan-out.
        if int(features.get("syn_count") or 0) < 1:
            return []

        now = float(features.get("last_seen") or features.get("first_seen") or 0.0)
        successful = bool(features.get("is_bidirectional"))
        flow = self._flows.get(str(flow_id))
        if flow is None:
            flow = _TargetFlow(
                flow_id=str(flow_id),
                first_seen=float(features.get("first_seen") or now),
                last_seen=now,
                dst_ip=destination_ip,
                dst_port=dst_port,
                successful=successful,
                packet_count=int(features.get("packet_count") or 0),
            )
            self._flows[flow.flow_id] = flow
            bucket = self._sources.setdefault(source_ip, deque())
            bucket.append(flow)
            if len(bucket) > self.max_flows_per_source:
                evicted = bucket.popleft()
                self._flows.pop(evicted.flow_id, None)
        else:
            flow.last_seen = max(flow.last_seen, now)
            flow.successful = flow.successful or successful
            flow.packet_count = int(features.get("packet_count") or flow.packet_count)

        bucket = self._sources.get(source_ip)
        if not bucket:
            return []
        self._evict(bucket, now)
        if not bucket:
            self._sources.pop(source_ip, None)
            return []

        destinations = {item.dst_ip for item in bucket}
        ports = {item.dst_port for item in bucket}
        successes = [item for item in bucket if item.successful]
        if (
            len(destinations) < self.unique_internal_hosts_min
            or len(successes) < self.min_successful_connections
            or len(ports) > self.max_distinct_service_ports
        ):
            return []
        success_ratio = len(successes) / len(bucket)
        if success_ratio < self.success_ratio_min:
            return []
        if self._cooling_down(source_ip, now):
            return []

        confidence = clamp_confidence(
            0.55
            + 0.05 * min(len(destinations) - self.unique_internal_hosts_min + 1, 6)
            + 0.1 * success_ratio
        )
        return [
            AlertCandidate(
                threat_class=self.threat_class,
                confidence=confidence,
                severity=self._compute_severity(confidence, traffic_impact=0.7),
                detector=self.name,
                evidence={
                    "evidence_path": "flow_metadata",
                    "unique_internal_hosts": len(destinations),
                    "successful_connections": len(successes),
                    "total_connections": len(bucket),
                    "success_ratio": round(success_ratio, 3),
                    "service_ports": sorted(ports),
                    "window_seconds": self.window_seconds,
                    "threshold_unique_hosts": self.unique_internal_hosts_min,
                    "threshold_successful_connections": self.min_successful_connections,
                    "sample_destinations": sorted(destinations)[:10],
                    "success_signal": "bidirectional flow observed (not authentication)",
                },
                flow_id=flow.flow_id,
                source_ip=source_ip,
                destination_ip=destination_ip,
                source_port=self._optional_int(features.get("original_src_port")),
                destination_port=dst_port,
                protocol="TCP",
                visibility=str(features.get("visibility") or "UNKNOWN"),
                payload_inspected=False,
                limitations=LIMITATIONS,
                timestamp=now,
            )
        ]

    def _evict(self, bucket: Deque[_TargetFlow], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0].last_seen < cutoff:
            evicted = bucket.popleft()
            self._flows.pop(evicted.flow_id, None)

    def _cooling_down(self, key: str, now: float) -> bool:
        last = self._last_alert.get(key)
        if last is not None and now - last < self.alert_cooldown_seconds:
            return True
        self._last_alert[key] = now
        return False

    @staticmethod
    def _optional_int(value: Any) -> int | None:
        try:
            return int(value) if value is not None else None
        except (TypeError, ValueError):
            return None

    def reset(self) -> None:
        self._flows.clear()
        self._sources.clear()
        self._last_alert.clear()
