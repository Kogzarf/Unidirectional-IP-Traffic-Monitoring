"""Unified detection pipeline shared by replay, live capture and CLI.

The pipeline owns the flow manager, detectors, alert manager and run
statistics. Both the FastAPI backend and the command-line tool feed
PacketEvents through this class so replay and live traffic behave the
same way.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from src.alerts.manager import AlertManager
from src.alerts.schema import AlertEvent
from src.config import (
    flow_settings,
    get_config,
    thresholds,
    window_sizes,
)
from src.correlation.incident_engine import CorrelationEngine
from src.detectors.base import AlertCandidate, BaseDetector
from src.detectors.c2 import C2BeaconDetector
from src.detectors.ddos import SYNFloodDetector, UDPFloodDetector
from src.detectors.arp_spoofing import ARPSpoofingDetector
from src.detectors.dga import DGADetector
from src.detectors.dns_tunnel import DNSTunnelDetector
from src.detectors.encrypted import EncryptedAnomalyDetector
from src.detectors.exfiltration import ExfiltrationDetector
from src.detectors.host_discovery import HostDiscoveryDetector
from src.detectors.ip_spoofing import IPSpoofingDetector
from src.detectors.lateral_movement import LateralMovementDetector
from src.detectors.scanning import PortScanDetector
from src.features.pipeline import extract_features
from src.flows.flow import FlowState
from src.flows.flow_manager import FlowManager
from src.packets.schema import ARPFrame, PacketEvent

logger = logging.getLogger(__name__)


@dataclass
class PipelineStats:
    """Counters describing one capture/replay run."""

    packets: int = 0
    bytes: int = 0
    arp_frames: int = 0
    ethernet_frames: int = 0
    flows_created: int = 0
    flows_closed: int = 0
    alerts: int = 0
    first_event_ts: float = 0.0
    last_event_ts: float = 0.0
    started_at: float = field(default_factory=time.time)
    error: str | None = None

    @property
    def elapsed(self) -> float:
        if self.last_event_ts > self.first_event_ts:
            return self.last_event_ts - self.first_event_ts
        return max(0.0, time.time() - self.started_at)

    @property
    def packets_per_second(self) -> float:
        elapsed = self.elapsed
        return self.packets / elapsed if elapsed > 0 else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "packets": self.packets,
            "bytes": self.bytes,
            "arp_frames": self.arp_frames,
            "ethernet_frames": self.ethernet_frames,
            "flows_created": self.flows_created,
            "flows_closed": self.flows_closed,
            "alerts": self.alerts,
            "first_event_ts": self.first_event_ts,
            "last_event_ts": self.last_event_ts,
            "elapsed": round(self.elapsed, 2),
            "packets_per_second": round(self.packets_per_second, 1),
            "error": self.error,
        }


def build_detectors() -> list[BaseDetector]:
    """Build all rule detectors using thresholds from config/thresholds.yaml."""
    th = thresholds()

    syn = th.get("syn_flood", {})
    udp = th.get("udp_flood", {})
    scan = th.get("port_scan", {})
    c2 = th.get("c2_beacon", {})
    dns = th.get("dns_tunnel", {})
    dga = th.get("dga", {})
    exfil = th.get("exfiltration", {})
    discovery = th.get("host_discovery", {})
    arp_spoof = th.get("arp_spoofing", {})
    ip_spoof = th.get("ip_spoofing", {})
    lateral = th.get("lateral_movement", {})

    return [
        SYNFloodDetector(
            syn_rate_threshold=float(syn.get("syn_packets_per_second", 500)),
            syn_ack_ratio_max=float(syn.get("syn_ack_ratio_max", 0.1)),
            unique_sources_min=int(syn.get("unique_sources_min", 5)),
        ),
        UDPFloodDetector(
            udp_rate_threshold=float(udp.get("udp_packets_per_second", 300)),
            unique_sources_min=int(udp.get("unique_sources_min", 5)),
        ),
        PortScanDetector(
            unique_ports_threshold=int(scan.get("unique_ports", 25)),
            unique_hosts_threshold=int(scan.get("unique_hosts", 10)),
            attempts_threshold=int(scan.get("attempts", 50)),
        ),
        C2BeaconDetector(
            min_connections=int(c2.get("min_connections", 5)),
            cv_max=float(c2.get("cv_max", 0.2)),
            periodicity_threshold=float(c2.get("periodicity_threshold", 0.6)),
        ),
        DNSTunnelDetector(
            long_query_ratio_min=float(dns.get("long_query_ratio_min", 0.3)),
            query_count_min=int(dns.get("query_count_min", 5)),
            entropy_min=float(dns.get("entropy_min", 3.3)),
        ),
        DGADetector(
            high_nxdomain_ratio=float(dga.get("nxdomain_ratio_min", 0.5)),
            min_query_count=int(dga.get("min_query_count", 10)),
            entropy_min=float(dga.get("entropy_min", 3.2)),
            unique_domains_min=int(dga.get("unique_nxdomains_min", 5)),
        ),
        EncryptedAnomalyDetector(),
        ExfiltrationDetector(
            outbound_ratio_threshold=float(exfil.get("outbound_ratio_threshold", 5.0)),
            volume_threshold_bytes=int(exfil.get("volume_bytes_threshold", 1_000_000)),
            unidirectional_volume_multiplier=float(
                exfil.get("unidirectional_volume_multiplier", 2.0)
            ),
        ),
        HostDiscoveryDetector(
            unique_hosts_min=int(discovery.get("unique_hosts_min", 15)),
            window_seconds=float(discovery.get("window_seconds", 60.0)),
            max_packets_per_host=int(discovery.get("max_packets_per_host", 3)),
            max_bytes_per_host=int(discovery.get("max_bytes_per_host", 1200)),
            probe_ratio_min=float(discovery.get("probe_ratio_min", 0.8)),
            arp_unique_targets_min=int(discovery.get("arp_unique_targets_min", 15)),
            arp_window_seconds=float(discovery.get("arp_window_seconds", 60.0)),
            allowlist_sources=discovery.get("allowlist_sources", []),
            allowlist_destinations=discovery.get("allowlist_destinations", []),
            allowlist_macs=discovery.get("allowlist_macs", []),
            alert_cooldown_seconds=float(discovery.get("alert_cooldown_seconds", 60.0)),
        ),
        ARPSpoofingDetector(
            window_seconds=float(arp_spoof.get("window_seconds", 60.0)),
            binding_ttl_seconds=float(arp_spoof.get("binding_ttl_seconds", 600.0)),
            min_conflicting_replies=int(arp_spoof.get("min_conflicting_replies", 2)),
            min_baseline_observations=int(
                arp_spoof.get("min_baseline_observations", 1)
            ),
            allowlist_ips=arp_spoof.get("allowlist_ips", []),
            allowlist_macs=arp_spoof.get("allowlist_macs", []),
            alert_cooldown_seconds=float(arp_spoof.get("alert_cooldown_seconds", 60.0)),
        ),
        IPSpoofingDetector(
            local_cidrs=ip_spoof.get("local_cidrs", []),
            window_seconds=float(ip_spoof.get("window_seconds", 60.0)),
            binding_ttl_seconds=float(ip_spoof.get("binding_ttl_seconds", 300.0)),
            min_distinct_macs=int(ip_spoof.get("min_distinct_macs", 2)),
            min_observations=int(ip_spoof.get("min_observations", 4)),
            min_conflict_span_seconds=float(
                ip_spoof.get("min_conflict_span_seconds", 1.0)
            ),
            allowlist_ips=ip_spoof.get("allowlist_ips", []),
            allowlist_macs=ip_spoof.get("allowlist_macs", []),
            protected_bindings=ip_spoof.get("protected_bindings", []),
            alert_cooldown_seconds=float(ip_spoof.get("alert_cooldown_seconds", 60.0)),
        ),
        LateralMovementDetector(
            internal_cidrs=lateral.get("internal_cidrs", []),
            service_ports=lateral.get("service_ports"),
            unique_internal_hosts_min=int(lateral.get("unique_internal_hosts_min", 5)),
            min_successful_connections=int(
                lateral.get("min_successful_connections", 3)
            ),
            success_ratio_min=float(lateral.get("success_ratio_min", 0.6)),
            max_distinct_service_ports=int(
                lateral.get("max_distinct_service_ports", 3)
            ),
            window_seconds=float(lateral.get("window_seconds", 300.0)),
            allowlist_sources=lateral.get("allowlist_sources", []),
            allowlist_destinations=lateral.get("allowlist_destinations", []),
            alert_cooldown_seconds=float(lateral.get("alert_cooldown_seconds", 60.0)),
        ),
    ]


class DetectionPipeline:
    """Flow -> features -> detectors -> alerts -> correlation."""

    def __init__(
        self,
        alert_manager: AlertManager | None = None,
        detectors: list[BaseDetector] | None = None,
        sweep_interval_seconds: float = 1.0,
        on_alert: Callable[[AlertEvent], None] | None = None,
        on_flow_closed: Callable[[FlowState, dict[str, Any]], None] | None = None,
        on_packet_observed: Callable[[PacketEvent, FlowState | None], None] | None = None,
    ):
        cfg = get_config()
        flow_cfg = flow_settings()
        dedup_cfg = cfg.get("thresholds", {}).get("dedup", {})

        if alert_manager is None:
            alert_manager = AlertManager(
                correlation_engine=CorrelationEngine(
                    cooldown_seconds=float(dedup_cfg.get("cooldown_seconds", 10.0))
                )
            )
        self.alert_manager = alert_manager
        if on_alert is not None:
            self.alert_manager.register_callback(on_alert)
        self.on_flow_closed = on_flow_closed
        self.on_packet_observed = on_packet_observed

        self.detectors = detectors if detectors is not None else build_detectors()
        self._flow_detectors = [
            detector for detector in self.detectors if detector.flow_based
        ]
        self._packet_observers = [
            detector for detector in self.detectors if detector.observes_packets
        ]
        self._l2_observers = [
            detector for detector in self.detectors if detector.observes_l2
        ]
        self.flow_manager = FlowManager(
            idle_timeout=float(flow_cfg.get("idle_timeout_seconds", 60.0)),
            max_duration=float(flow_cfg.get("max_duration_seconds", 3600.0)),
            max_flows=int(flow_cfg.get("max_flows_memory", 1_000_000)),
            window_sizes=window_sizes(),
            on_flow_closed=self._on_flow_closed,
        )
        self.sweep_interval = sweep_interval_seconds
        self.stats = PipelineStats()
        self._last_sweep_ts: float | None = None
        self._pending_alerts: list[AlertEvent] = []

    # ------------------------------------------------------------------
    # Event handling
    # ------------------------------------------------------------------
    def process_event(self, event: PacketEvent | ARPFrame) -> list[AlertEvent]:
        """Feed one IP packet or ARP frame through the pipeline.

        ARP frames are routed to Layer 2 detectors only. They never create IP
        flows or contribute to IP packet/byte counters.
        """
        if isinstance(event, ARPFrame):
            return self.process_l2_observation(event)

        self._pending_alerts = []
        self.stats.packets += 1
        self.stats.bytes += event.length
        if event.l2 is not None:
            self.stats.ethernet_frames += 1
        if self.stats.first_event_ts == 0.0 or event.ts < self.stats.first_event_ts:
            self.stats.first_event_ts = event.ts
        self.stats.last_event_ts = max(self.stats.last_event_ts, event.ts)

        for detector in self._packet_observers:
            try:
                candidates = detector.observe_packet(event)
            except Exception:
                logger.exception("Packet observer %s failed", detector.name)
                continue
            for candidate in candidates:
                self._submit(candidate, {}, event.ts)

        flow = self.flow_manager.process_packet(event)
        if flow is not None:
            self._detect_flow(flow, event.ts)

        if self.on_packet_observed is not None:
            try:
                self.on_packet_observed(event, flow)
            except Exception:
                logger.exception("Packet-observed callback failed")

        if (
            self._last_sweep_ts is None
            or event.ts - self._last_sweep_ts >= self.sweep_interval
        ):
            self._last_sweep_ts = event.ts
            self._sweep_active_flows(event.ts)

        return list(self._pending_alerts)

    def process_l2_observation(self, frame: ARPFrame) -> list[AlertEvent]:
        """Feed one Layer 2 ARP frame to the ARP/L2 detection path."""
        self._pending_alerts = []
        self.stats.arp_frames += 1
        if self.stats.first_event_ts == 0.0 or frame.ts < self.stats.first_event_ts:
            self.stats.first_event_ts = frame.ts
        self.stats.last_event_ts = max(self.stats.last_event_ts, frame.ts)

        for detector in self._l2_observers:
            try:
                candidates = detector.observe_l2(frame)
            except Exception:
                logger.exception("Layer 2 observer %s failed", detector.name)
                continue
            for candidate in candidates:
                self._submit(candidate, {}, frame.ts)

        return list(self._pending_alerts)

    def tick(self, now_ts: float) -> list[AlertEvent]:
        """Periodic housekeeping for live captures (no packet required)."""
        self._pending_alerts = []
        self.flow_manager.check_timeouts(now_ts)
        self._sweep_active_flows(now_ts)
        return list(self._pending_alerts)

    def finalize(self) -> list[AlertEvent]:
        """Close all remaining flows and detect on their final state."""
        self._pending_alerts = []
        self.flow_manager.close_all()
        self._sweep_active_flows(self.stats.last_event_ts or time.time())
        return list(self._pending_alerts)

    def _sweep_active_flows(self, ts: float) -> None:
        for flow in self.flow_manager.get_active_flows():
            self._detect_flow(flow, ts)

    def _on_flow_closed(self, flow: FlowState) -> None:
        self.stats.flows_closed += 1
        event_ts = self.stats.last_event_ts or flow.stats.last_seen
        features = extract_features(flow, self.flow_manager.window_manager, ts=event_ts)
        self._detect_features(features, event_ts)
        if self.on_flow_closed is not None:
            try:
                self.on_flow_closed(flow, features)
            except Exception:
                logger.exception("Closed-flow callback failed for %s", flow.flow_id)

    def _detect_flow(self, flow: FlowState, event_ts: float) -> None:
        features = extract_features(
            flow,
            self.flow_manager.window_manager,
            ts=event_ts,
        )
        self._detect_features(features, event_ts)

    def _detect_features(self, features: dict[str, Any], event_ts: float) -> None:
        """Run flow-based detectors over an already extracted feature record."""
        for detector in self._flow_detectors:
            try:
                candidates = detector.detect(features)
            except Exception:
                logger.exception("Detector %s failed", detector.name)
                continue
            for candidate in candidates:
                self._submit(candidate, features, event_ts)

    def _submit(self, candidate: AlertCandidate, features: dict[str, Any], event_ts: float) -> None:
        if candidate.timestamp is None:
            candidate.timestamp = event_ts or features.get("last_seen") or time.time()
        if candidate.source_port is None:
            candidate.source_port = features.get("src_port")
        if candidate.destination_port is None:
            candidate.destination_port = features.get("dst_port")
        if candidate.protocol is None:
            candidate.protocol = features.get("protocol")

        alert = self.alert_manager.process_candidate(candidate)
        if alert is not None:
            self.stats.alerts += 1
            self._pending_alerts.append(alert)

    # ------------------------------------------------------------------
    # Introspection
    # ------------------------------------------------------------------
    def traffic_summary(self) -> dict[str, Any]:
        fm = self.flow_manager
        return {
            "total_packets": self.stats.packets,
            "total_bytes": self.stats.bytes,
            "arp_frames": self.stats.arp_frames,
            "ethernet_frames": self.stats.ethernet_frames,
            "total_flows": fm.total_flows_created,
            "active_flows": fm.active_flow_count,
            "closed_flows": fm.total_flows_closed,
            "packets_per_second": round(self.stats.packets_per_second, 1),
            "elapsed_seconds": round(self.stats.elapsed, 1),
        }

    def telemetry_status(self) -> dict[str, Any]:
        """Describe whether each advanced detector had usable telemetry."""
        arp_available = self.stats.arp_frames > 0
        ethernet_available = self.stats.ethernet_frames > 0
        return {
            "arp_frames": self.stats.arp_frames,
            "ethernet_frames": self.stats.ethernet_frames,
            "arp_visibility": (
                "available" if arp_available else "unavailable_no_arp_telemetry"
            ),
            "ethernet_visibility": (
                "available" if ethernet_available else "unavailable_no_ethernet_telemetry"
            ),
            "notes": {
                "arp_spoofing_v1": (
                    "evaluated" if arp_available else "not evaluable without ARP frames"
                ),
                "ip_spoofing_v1": (
                    "evaluated"
                    if ethernet_available
                    else "not evaluable without Ethernet source MACs"
                ),
                "host_discovery_v1": "flow path always available; ARP path needs ARP frames",
                "lateral_movement_v1": "flow metadata only; success needs bidirectional visibility",
            },
        }

    def detector_details(self) -> list[dict[str, Any]]:
        return [
            {
                "name": detector.name,
                "threat_class": detector.threat_class.value,
                "data_source": detector.data_source,
                "requires_l2": detector.requires_l2,
            }
            for detector in self.detectors
        ]
