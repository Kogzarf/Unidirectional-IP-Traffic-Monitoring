"""Host discovery / network sweep detector.

Two independent evidence paths are evaluated:

1. **Flow metadata** — a source that sends many short ICMP echo or TCP SYN
   probes to distinct destination hosts inside a time window.
2. **ARP metadata** — a source that sends ARP requests for many distinct
   target addresses inside a time window. This path requires Layer 2 capture
   visibility.

Neither path treats a single unfamiliar source as hostile: the alert requires
fan-out across multiple destination hosts.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass
from src.detectors.common import (
    as_str_list,
    clamp_confidence,
    is_usable_unicast_mac,
    matches_entries,
    normalize_mac,
)

LIMITATIONS = [
    "Host discovery is inferred from destination fan-out in flow metadata; it does not prove intent.",
    "ARP-based discovery requires Ethernet/ARP visibility. Raw-IP or routed captures do not expose ARP.",
    "A short observation window can miss slow sweeps; raise window_seconds to trade latency for coverage.",
    "Legitimate inventory scanners and monitoring systems must be allowlisted.",
]


@dataclass
class _FlowProbe:
    flow_id: str
    first_seen: float
    last_seen: float
    dst_ip: str
    dst_port: int | None
    protocol: str
    packet_count: int
    byte_count: int
    syn_count: int
    ack_count: int
    icmp_echo_requests: int
    bidirectional: bool


class HostDiscoveryDetector(BaseDetector):
    """Detects network sweeping from flow and ARP fan-out evidence."""

    name = "host_discovery_v1"
    threat_class = ThreatClass.HOST_DISCOVERY
    data_source = "flow_metadata+arp"
    observes_l2 = True

    def __init__(
        self,
        unique_hosts_min: int = 15,
        window_seconds: float = 60.0,
        max_packets_per_host: int = 3,
        max_bytes_per_host: int = 1200,
        probe_ratio_min: float = 0.8,
        arp_unique_targets_min: int = 15,
        arp_window_seconds: float = 60.0,
        allowlist_sources: list[str] | None = None,
        allowlist_destinations: list[str] | None = None,
        allowlist_macs: list[str] | None = None,
        alert_cooldown_seconds: float = 60.0,
        max_flows_per_source: int = 20000,
    ):
        self.unique_hosts_min = max(2, int(unique_hosts_min))
        self.window_seconds = max(1.0, float(window_seconds))
        self.max_packets_per_host = max(1, int(max_packets_per_host))
        self.max_bytes_per_host = max(1, int(max_bytes_per_host))
        self.probe_ratio_min = max(0.0, min(1.0, float(probe_ratio_min)))
        self.arp_unique_targets_min = max(2, int(arp_unique_targets_min))
        self.arp_window_seconds = max(1.0, float(arp_window_seconds))
        self.allowlist_sources = as_str_list(allowlist_sources)
        self.allowlist_destinations = as_str_list(allowlist_destinations)
        self.allowlist_macs = {
            mac for mac in (normalize_mac(value) for value in as_str_list(allowlist_macs)) if mac
        }
        self.alert_cooldown_seconds = max(0.0, float(alert_cooldown_seconds))
        self.max_flows_per_source = max(100, int(max_flows_per_source))

        self._flows: dict[str, _FlowProbe] = {}
        self._sources: dict[str, deque[_FlowProbe]] = {}
        self._arp_sources: dict[str, deque[tuple[float, str]]] = {}
        self._arp_replies: dict[str, float] = {}
        self._last_alert: dict[str, float] = {}

    # ------------------------------------------------------------------
    # Flow-metadata path
    # ------------------------------------------------------------------
    def detect(self, features: dict[str, Any]) -> list[AlertCandidate]:
        source_ip = str(features.get("original_src_ip") or features.get("src_ip") or "")
        if not source_ip or source_ip in ("0.0.0.0", "::"):
            return []
        if matches_entries(source_ip, self.allowlist_sources):
            return []

        flow_id = features.get("flow_id")
        if not flow_id:
            return []

        now = float(features.get("last_seen") or features.get("first_seen") or 0.0)
        record = self._flows.get(str(flow_id))
        if record is None:
            record = _FlowProbe(
                flow_id=str(flow_id),
                first_seen=float(features.get("first_seen") or now),
                last_seen=now,
                dst_ip=str(
                    features.get("original_dst_ip") or features.get("dst_ip") or ""
                ),
                dst_port=self._optional_int(
                    features.get("original_dst_port") or features.get("dst_port")
                ),
                protocol=str(features.get("protocol") or ""),
                packet_count=int(features.get("packet_count") or 0),
                byte_count=int(features.get("byte_count") or 0),
                syn_count=int(features.get("syn_count") or 0),
                ack_count=int(features.get("ack_count") or 0),
                icmp_echo_requests=int(features.get("icmp_echo_requests") or 0),
                bidirectional=bool(features.get("is_bidirectional")),
            )
            self._flows[record.flow_id] = record
            bucket = self._sources.setdefault(source_ip, deque())
            bucket.append(record)
            if len(bucket) > self.max_flows_per_source:
                evicted = bucket.popleft()
                self._flows.pop(evicted.flow_id, None)
        else:
            record.last_seen = max(record.last_seen, now)
            record.packet_count = int(features.get("packet_count") or record.packet_count)
            record.byte_count = int(features.get("byte_count") or record.byte_count)
            record.syn_count = int(features.get("syn_count") or record.syn_count)
            record.ack_count = int(features.get("ack_count") or record.ack_count)
            record.icmp_echo_requests = int(
                features.get("icmp_echo_requests") or record.icmp_echo_requests
            )
            record.bidirectional = bool(features.get("is_bidirectional"))

        bucket = self._sources.get(source_ip)
        if not bucket:
            return []
        self._evict_flows(bucket, now)
        if not bucket:
            self._sources.pop(source_ip, None)
            return []

        probe_destinations: set[str] = set()
        answered_destinations: set[str] = set()
        probe_count = 0
        latest_record = None
        for item in bucket:
            if item.dst_ip and matches_entries(item.dst_ip, self.allowlist_destinations):
                continue
            if not self._probe_like(item):
                continue
            probe_count += 1
            probe_destinations.add(item.dst_ip)
            if item.bidirectional and item.dst_ip:
                answered_destinations.add(item.dst_ip)
            if latest_record is None or item.last_seen >= latest_record.last_seen:
                latest_record = item

        if (
            len(probe_destinations) < self.unique_hosts_min
            or probe_count == 0
            or probe_count / max(1, len(bucket)) < self.probe_ratio_min
            or latest_record is None
        ):
            return []
        if self._cooling_down(source_ip, now):
            return []

        confidence = clamp_confidence(
            0.55 + 0.02 * min(len(probe_destinations) - self.unique_hosts_min + 1, 10)
            + 0.1 * min(probe_count / max(1, len(bucket)), 1.0)
        )
        return [
            AlertCandidate(
                threat_class=self.threat_class,
                confidence=confidence,
                severity=self._compute_severity(confidence, traffic_impact=0.35),
                detector=self.name,
                evidence={
                    "evidence_path": "flow_metadata",
                    "unique_probe_destinations": len(probe_destinations),
                    "probe_flows": probe_count,
                    "observed_flows": len(bucket),
                    "probe_ratio": round(probe_count / max(1, len(bucket)), 3),
                    "window_seconds": self.window_seconds,
                    "threshold_unique_hosts": self.unique_hosts_min,
                    "sample_destinations": sorted(probe_destinations)[:10],
                    "assessment": "suspected_discovery",
                    "response_independent": True,
                    "answered_probe_destinations": len(answered_destinations),
                    "target_state": (
                        "confirmed_responsive"
                        if answered_destinations
                        else "unconfirmed"
                    ),
                },
                flow_id=latest_record.flow_id,
                source_ip=source_ip,
                destination_ip=latest_record.dst_ip or None,
                source_port=None,
                destination_port=latest_record.dst_port,
                protocol=latest_record.protocol or None,
                visibility=str(features.get("visibility") or "UNKNOWN"),
                payload_inspected=False,
                limitations=LIMITATIONS,
                timestamp=now,
            )
        ]

    def _probe_like(self, record: _FlowProbe) -> bool:
        if record.packet_count > self.max_packets_per_host:
            return False
        if record.byte_count > self.max_bytes_per_host:
            return False
        if record.protocol in ("ICMP", "ICMPV6"):
            return record.icmp_echo_requests > 0
        if record.protocol == "TCP":
            return record.syn_count > 0 and record.ack_count <= 1
        return False

    def _evict_flows(self, bucket: deque[_FlowProbe], now: float) -> None:
        cutoff = now - self.window_seconds
        while bucket and bucket[0].last_seen < cutoff:
            evicted = bucket.popleft()
            self._flows.pop(evicted.flow_id, None)

    # ------------------------------------------------------------------
    # ARP path
    # ------------------------------------------------------------------
    def observe_l2(self, frame: Any) -> list[AlertCandidate]:
        if getattr(frame, "operation", None) is None:
            return []
        operation = str(getattr(frame.operation, "value", frame.operation))
        now = float(getattr(frame, "ts", 0.0) or 0.0)

        if operation == "REPLY":
            reply_ip = str(getattr(frame, "src_ip", "") or "")
            if reply_ip and reply_ip not in ("0.0.0.0", "255.255.255.255", "::"):
                self._arp_replies[reply_ip] = now
                self._prune_arp_replies(now)
            return []
        if operation != "REQUEST":
            return []

        sender_ip = str(getattr(frame, "src_ip", "") or "")
        sender_mac = normalize_mac(getattr(frame, "sender_mac", None)) or normalize_mac(
            getattr(frame, "source_mac", None)
        )
        target_ip = str(getattr(frame, "dst_ip", "") or "")
        if not target_ip or target_ip in ("0.0.0.0", "255.255.255.255", "::"):
            return []
        if matches_entries(sender_ip, self.allowlist_sources):
            return []
        if matches_entries(target_ip, self.allowlist_destinations):
            return []
        if sender_mac and sender_mac in self.allowlist_macs:
            return []
        if not is_usable_unicast_mac(sender_mac):
            return []

        key = sender_mac or sender_ip
        if not key:
            return []
        bucket = self._arp_sources.setdefault(key, deque())
        bucket.append((now, target_ip))
        cutoff = now - self.arp_window_seconds
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        if len(self._arp_sources) > self.max_flows_per_source:
            empty = [name for name, entries in self._arp_sources.items() if not entries]
            for name in empty:
                self._arp_sources.pop(name, None)

        targets = {target for _, target in bucket}
        if len(targets) < self.arp_unique_targets_min:
            return []
        answered_targets = {
            target
            for target in targets
            if self._arp_replies.get(target, float("-inf")) >= cutoff
        }
        cooldown_key = f"arp:{key}"
        if self._cooling_down(cooldown_key, now):
            return []

        confidence = clamp_confidence(
            0.6 + 0.02 * min(len(targets) - self.arp_unique_targets_min + 1, 10)
        )
        return [
            AlertCandidate(
                threat_class=self.threat_class,
                confidence=confidence,
                severity=self._compute_severity(confidence, traffic_impact=0.35),
                detector=self.name,
                evidence={
                    "evidence_path": "arp",
                    "sender_mac": sender_mac,
                    "sender_ip": sender_ip or None,
                    "unique_targets": len(targets),
                    "arp_requests": len(bucket),
                    "window_seconds": self.arp_window_seconds,
                    "threshold_unique_targets": self.arp_unique_targets_min,
                    "sample_targets": sorted(targets)[:10],
                    "assessment": "suspected_discovery",
                    "response_independent": True,
                    "answered_targets": len(answered_targets),
                    "target_state": (
                        "confirmed_responsive"
                        if answered_targets
                        else "unconfirmed"
                    ),
                },
                flow_id=None,
                source_ip=sender_ip if sender_ip not in ("", "0.0.0.0", "::") else None,
                destination_ip=target_ip,
                source_port=None,
                destination_port=None,
                protocol="ARP",
                visibility="L2_ARP",
                payload_inspected=False,
                limitations=LIMITATIONS,
                timestamp=now,
            )
        ]

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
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

    def _prune_arp_replies(self, now: float) -> None:
        cutoff = now - self.arp_window_seconds
        stale = [ip for ip, seen in self._arp_replies.items() if seen < cutoff]
        for ip in stale:
            self._arp_replies.pop(ip, None)
        if len(self._arp_replies) > self.max_flows_per_source:
            oldest = min(self._arp_replies, key=self._arp_replies.get)
            self._arp_replies.pop(oldest, None)

    def reset(self) -> None:
        self._flows.clear()
        self._sources.clear()
        self._arp_sources.clear()
        self._arp_replies.clear()
        self._last_alert.clear()
