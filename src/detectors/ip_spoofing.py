"""IP spoofing detector — conflicting Layer 2 source bindings.

On a local Ethernet segment every IP packet carries the sender's Ethernet
source MAC. If the same IPv4 address is observed with two or more distinct
unicast source MACs inside a short window, at least one sender is using an
address that is not its own (or a MAC virtualization/failover event occurred).
The detector alerts only on that conflict; an unfamiliar source address by
itself is never treated as spoofed.

Raw-IP captures and routed traffic do not expose the original sender MAC, so
this detector reports no evidence for them instead of guessing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass
from src.detectors.common import (
    as_str_list,
    clamp_confidence,
    ip_in_networks,
    is_usable_unicast_mac,
    matches_entries,
    normalize_mac,
    parse_networks,
)

LIMITATIONS = [
    "Requires Ethernet capture with source MAC visibility; raw-IP and routed captures are not conclusive.",
    "A MAC/IP conflict is strong local evidence but does not prove packets were accepted downstream.",
    "HA failover, VRRP/HSRP, proxy ARP, MAC virtualization and NAT can produce multiple MACs for one IP; allowlist them.",
    "Spoofing by an off-subnet sender may not be visible at this monitoring point at all.",
]


@dataclass
class _Binding:
    mac: str
    count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0


@dataclass
class _IPBindings:
    macs: dict[str, _Binding] = field(default_factory=dict)


class IPSpoofingDetector(BaseDetector):
    """Detects one IPv4 address claimed by multiple Ethernet source MACs."""

    name = "ip_spoofing_v1"
    threat_class = ThreatClass.IP_SPOOFING
    data_source = "ethernet"
    requires_l2 = True
    observes_packets = True
    flow_based = False

    def __init__(
        self,
        local_cidrs: list[str] | None = None,
        window_seconds: float = 60.0,
        binding_ttl_seconds: float = 300.0,
        min_distinct_macs: int = 2,
        min_observations: int = 4,
        min_conflict_span_seconds: float = 1.0,
        allowlist_ips: list[str] | None = None,
        allowlist_macs: list[str] | None = None,
        protected_bindings: list[dict[str, str]] | None = None,
        alert_cooldown_seconds: float = 60.0,
        max_tracked_ips: int = 50000,
    ):
        configured_cidrs = as_str_list(local_cidrs)
        if not configured_cidrs:
            configured_cidrs = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        self.local_networks = parse_networks(configured_cidrs)
        self.window_seconds = max(1.0, float(window_seconds))
        self.binding_ttl_seconds = max(self.window_seconds, float(binding_ttl_seconds))
        self.min_distinct_macs = max(2, int(min_distinct_macs))
        self.min_observations = max(2, int(min_observations))
        self.min_conflict_span_seconds = max(0.0, float(min_conflict_span_seconds))
        self.allowlist_ips = as_str_list(allowlist_ips)
        self.allowlist_macs = {
            mac for mac in (normalize_mac(value) for value in as_str_list(allowlist_macs)) if mac
        }
        self.alert_cooldown_seconds = max(0.0, float(alert_cooldown_seconds))
        self.max_tracked_ips = max(100, int(max_tracked_ips))

        self._expected_macs: dict[str, str] = {}
        for item in protected_bindings or []:
            if not isinstance(item, dict):
                continue
            ip = str(item.get("ip", "")).strip()
            mac = normalize_mac(item.get("mac"))
            if ip and mac:
                self._expected_macs[ip] = mac

        self._bindings: dict[str, _IPBindings] = {}
        self._last_alert: dict[str, float] = {}

    def observe_packet(self, event: Any) -> list[AlertCandidate]:
        l2 = getattr(event, "l2", None)
        if l2 is None:
            return []
        src_ip = str(getattr(event, "src_ip", "") or "")
        src_mac = normalize_mac(getattr(l2, "src_mac", None))
        if not src_ip or not is_usable_unicast_mac(src_mac):
            return []
        if not ip_in_networks(src_ip, self.local_networks):
            return []
        if matches_entries(src_ip, self.allowlist_ips) or src_mac in self.allowlist_macs:
            return []

        now = float(getattr(event, "ts", 0.0) or 0.0)
        state = self._bindings.setdefault(src_ip, _IPBindings())
        binding = state.macs.get(src_mac)
        if binding is None:
            binding = _Binding(mac=src_mac, first_seen=now, last_seen=now)
            state.macs[src_mac] = binding
        binding.count += 1
        binding.last_seen = max(binding.last_seen, now)
        self._prune_state(state, now)

        expected = self._expected_macs.get(src_ip)
        if expected:
            if src_mac == expected:
                return []
            if binding.count < self.min_observations:
                return []

        if len(state.macs) < self.min_distinct_macs:
            return []
        total = sum(item.count for item in state.macs.values())
        if total < self.min_observations:
            return []

        spans = [item.last_seen - item.first_seen for item in state.macs.values()]
        if max(spans) < self.min_conflict_span_seconds:
            return []
        if self._cooling_down(src_ip, now):
            return []

        macs = sorted(state.macs)
        extra_macs = len(macs) - self.min_distinct_macs
        confidence = clamp_confidence(
            0.55
            + 0.07 * min(extra_macs, 4)
            + 0.03 * min(total - self.min_observations, 5)
            + (0.15 if expected else 0.0)
        )
        return [
            AlertCandidate(
                threat_class=self.threat_class,
                confidence=confidence,
                severity=self._compute_severity(confidence, traffic_impact=0.65),
                detector=self.name,
                evidence={
                    "evidence_path": "ethernet_src_mac",
                    "claimed_ip": src_ip,
                    "source_macs": macs[:5],
                    "distinct_source_macs": len(macs),
                    "observations": total,
                    "window_seconds": self.window_seconds,
                    "threshold_distinct_macs": self.min_distinct_macs,
                    "threshold_observations": self.min_observations,
                    "expected_mac": expected,
                    "first_seen": min(item.first_seen for item in state.macs.values()),
                    "last_seen": max(item.last_seen for item in state.macs.values()),
                },
                flow_id=None,
                source_ip=src_ip,
                destination_ip=str(getattr(event, "dst_ip", "") or "") or None,
                source_port=getattr(event, "src_port", None),
                destination_port=getattr(event, "dst_port", None),
                protocol=str(getattr(getattr(event, "protocol", None), "value", "") or "") or None,
                visibility="L2_ETHERNET",
                payload_inspected=False,
                limitations=LIMITATIONS,
                timestamp=now,
            )
        ]

    def _prune_state(self, state: _IPBindings, now: float) -> None:
        cutoff = now - self.binding_ttl_seconds
        stale = [mac for mac, item in state.macs.items() if item.last_seen < cutoff]
        for mac in stale:
            state.macs.pop(mac, None)

        if len(self._bindings) > self.max_tracked_ips:
            oldest_ip = min(
                self._bindings,
                key=lambda ip: max(
                    (item.last_seen for item in self._bindings[ip].macs.values()),
                    default=0.0,
                ),
            )
            self._bindings.pop(oldest_ip, None)

    def _cooling_down(self, key: str, now: float) -> bool:
        last = self._last_alert.get(key)
        if last is not None and now - last < self.alert_cooldown_seconds:
            return True
        self._last_alert[key] = now
        return False

    def reset(self) -> None:
        self._bindings.clear()
        self._last_alert.clear()
