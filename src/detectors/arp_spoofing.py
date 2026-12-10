"""ARP poisoning detector — Layer 2 evidence only.

The detector watches ARP replies and tracks which MAC addresses claim each
sender protocol address. A poisoning signal requires a recent, previously
observed binding for the same IPv4 address to be contradicted by a different
MAC. A single MAC change is not enough: the conflicting MAC must send at least
``min_conflicting_replies`` replies inside the configured window.

This is evidence of a Layer 2 identity conflict, not proof that a victim's ARP
cache was successfully poisoned. Legitimate failover, VRRP/HSRP, proxy ARP and
MAC virtualization can produce similar observations and should be allowlisted.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque

from src.detectors.base import AlertCandidate, BaseDetector, ThreatClass
from src.detectors.common import (
    as_str_list,
    clamp_confidence,
    is_usable_unicast_mac,
    matches_entries,
    normalize_mac,
)

LIMITATIONS = [
    "ARP is Layer 2 only; captures without Ethernet/ARP frames cannot be evaluated.",
    "A conflicting ARP reply is strong evidence of impersonation but does not prove a cache was poisoned.",
    "VRRP/HSRP failover, proxy ARP, HA clusters and MAC virtualization can resemble poisoning; allowlist them.",
    "Only ARP sender/target fields are inspected; no payload or host state is visible.",
]


@dataclass
class _Claim:
    mac: str
    first_seen: float
    last_seen: float
    replies: int
    gratuitous_replies: int
    recent_replies: Deque[float] = field(default_factory=deque)

    def recent_count(self, now: float, window_seconds: float) -> int:
        cutoff = now - window_seconds
        while self.recent_replies and self.recent_replies[0] < cutoff:
            self.recent_replies.popleft()
        return len(self.recent_replies)


class ARPSpoofingDetector(BaseDetector):
    """Detects conflicting ARP claims for the same IPv4 address."""

    name = "arp_spoofing_v1"
    threat_class = ThreatClass.ARP_SPOOFING
    data_source = "arp"
    requires_l2 = True
    observes_l2 = True
    flow_based = False

    def __init__(
        self,
        window_seconds: float = 60.0,
        binding_ttl_seconds: float = 600.0,
        min_conflicting_replies: int = 2,
        min_baseline_observations: int = 1,
        allowlist_ips: list[str] | None = None,
        allowlist_macs: list[str] | None = None,
        alert_cooldown_seconds: float = 60.0,
        max_tracked_ips: int = 50000,
    ):
        self.window_seconds = max(1.0, float(window_seconds))
        self.binding_ttl_seconds = max(self.window_seconds, float(binding_ttl_seconds))
        self.min_conflicting_replies = max(1, int(min_conflicting_replies))
        self.min_baseline_observations = max(1, int(min_baseline_observations))
        self.allowlist_ips = as_str_list(allowlist_ips)
        self.allowlist_macs = {
            mac for mac in (normalize_mac(value) for value in as_str_list(allowlist_macs)) if mac
        }
        self.alert_cooldown_seconds = max(0.0, float(alert_cooldown_seconds))
        self.max_tracked_ips = max(100, int(max_tracked_ips))

        self._claims: dict[str, dict[str, _Claim]] = {}
        self._last_alert: dict[str, float] = {}

    def observe_l2(self, frame: Any) -> list[AlertCandidate]:
        operation = str(getattr(getattr(frame, "operation", None), "value", ""))
        if operation != "REPLY":
            return []

        claimed_ip = str(getattr(frame, "src_ip", "") or "")
        sender_mac = normalize_mac(getattr(frame, "sender_mac", None)) or normalize_mac(
            getattr(frame, "source_mac", None)
        )
        if not claimed_ip or claimed_ip in ("0.0.0.0", "255.255.255.255", "::"):
            return []
        if not is_usable_unicast_mac(sender_mac):
            return []
        if matches_entries(claimed_ip, self.allowlist_ips) or sender_mac in self.allowlist_macs:
            return []

        now = float(getattr(frame, "ts", 0.0) or 0.0)
        gratuitous = bool(getattr(frame, "gratuitous", False))
        claims = self._claims.setdefault(claimed_ip, {})
        self._prune_claims(claims)

        baseline = self._strongest_baseline(claims, sender_mac, now)
        claim = claims.get(sender_mac)
        if claim is None:
            claim = _Claim(
                mac=sender_mac,
                first_seen=now,
                last_seen=now,
                replies=0,
                gratuitous_replies=0,
            )
            claims[sender_mac] = claim
        claim.last_seen = max(claim.last_seen, now)
        claim.replies += 1
        claim.recent_replies.append(now)
        if gratuitous:
            claim.gratuitous_replies += 1

        recent_conflicts = claim.recent_count(now, self.window_seconds)
        if (
            baseline is None
            or recent_conflicts < self.min_conflicting_replies
            or now - baseline.last_seen > self.binding_ttl_seconds
        ):
            return []

        cooldown_key = f"{claimed_ip}:{sender_mac}"
        if self._cooling_down(cooldown_key, now):
            return []

        conflicting_replies = sum(
            item.recent_count(now, self.window_seconds)
            for mac, item in claims.items()
            if mac != baseline.mac
        )
        confidence = clamp_confidence(
            0.6
            + 0.06 * min(conflicting_replies, 5)
            + 0.1 * min(claim.gratuitous_replies, 1)
        )
        return [
            AlertCandidate(
                threat_class=self.threat_class,
                confidence=confidence,
                severity=self._compute_severity(confidence, traffic_impact=0.8),
                detector=self.name,
                evidence={
                    "evidence_path": "arp_reply",
                    "claimed_ip": claimed_ip,
                    "original_mac": baseline.mac,
                    "offending_mac": sender_mac,
                    "conflicting_replies": conflicting_replies,
                    "offending_mac_replies": recent_conflicts,
                    "offending_mac_total_replies": claim.replies,
                    "baseline_observations": baseline.replies,
                    "gratuitous_replies": claim.gratuitous_replies,
                    "window_seconds": self.window_seconds,
                    "binding_ttl_seconds": self.binding_ttl_seconds,
                    "first_baseline_seen": baseline.first_seen,
                    "first_conflict_seen": claim.first_seen,
                },
                flow_id=None,
                source_ip=claimed_ip,
                destination_ip=(
                    str(getattr(frame, "dst_ip", "") or "") or None
                ),
                source_port=None,
                destination_port=None,
                protocol="ARP",
                visibility="L2_ARP",
                payload_inspected=False,
                limitations=LIMITATIONS,
                timestamp=now,
            )
        ]

    def _prune_claims(self, claims: dict[str, _Claim]) -> None:
        if not claims:
            return
        newest = max(claim.last_seen for claim in claims.values())
        cutoff = newest - self.binding_ttl_seconds
        stale = [mac for mac, claim in claims.items() if claim.last_seen < cutoff]
        for mac in stale:
            claims.pop(mac, None)
        if len(self._claims) > self.max_tracked_ips:
            oldest_ip = min(
                self._claims,
                key=lambda ip: max(claim.last_seen for claim in self._claims[ip].values()),
            )
            self._claims.pop(oldest_ip, None)

    def _strongest_baseline(
        self, claims: dict[str, _Claim], offending_mac: str, now: float
    ) -> _Claim | None:
        candidates = [
            claim
            for mac, claim in claims.items()
            if mac != offending_mac
            and claim.replies >= self.min_baseline_observations
            and now - claim.last_seen <= self.binding_ttl_seconds
        ]
        if not candidates:
            return None
        return min(candidates, key=lambda claim: (claim.first_seen, claim.mac))

    def _cooling_down(self, key: str, now: float) -> bool:
        last = self._last_alert.get(key)
        if last is not None and now - last < self.alert_cooldown_seconds:
            return True
        self._last_alert[key] = now
        return False

    def reset(self) -> None:
        self._claims.clear()
        self._last_alert.clear()
