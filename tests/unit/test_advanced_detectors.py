"""Unit tests for the four enterprise detectors.

Coverage per detector: positive evidence, low-and-slow observation, benign
traffic, threshold boundaries, allowlists, missing telemetry, deduplication,
event timestamps and attribution.
"""

from __future__ import annotations

from src.detectors.arp_spoofing import ARPSpoofingDetector
from src.detectors.base import ThreatClass
from src.detectors.host_discovery import HostDiscoveryDetector
from src.detectors.ip_spoofing import IPSpoofingDetector
from src.detectors.lateral_movement import LateralMovementDetector
from src.packets.schema import ARPFrame, ARPOperation, L2Metadata, PacketEvent, Protocol

ATTACKER_MAC = "02:00:00:00:00:66"
LEGIT_MAC = "02:00:00:00:00:10"
ROUTER_MAC = "02:00:00:00:00:01"


def _flow(
    src: str,
    dst: str,
    ts: float,
    *,
    flow_id: str,
    protocol: str = "TCP",
    dst_port: int = 445,
    src_port: int = 40000,
    packet_count: int = 1,
    byte_count: int = 60,
    syn_count: int = 1,
    ack_count: int = 0,
    icmp_echo_requests: int = 0,
    bidirectional: bool = False,
) -> dict:
    """Build a feature dict shaped like ``extract_features`` output.

    The canonical ``src_ip``/``dst_ip`` are lexicographically sorted to mimic
    the flow manager, while the true initiator is carried by original_*.
    """

    low, high = sorted((src, dst))
    return {
        "flow_id": flow_id,
        "src_ip": low,
        "dst_ip": high,
        "original_src_ip": src,
        "original_src_port": src_port,
        "original_dst_ip": dst,
        "original_dst_port": dst_port,
        "src_port": src_port if src == low else dst_port,
        "dst_port": dst_port if src == low else src_port,
        "protocol": protocol,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "syn_count": syn_count,
        "ack_count": ack_count,
        "icmp_echo_requests": icmp_echo_requests,
        "is_bidirectional": bidirectional,
        "visibility": "BIDIRECTIONAL" if bidirectional else "UNIDIRECTIONAL_S2D",
        "first_seen": ts,
        "last_seen": ts,
    }


def _arp(
    ts: float,
    claimed_ip: str,
    mac: str,
    *,
    target_ip: str = "192.168.1.10",
    operation: ARPOperation = ARPOperation.REPLY,
    gratuitous: bool = False,
) -> ARPFrame:
    return ARPFrame(
        ts=ts,
        src_ip=claimed_ip,
        dst_ip=target_ip,
        operation=operation,
        sender_mac=mac,
        target_mac=LEGIT_MAC,
        source_mac=mac,
        destination_mac=LEGIT_MAC,
        length=42,
        gratuitous=gratuitous or claimed_ip == target_ip,
    )


def _ip_event(
    ts: float,
    src_ip: str,
    src_mac: str | None,
    *,
    dst_ip: str = "203.0.113.20",
    src_port: int = 40000,
    dst_port: int = 443,
) -> PacketEvent:
    return PacketEvent(
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=Protocol.TCP,
        length=60,
        l2=(
            L2Metadata(src_mac=src_mac, dst_mac=ROUTER_MAC, ethertype=0x0800)
            if src_mac is not None
            else None
        ),
    )


# ----------------------------------------------------------------------
# Host discovery
# ----------------------------------------------------------------------
class TestHostDiscovery:
    def test_positive_icmp_sweep(self):
        det = HostDiscoveryDetector(unique_hosts_min=5, window_seconds=60)
        alerts = []
        for index in range(5):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.0.0.5",
                        f"10.0.1.{index + 1}",
                        float(index),
                        flow_id=f"F-{index}",
                        protocol="ICMP",
                        packet_count=1,
                        byte_count=64,
                        syn_count=0,
                        ack_count=0,
                        icmp_echo_requests=1,
                    )
                )
            )
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.threat_class == ThreatClass.HOST_DISCOVERY
        assert alert.source_ip == "10.0.0.5"
        assert alert.evidence["evidence_path"] == "flow_metadata"
        assert alert.evidence["unique_probe_destinations"] == 5
        assert alert.evidence["assessment"] == "suspected_discovery"
        assert alert.evidence["response_independent"] is True
        assert alert.evidence["answered_probe_destinations"] == 0
        assert alert.evidence["target_state"] == "unconfirmed"
        assert alert.timestamp == 4.0

    def test_icmp_sweep_reports_responsive_targets(self):
        det = HostDiscoveryDetector(unique_hosts_min=4, window_seconds=60)
        alerts = []
        for index in range(4):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.0.0.8",
                        f"10.0.4.{index + 1}",
                        float(index),
                        flow_id=f"R-{index}",
                        protocol="ICMP",
                        packet_count=1,
                        byte_count=64,
                        syn_count=0,
                        ack_count=0,
                        icmp_echo_requests=1,
                        bidirectional=index < 2,
                    )
                )
            )
        assert len(alerts) == 1
        evidence = alerts[0].evidence
        assert evidence["assessment"] == "suspected_discovery"
        assert evidence["response_independent"] is True
        assert evidence["answered_probe_destinations"] == 2
        assert evidence["target_state"] == "confirmed_responsive"

    def test_tcp_syn_sweep(self):
        det = HostDiscoveryDetector(unique_hosts_min=4, window_seconds=60)
        alerts = []
        for index in range(4):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.0.0.6",
                        f"10.0.2.{index + 1}",
                        float(index),
                        flow_id=f"T-{index}",
                        syn_count=1,
                        ack_count=0,
                        packet_count=1,
                    )
                )
            )
        assert len(alerts) == 1
        assert alerts[0].evidence["probe_flows"] == 4

    def test_low_and_slow_sweep_with_widened_window(self):
        det = HostDiscoveryDetector(unique_hosts_min=6, window_seconds=600)
        alerts = []
        for index in range(6):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.0.0.7",
                        f"10.0.3.{index + 1}",
                        index * 90.0,
                        flow_id=f"L-{index}",
                        protocol="ICMP",
                        packet_count=1,
                        byte_count=64,
                        syn_count=0,
                        icmp_echo_requests=1,
                    )
                )
            )
        assert len(alerts) == 1

    def test_benign_many_destinations_but_large_flows(self):
        det = HostDiscoveryDetector(unique_hosts_min=5, window_seconds=60)
        for index in range(20):
            assert det.detect(
                _flow(
                    "10.0.0.8",
                    f"198.51.100.{index + 1}",
                    float(index),
                    flow_id=f"B-{index}",
                    dst_port=80,
                    packet_count=50,
                    byte_count=200_000,
                    syn_count=1,
                    ack_count=40,
                    bidirectional=True,
                )
            ) == []

    def test_single_host_ping_is_not_discovery(self):
        det = HostDiscoveryDetector(unique_hosts_min=5)
        for index in range(10):
            assert det.detect(
                _flow(
                    "10.0.0.9",
                    "10.0.0.1",
                    float(index),
                    flow_id=f"S-{index}",
                    protocol="ICMP",
                    syn_count=0,
                    icmp_echo_requests=1,
                    packet_count=1,
                )
            ) == []

    def test_boundary_needs_exactly_unique_hosts_min(self):
        det = HostDiscoveryDetector(unique_hosts_min=3, window_seconds=60)
        alerts = []
        for index in range(2):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.0.0.10",
                        f"10.0.4.{index + 1}",
                        float(index),
                        flow_id=f"X-{index}",
                        protocol="ICMP",
                        syn_count=0,
                        icmp_echo_requests=1,
                        packet_count=1,
                    )
                )
            )
        assert alerts == []
        alerts.extend(
            det.detect(
                _flow(
                    "10.0.0.10",
                    "10.0.4.3",
                    2.0,
                    flow_id="X-2",
                    protocol="ICMP",
                    syn_count=0,
                    icmp_echo_requests=1,
                    packet_count=1,
                )
            )
        )
        assert len(alerts) == 1

    def test_cooldown_suppresses_duplicate_alert(self):
        det = HostDiscoveryDetector(
            unique_hosts_min=3, window_seconds=300, alert_cooldown_seconds=60
        )
        alerts = []
        for index in range(3):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.0.0.11",
                        f"10.0.5.{index + 1}",
                        float(index),
                        flow_id=f"C-{index}",
                        protocol="ICMP",
                        syn_count=0,
                        icmp_echo_requests=1,
                        packet_count=1,
                    )
                )
            )
        assert len(alerts) == 1
        # New evidence inside the cooldown must not produce a second alert.
        alerts.extend(
            det.detect(
                _flow(
                    "10.0.0.11",
                    "10.0.5.4",
                    10.0,
                    flow_id="C-3",
                    protocol="ICMP",
                    syn_count=0,
                    icmp_echo_requests=1,
                    packet_count=1,
                )
            )
        )
        assert len(alerts) == 1
        # After cooldown the same source may alert again.
        alerts.extend(
            det.detect(
                _flow(
                    "10.0.0.11",
                    "10.0.5.5",
                    100.0,
                    flow_id="C-4",
                    protocol="ICMP",
                    syn_count=0,
                    icmp_echo_requests=1,
                    packet_count=1,
                )
            )
        )
        assert len(alerts) == 2

    def test_allowlisted_source_and_destination(self):
        by_source = HostDiscoveryDetector(
            unique_hosts_min=3, allowlist_sources=["10.0.0.12"]
        )
        for index in range(5):
            assert by_source.detect(
                _flow(
                    "10.0.0.12",
                    f"10.0.6.{index + 1}",
                    float(index),
                    flow_id=f"A-{index}",
                    protocol="ICMP",
                    syn_count=0,
                    icmp_echo_requests=1,
                    packet_count=1,
                )
            ) == []

        by_destination = HostDiscoveryDetector(
            unique_hosts_min=3, allowlist_destinations=["10.0.7.0/24"]
        )
        for index in range(5):
            assert by_destination.detect(
                _flow(
                    "10.0.0.13",
                    f"10.0.7.{index + 1}",
                    float(index),
                    flow_id=f"D-{index}",
                    protocol="ICMP",
                    syn_count=0,
                    icmp_echo_requests=1,
                    packet_count=1,
                )
            ) == []

    def test_arp_sweep_positive_and_missing_mac(self):
        det = HostDiscoveryDetector(arp_unique_targets_min=3, arp_window_seconds=60)
        alerts = []
        for index in range(3):
            alerts.extend(
                det.observe_l2(
                    _arp(
                        float(index),
                        "192.168.1.77",
                        ATTACKER_MAC,
                        target_ip=f"192.168.1.{20 + index}",
                        operation=ARPOperation.REQUEST,
                    )
                )
            )
        assert len(alerts) == 1
        assert alerts[0].evidence["evidence_path"] == "arp"
        assert alerts[0].evidence["unique_targets"] == 3
        assert alerts[0].evidence["response_independent"] is True
        assert alerts[0].evidence["answered_targets"] == 0
        assert alerts[0].evidence["target_state"] == "unconfirmed"

        # Without a sender MAC there is no trustworthy Layer 2 attribution.
        assert det.observe_l2(
            _arp(
                10.0,
                "192.168.1.78",
                None,  # type: ignore[arg-type]
                target_ip="192.168.1.50",
                operation=ARPOperation.REQUEST,
            )
        ) == []

    def test_arp_sweep_reports_answered_targets(self):
        det = HostDiscoveryDetector(
            arp_unique_targets_min=3, arp_window_seconds=60
        )
        for index in range(2):
            target_ip = f"192.168.1.{20 + index}"
            assert det.observe_l2(
                _arp(
                    float(index),
                    "192.168.1.77",
                    ATTACKER_MAC,
                    target_ip=target_ip,
                    operation=ARPOperation.REQUEST,
                )
            ) == []
            assert det.observe_l2(
                _arp(
                    index + 0.5,
                    target_ip,
                    ROUTER_MAC,
                    target_ip="192.168.1.77",
                    operation=ARPOperation.REPLY,
                )
            ) == []

        alerts = det.observe_l2(
            _arp(
                2.0,
                "192.168.1.77",
                ATTACKER_MAC,
                target_ip="192.168.1.22",
                operation=ARPOperation.REQUEST,
            )
        )
        assert len(alerts) == 1
        evidence = alerts[0].evidence
        assert evidence["assessment"] == "suspected_discovery"
        assert evidence["response_independent"] is True
        assert evidence["answered_targets"] == 2
        assert evidence["target_state"] == "confirmed_responsive"

    def test_arp_allowlist_mac(self):
        det = HostDiscoveryDetector(
            arp_unique_targets_min=2, allowlist_macs=[ATTACKER_MAC]
        )
        for index in range(5):
            assert det.observe_l2(
                _arp(
                    float(index),
                    "192.168.1.79",
                    ATTACKER_MAC,
                    target_ip=f"192.168.1.{30 + index}",
                    operation=ARPOperation.REQUEST,
                )
            ) == []


# ----------------------------------------------------------------------
# ARP poisoning
# ----------------------------------------------------------------------
class TestARPSpoofing:
    def test_positive_conflicting_reply(self):
        det = ARPSpoofingDetector(window_seconds=60, min_conflicting_replies=2)
        assert det.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC)) == []
        assert det.observe_l2(_arp(1.0, "192.168.1.1", ROUTER_MAC)) == []
        assert det.observe_l2(_arp(10.0, "192.168.1.1", ATTACKER_MAC)) == []
        alerts = det.observe_l2(_arp(11.0, "192.168.1.1", ATTACKER_MAC))
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.threat_class == ThreatClass.ARP_SPOOFING
        assert alert.source_ip == "192.168.1.1"
        assert alert.evidence["original_mac"] == ROUTER_MAC
        assert alert.evidence["offending_mac"] == ATTACKER_MAC
        assert alert.evidence["conflicting_replies"] == 2
        assert alert.timestamp == 11.0
        assert alert.visibility == "L2_ARP"

    def test_low_and_slow_conflict(self):
        det = ARPSpoofingDetector(
            window_seconds=180, binding_ttl_seconds=600, min_conflicting_replies=2
        )
        assert det.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC)) == []
        assert det.observe_l2(_arp(100.0, "192.168.1.1", ATTACKER_MAC)) == []
        alerts = det.observe_l2(_arp(160.0, "192.168.1.1", ATTACKER_MAC))
        assert len(alerts) == 1

    def test_single_conflicting_reply_is_not_enough(self):
        det = ARPSpoofingDetector(window_seconds=60, min_conflicting_replies=2)
        det.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC))
        assert det.observe_l2(_arp(10.0, "192.168.1.1", ATTACKER_MAC)) == []

    def test_benign_repeated_binding(self):
        det = ARPSpoofingDetector()
        for index in range(20):
            assert det.observe_l2(
                _arp(float(index), "192.168.1.1", ROUTER_MAC)
            ) == []

    def test_requests_are_not_poisoning_evidence(self):
        det = ARPSpoofingDetector()
        for index in range(5):
            assert det.observe_l2(
                _arp(
                    float(index),
                    "192.168.1.1",
                    ATTACKER_MAC,
                    operation=ARPOperation.REQUEST,
                )
            ) == []

    def test_broadcast_or_invalid_mac_is_ignored(self):
        det = ARPSpoofingDetector()
        for index in range(5):
            assert det.observe_l2(
                _arp(float(index), "192.168.1.1", "ff:ff:ff:ff:ff:ff")
            ) == []
            assert det.observe_l2(
                _arp(float(index), "192.168.1.1", None)  # type: ignore[arg-type]
            ) == []

    def test_allowlist_ip_and_mac(self):
        by_ip = ARPSpoofingDetector(min_conflicting_replies=2, allowlist_ips=["192.168.1.1"])
        assert by_ip.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC)) == []
        assert by_ip.observe_l2(_arp(1.0, "192.168.1.1", ATTACKER_MAC)) == []

        by_mac = ARPSpoofingDetector(
            min_conflicting_replies=2, allowlist_macs=[ATTACKER_MAC]
        )
        assert by_mac.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC)) == []
        assert by_mac.observe_l2(_arp(1.0, "192.168.1.1", ATTACKER_MAC)) == []

    def test_duplicate_alert_suppressed_during_cooldown(self):
        det = ARPSpoofingDetector(
            window_seconds=60, min_conflicting_replies=2, alert_cooldown_seconds=60
        )
        det.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC))
        det.observe_l2(_arp(10.0, "192.168.1.1", ATTACKER_MAC))
        assert len(det.observe_l2(_arp(11.0, "192.168.1.1", ATTACKER_MAC))) == 1
        assert det.observe_l2(_arp(12.0, "192.168.1.1", ATTACKER_MAC)) == []

    def test_gratuitous_conflict_raises_confidence(self):
        directed = ARPSpoofingDetector(
            window_seconds=60, min_conflicting_replies=2, alert_cooldown_seconds=0
        )
        directed.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC))
        directed.observe_l2(_arp(10.0, "192.168.1.1", ATTACKER_MAC))
        directed_alerts = directed.observe_l2(_arp(11.0, "192.168.1.1", ATTACKER_MAC))

        gratuitous = ARPSpoofingDetector(
            window_seconds=60, min_conflicting_replies=2, alert_cooldown_seconds=0
        )
        gratuitous.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC))
        gratuitous.observe_l2(
            _arp(10.0, "192.168.1.1", ATTACKER_MAC, gratuitous=True)
        )
        gratuitous_alerts = gratuitous.observe_l2(
            _arp(11.0, "192.168.1.1", ATTACKER_MAC)
        )
        assert gratuitous_alerts[0].confidence > directed_alerts[0].confidence

    def test_reset_clears_baseline(self):
        det = ARPSpoofingDetector(min_conflicting_replies=2)
        det.observe_l2(_arp(0.0, "192.168.1.1", ROUTER_MAC))
        det.reset()
        assert det.observe_l2(_arp(1.0, "192.168.1.1", ATTACKER_MAC)) == []
        assert det.observe_l2(_arp(2.0, "192.168.1.1", ATTACKER_MAC)) == []


# ----------------------------------------------------------------------
# IP spoofing
# ----------------------------------------------------------------------
class TestIPSpoofing:
    def test_positive_mac_conflict(self):
        det = IPSpoofingDetector(
            window_seconds=60, min_observations=4, min_conflict_span_seconds=1.0
        )
        assert det.observe_packet(_ip_event(0.0, "192.168.1.100", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(2.0, "192.168.1.100", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(10.0, "192.168.1.100", ATTACKER_MAC)) == []
        alerts = det.observe_packet(_ip_event(12.0, "192.168.1.100", ATTACKER_MAC))
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.threat_class == ThreatClass.IP_SPOOFING
        assert alert.source_ip == "192.168.1.100"
        assert alert.evidence["distinct_source_macs"] == 2
        assert alert.evidence["source_macs"] == [LEGIT_MAC, ATTACKER_MAC]
        assert alert.timestamp == 12.0
        assert alert.visibility == "L2_ETHERNET"

    def test_low_and_slow_conflict(self):
        det = IPSpoofingDetector(
            binding_ttl_seconds=600,
            min_observations=4,
            min_conflict_span_seconds=1.0,
        )
        assert det.observe_packet(_ip_event(0.0, "192.168.1.101", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(100.0, "192.168.1.101", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(200.0, "192.168.1.101", ATTACKER_MAC)) == []
        alerts = det.observe_packet(_ip_event(300.0, "192.168.1.101", ATTACKER_MAC))
        assert len(alerts) == 1

    def test_one_mac_repeated_is_benign(self):
        det = IPSpoofingDetector()
        for index in range(20):
            assert det.observe_packet(
                _ip_event(float(index), "192.168.1.102", LEGIT_MAC)
            ) == []

    def test_unfamiliar_source_alone_is_not_spoofing(self):
        det = IPSpoofingDetector()
        for index in range(20):
            assert det.observe_packet(
                _ip_event(float(index), "198.51.100.200", ATTACKER_MAC)
            ) == []

    def test_non_local_source_is_ignored(self):
        det = IPSpoofingDetector(min_observations=2, min_conflict_span_seconds=0)
        assert det.observe_packet(_ip_event(0.0, "203.0.113.99", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(1.0, "203.0.113.99", ATTACKER_MAC)) == []

    def test_observation_boundary(self):
        det = IPSpoofingDetector(
            min_observations=4, min_conflict_span_seconds=1.0
        )
        assert det.observe_packet(_ip_event(0.0, "192.168.1.103", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(1.0, "192.168.1.103", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(2.0, "192.168.1.103", ATTACKER_MAC)) == []
        # Three observations are below the configured minimum of four.
        alerts = det.observe_packet(_ip_event(3.0, "192.168.1.103", ATTACKER_MAC))
        assert len(alerts) == 1

    def test_conflict_span_boundary(self):
        det = IPSpoofingDetector(
            min_observations=4, min_conflict_span_seconds=5.0
        )
        assert det.observe_packet(_ip_event(0.0, "192.168.1.104", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(1.0, "192.168.1.104", LEGIT_MAC)) == []
        assert det.observe_packet(_ip_event(2.0, "192.168.1.104", ATTACKER_MAC)) == []
        # A 1-second conflict does not meet a 5-second span requirement.
        assert det.observe_packet(_ip_event(3.0, "192.168.1.104", ATTACKER_MAC)) == []

    def test_allowlist_ip_and_mac(self):
        by_ip = IPSpoofingDetector(
            min_observations=2, min_conflict_span_seconds=0, allowlist_ips=["192.168.1.105"]
        )
        assert by_ip.observe_packet(_ip_event(0.0, "192.168.1.105", LEGIT_MAC)) == []
        assert by_ip.observe_packet(_ip_event(1.0, "192.168.1.105", ATTACKER_MAC)) == []

        by_mac = IPSpoofingDetector(
            min_observations=2, min_conflict_span_seconds=0, allowlist_macs=[ATTACKER_MAC]
        )
        assert by_mac.observe_packet(_ip_event(0.0, "192.168.1.106", LEGIT_MAC)) == []
        assert by_mac.observe_packet(_ip_event(1.0, "192.168.1.106", ATTACKER_MAC)) == []

    def test_protected_binding_raises_confidence(self):
        det = IPSpoofingDetector(
            min_observations=2,
            min_conflict_span_seconds=0,
            alert_cooldown_seconds=0,
            protected_bindings=[{"ip": "192.168.1.107", "mac": LEGIT_MAC}],
        )
        det.observe_packet(_ip_event(0.0, "192.168.1.107", LEGIT_MAC))
        # The offending MAC must satisfy min_observations before conflicting
        # with the protected binding.
        assert det.observe_packet(_ip_event(1.0, "192.168.1.107", ATTACKER_MAC)) == []
        alerts = det.observe_packet(_ip_event(2.0, "192.168.1.107", ATTACKER_MAC))
        assert len(alerts) == 1
        assert alerts[0].evidence["expected_mac"] == LEGIT_MAC

    def test_duplicate_alert_suppressed_during_cooldown(self):
        det = IPSpoofingDetector(
            min_observations=4, min_conflict_span_seconds=0, alert_cooldown_seconds=60
        )
        det.observe_packet(_ip_event(0.0, "192.168.1.108", LEGIT_MAC))
        det.observe_packet(_ip_event(1.0, "192.168.1.108", LEGIT_MAC))
        det.observe_packet(_ip_event(2.0, "192.168.1.108", ATTACKER_MAC))
        assert len(det.observe_packet(_ip_event(3.0, "192.168.1.108", ATTACKER_MAC))) == 1
        assert det.observe_packet(_ip_event(4.0, "192.168.1.108", ATTACKER_MAC)) == []

    def test_missing_layer2_metadata_returns_no_evidence(self):
        det = IPSpoofingDetector()
        for index in range(10):
            assert det.observe_packet(
                _ip_event(float(index), "192.168.1.109", None)
            ) == []

    def test_reset_clears_bindings(self):
        det = IPSpoofingDetector(min_observations=2, min_conflict_span_seconds=0)
        det.observe_packet(_ip_event(0.0, "192.168.1.110", LEGIT_MAC))
        det.reset()
        assert det.observe_packet(_ip_event(1.0, "192.168.1.110", ATTACKER_MAC)) == []
        assert det.observe_packet(_ip_event(2.0, "192.168.1.110", ATTACKER_MAC)) == []


# ----------------------------------------------------------------------
# Lateral movement
# ----------------------------------------------------------------------
class TestLateralMovement:
    def test_positive_internal_service_fanout(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=5,
            min_successful_connections=3,
            success_ratio_min=0.6,
            max_distinct_service_ports=3,
            window_seconds=300,
        )
        alerts = []
        for index in range(5):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.10.0.50",
                        f"10.10.0.{index + 11}",
                        float(index * 5),
                        flow_id=f"LM-{index}",
                        dst_port=445,
                        packet_count=3,
                        syn_count=1,
                        ack_count=1,
                        bidirectional=True,
                    )
                )
            )
        assert len(alerts) == 1
        alert = alerts[0]
        assert alert.threat_class == ThreatClass.LATERAL_MOVEMENT
        assert alert.source_ip == "10.10.0.50"
        assert alert.destination_ip == "10.10.0.15"
        assert alert.evidence["unique_internal_hosts"] == 5
        assert alert.evidence["successful_connections"] == 5
        assert alert.timestamp == 20.0
        assert "authentication" in alert.evidence["success_signal"]

    def test_low_and_slow_fanout(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=5,
            min_successful_connections=3,
            success_ratio_min=0.6,
            window_seconds=900,
        )
        alerts = []
        for index in range(5):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.10.0.51",
                        f"10.10.0.{index + 21}",
                        float(index * 150),
                        flow_id=f"LS-{index}",
                        dst_port=3389,
                        bidirectional=True,
                    )
                )
            )
        assert len(alerts) == 1

    def test_boundary_host_count(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=3,
            min_successful_connections=2,
            success_ratio_min=0.5,
        )
        alerts = []
        for index in range(2):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.10.0.52",
                        f"10.10.0.{index + 31}",
                        float(index),
                        flow_id=f"LB-{index}",
                        dst_port=22,
                        bidirectional=True,
                    )
                )
            )
        assert alerts == []
        alerts.extend(
            det.detect(
                _flow(
                    "10.10.0.52",
                    "10.10.0.33",
                    2.0,
                    flow_id="LB-2",
                    dst_port=22,
                    bidirectional=True,
                )
            )
        )
        assert len(alerts) == 1

    def test_boundary_success_count(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=5,
            min_successful_connections=3,
            success_ratio_min=0.5,
        )
        alerts = []
        for index in range(5):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.10.0.53",
                        f"10.10.0.{index + 41}",
                        float(index),
                        flow_id=f"SC-{index}",
                        dst_port=445,
                        bidirectional=index < 2,
                    )
                )
            )
        assert alerts == []
        # SC-0 and SC-1 are already successful; upgrading SC-2 to
        # bidirectional supplies the third success.
        alerts.extend(
            det.detect(
                _flow(
                    "10.10.0.53",
                    "10.10.0.43",
                    10.0,
                    flow_id="SC-2",
                    dst_port=445,
                    bidirectional=True,
                )
            )
        )
        assert len(alerts) == 1

    def test_unidirectional_capture_cannot_confirm_success(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=3,
            min_successful_connections=3,
            success_ratio_min=0.5,
        )
        for index in range(5):
            assert det.detect(
                _flow(
                    "10.10.0.54",
                    f"10.10.0.{index + 51}",
                    float(index),
                    flow_id=f"UD-{index}",
                    dst_port=445,
                    bidirectional=False,
                )
            ) == []

    def test_benign_external_destination(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=3, min_successful_connections=2
        )
        for index in range(6):
            assert det.detect(
                _flow(
                    "10.10.0.55",
                    f"203.0.113.{index + 1}",
                    float(index),
                    flow_id=f"EX-{index}",
                    dst_port=445,
                    bidirectional=True,
                )
            ) == []

    def test_benign_non_service_port(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=3, min_successful_connections=2
        )
        for index in range(6):
            assert det.detect(
                _flow(
                    "10.10.0.56",
                    f"10.10.0.{index + 61}",
                    float(index),
                    flow_id=f"NP-{index}",
                    dst_port=80,
                    bidirectional=True,
                )
            ) == []

    def test_one_host_many_ports_is_not_lateral_movement(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=3, min_successful_connections=2
        )
        for index in range(10):
            assert det.detect(
                _flow(
                    "10.10.0.57",
                    "10.10.0.70",
                    float(index),
                    flow_id=f"OP-{index}",
                    dst_port=22 + index,
                    bidirectional=True,
                )
            ) == []

    def test_port_diversity_above_limit_is_rejected(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=4,
            min_successful_connections=3,
            max_distinct_service_ports=3,
        )
        for index, port in enumerate([22, 445, 3389, 5985, 3306]):
            assert det.detect(
                _flow(
                    "10.10.0.58",
                    f"10.10.0.{index + 71}",
                    float(index),
                    flow_id=f"PD-{index}",
                    dst_port=port,
                    bidirectional=True,
                )
            ) == []

    def test_allowlisted_source_and_destination(self):
        by_source = LateralMovementDetector(
            unique_internal_hosts_min=3,
            min_successful_connections=2,
            allowlist_sources=["10.10.0.59"],
        )
        for index in range(5):
            assert by_source.detect(
                _flow(
                    "10.10.0.59",
                    f"10.10.0.{index + 81}",
                    float(index),
                    flow_id=f"AS-{index}",
                    dst_port=445,
                    bidirectional=True,
                )
            ) == []

        by_destination = LateralMovementDetector(
            unique_internal_hosts_min=3,
            min_successful_connections=2,
            allowlist_destinations=["10.10.0.90"],
        )
        for index in range(5):
            assert by_destination.detect(
                _flow(
                    "10.10.0.60",
                    "10.10.0.90",
                    float(index),
                    flow_id=f"AD-{index}",
                    dst_port=445,
                    bidirectional=True,
                )
            ) == []

    def test_duplicate_alert_suppressed_during_cooldown(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=3,
            min_successful_connections=2,
            window_seconds=600,
            alert_cooldown_seconds=60,
        )
        alerts = []
        for index in range(3):
            alerts.extend(
                det.detect(
                    _flow(
                        "10.10.0.61",
                        f"10.10.0.{index + 91}",
                        float(index),
                        flow_id=f"DU-{index}",
                        dst_port=445,
                        bidirectional=True,
                    )
                )
            )
        assert len(alerts) == 1
        alerts.extend(
            det.detect(
                _flow(
                    "10.10.0.61",
                    "10.10.0.94",
                    10.0,
                    flow_id="DU-3",
                    dst_port=445,
                    bidirectional=True,
                )
            )
        )
        assert len(alerts) == 1

    def test_reset_clears_fanout_state(self):
        det = LateralMovementDetector(
            unique_internal_hosts_min=2, min_successful_connections=2
        )
        det.detect(
            _flow(
                "10.10.0.62",
                "10.10.0.101",
                0.0,
                flow_id="RS-0",
                dst_port=445,
                bidirectional=True,
            )
        )
        det.reset()
        assert det.detect(
            _flow(
                "10.10.0.62",
                "10.10.0.102",
                1.0,
                flow_id="RS-1",
                dst_port=445,
                bidirectional=True,
            )
        ) == []
