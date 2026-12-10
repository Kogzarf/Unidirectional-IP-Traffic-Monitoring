"""Tests for the unified detection pipeline."""

from pathlib import Path

import pytest

from src.ingestion.replay import ReplayEngine
from src.pipeline import DetectionPipeline, build_detectors

C2_PCAP = Path("data/raw_pcaps/c2/c2_beacon.pcap")


def test_build_detectors():
    detectors = build_detectors()
    names = {d.name for d in detectors}
    assert "syn_flood_v1" in names
    assert "udp_flood_v1" in names
    assert "c2_beacon_v1" in names
    assert "dga_v1" in names
    assert "dns_tunnel_v1" in names
    assert "exfiltration_v1" in names
    assert {
        "host_discovery_v1",
        "arp_spoofing_v1",
        "ip_spoofing_v1",
        "lateral_movement_v1",
    } <= names


def test_advanced_detector_metadata_and_telemetry():
    pipeline = DetectionPipeline()
    details = {item["name"]: item for item in pipeline.detector_details()}

    assert details["host_discovery_v1"]["data_source"] == "flow_metadata+arp"
    assert details["arp_spoofing_v1"]["requires_l2"] is True
    assert details["ip_spoofing_v1"]["data_source"] == "ethernet"
    assert details["ip_spoofing_v1"]["requires_l2"] is True
    assert details["lateral_movement_v1"]["data_source"] == "flow_metadata"

    telemetry = pipeline.telemetry_status()
    assert telemetry["arp_visibility"] == "unavailable_no_arp_telemetry"
    assert telemetry["ethernet_visibility"] == "unavailable_no_ethernet_telemetry"
    assert telemetry["notes"]["arp_spoofing_v1"] == "not evaluable without ARP frames"
    assert telemetry["notes"]["ip_spoofing_v1"] == (
        "not evaluable without Ethernet source MACs"
    )


def test_traffic_summary_empty():
    pipeline = DetectionPipeline()
    summary = pipeline.traffic_summary()
    assert summary["total_packets"] == 0
    assert summary["total_flows"] == 0
    assert summary["active_flows"] == 0


@pytest.mark.asyncio
async def test_pipeline_replay_detects_c2():
    assert C2_PCAP.exists()
    observed_packets = []
    pipeline = DetectionPipeline(
        on_packet_observed=lambda event, flow: observed_packets.append((event, flow)),
    )
    engine = ReplayEngine(C2_PCAP, speed=1000.0)

    async for event in engine.replay():
        pipeline.process_event(event)
    pipeline.finalize()

    summary = pipeline.traffic_summary()
    assert summary["total_packets"] == 20
    assert summary["total_flows"] >= 1
    assert pipeline.stats.alerts >= 1
    assert any(
        alert.threat_class == "C2_BEACON" for alert in pipeline.alert_manager.get_alerts(500)
    )
    assert len(observed_packets) == summary["total_packets"]
    assert all(event.src_ip for event, _flow in observed_packets)
