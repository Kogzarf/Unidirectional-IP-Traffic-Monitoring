"""Tests for the live capture engine (pcap tail path, no Npcap required)."""

import asyncio
import shutil
import tempfile
from pathlib import Path

import pytest
from scapy.all import wrpcap
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP, Ether

from src.ingestion.live import (
    LiveCaptureEngine,
    _build_wireshark_command,
    list_capture_interfaces,
)
from src.pipeline import DetectionPipeline


def _make_pcap(path: Path, count: int = 12) -> None:
    packets = []
    for i in range(count):
        pkt = IP(src=f"10.1.0.{i}", dst="10.1.0.1") / TCP(
            sport=40000 + i, dport=443, flags="S"
        )
        pkt.time = 1700000100.0 + i * 0.5
        packets.append(pkt)
    wrpcap(str(path), packets)


def _make_arp_pcap(path: Path) -> None:
    gateway_ip = "192.168.1.1"
    victim_ip = "192.168.1.10"
    router_mac = "02:00:00:00:00:01"
    victim_mac = "02:00:00:00:00:10"
    attacker_mac = "02:00:00:00:00:66"
    packets = []

    for i in range(3):
        reply = Ether(src=router_mac, dst=victim_mac) / ARP(
            op=2, psrc=gateway_ip, hwsrc=router_mac, pdst=victim_ip, hwdst=victim_mac
        )
        reply.time = 1700000200.0 + i
        packets.append(reply)

    for i in range(3):
        poison = Ether(src=attacker_mac, dst=victim_mac) / ARP(
            op=2, psrc=gateway_ip, hwsrc=attacker_mac, pdst=victim_ip, hwdst=victim_mac
        )
        poison.time = 1700000210.0 + i
        packets.append(poison)

    wrpcap(str(path), packets)


def test_dumpcap_command_forces_classic_pcap():
    command = _build_wireshark_command(
        Path("dumpcap.exe"), "1", Path("live.pcap"), "tcp or udp"
    )
    assert "-P" in command
    assert "-f" in command
    assert command[command.index("-f") + 1] == "tcp or udp"


def test_tshark_command_forces_classic_pcap():
    command = _build_wireshark_command(Path("tshark.exe"), "1", Path("live.pcap"))
    assert command[-2:] == ["-F", "pcap"]


def test_list_capture_interfaces_shape():
    info = list_capture_interfaces()
    assert "wireshark_available" in info
    assert "interfaces" in info
    assert isinstance(info["interfaces"], list)


@pytest.mark.asyncio
async def test_pcap_tail_reads_packets():
    tmp = Path(tempfile.mkdtemp())
    pcap = tmp / "live.pcap"
    _make_pcap(pcap)
    engine = LiveCaptureEngine(pcap_file=str(pcap))
    try:
        engine.start()
        events = []
        async for event in engine.events():
            events.append(event)
            if len(events) >= 5:
                break
        assert len(events) == 5
        assert engine.stats.mode == "pcap_tail"
        assert engine.stats.packets_parsed >= 5
    finally:
        engine.stop()
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.mark.asyncio
async def test_live_tail_packets_reach_detection_pipeline():
    """The real-time tail path feeds parsed events into flow detection."""
    tmp = Path(tempfile.mkdtemp())
    pcap = tmp / "pipeline-live.pcap"
    _make_pcap(pcap, count=5)
    engine = LiveCaptureEngine(pcap_file=str(pcap))
    pipeline = DetectionPipeline()
    try:
        engine.start()
        async for event in engine.events():
            pipeline.process_event(event)
            if pipeline.stats.packets == 5:
                break
        assert pipeline.stats.packets == 5
        assert pipeline.traffic_summary()["total_flows"] == 5
        assert engine.stats.packets_parsed >= pipeline.stats.packets
    finally:
        engine.stop()
        pipeline.finalize()
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.mark.asyncio
async def test_live_tail_arp_frames_reach_advanced_detection():
    """Layer 2 ARP frames from the live tail path reach the ARP detector."""
    tmp = Path(tempfile.mkdtemp())
    pcap = tmp / "live-arp.pcap"
    _make_arp_pcap(pcap)
    engine = LiveCaptureEngine(pcap_file=str(pcap))
    pipeline = DetectionPipeline()
    try:
        engine.start()

        async def _consume():
            async for event in engine.events():
                pipeline.process_event(event)
                if pipeline.stats.arp_frames >= 5:
                    break

        await asyncio.wait_for(_consume(), timeout=10)
        pipeline.finalize()
        assert pipeline.stats.arp_frames >= 5
        assert pipeline.telemetry_status()["arp_visibility"] == "available"
        assert any(
            alert.threat_class == "ARP_SPOOFING"
            for alert in pipeline.alert_manager.get_alerts(100)
        )
    finally:
        engine.stop()
        shutil.rmtree(tmp, ignore_errors=True)


def test_raw_ipv6_record_reaches_live_parser():
    engine = LiveCaptureEngine(queue_size=2)
    packet = IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=44444, dport=443, flags="S")
    engine._parse_raw_packet(bytes(packet), 1700000000.0, linktype=101)
    event = engine._queue.get_nowait()
    assert event.ip_version == 6
    assert event.src_ip == "2001:db8::1"
    assert engine.stats.packets_parsed == 1


def test_live_queue_loss_is_counted():
    engine = LiveCaptureEngine(queue_size=1)
    first = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1, dport=2)
    second = IP(src="10.0.0.3", dst="10.0.0.4") / TCP(sport=3, dport=4)
    engine._parse_raw_packet(bytes(first), 1700000000.0)
    engine._parse_raw_packet(bytes(second), 1700000001.0)
    assert engine.stats.queue_dropped == 1
    assert engine.stats.packets_dropped == 1


@pytest.mark.asyncio
async def test_pcap_tail_follows_growing_file():
    tmp = Path(tempfile.mkdtemp())
    first = tmp / "first.pcap"
    second = tmp / "second.pcap"
    _make_pcap(first, count=5)
    _make_pcap(second, count=5)

    # Raw record bytes after the 24-byte classic pcap global header.
    extra_records = second.read_bytes()[24:]

    engine = LiveCaptureEngine(pcap_file=str(first), poll_interval=0.02)
    seen = []
    try:
        engine.start()

        async def _consume():
            async for event in engine.events():
                seen.append(event)
                if len(seen) == 5:
                    with open(first, "ab") as fh:
                        fh.write(extra_records)
                if len(seen) >= 10:
                    break

        await asyncio.wait_for(_consume(), timeout=10)
        assert len(seen) == 10
        assert engine.stats.packets_parsed >= 10
    finally:
        engine.stop()
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.mark.asyncio
async def test_pcapng_is_rejected():
    tmp = Path(tempfile.mkdtemp())
    pcapng = tmp / "live.pcapng"
    pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 64)
    engine = LiveCaptureEngine(pcap_file=str(pcapng))
    try:
        engine.start()

        async def _drain():
            async for _ in engine.events():
                pass

        await asyncio.wait_for(_drain(), timeout=5)
        assert engine.stats.error is not None
        assert "pcapng" in engine.stats.error.lower()
    finally:
        engine.stop()
        shutil.rmtree(tmp, ignore_errors=True)


@pytest.mark.asyncio
async def test_missing_pcap_file_errors():
    engine = LiveCaptureEngine(pcap_file="/nonexistent/live.pcap")
    try:
        engine.start()

        async def _drain():
            async for _ in engine.events():
                pass

        await asyncio.wait_for(_drain(), timeout=5)
        assert engine.stats.error is not None
    finally:
        engine.stop()
