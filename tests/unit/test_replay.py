"""Unit tests for the replay engine."""

import asyncio
import tempfile
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.all import wrpcap

from src.ingestion.replay import ReplayEngine, ReplayStats
from src.packets.schema import CaptureDirection


def _make_test_pcap(path: Path, count: int = 10, interval: float = 0.1) -> None:
    """Create a minimal test PCAP with TCP SYN packets."""
    packets = []
    for i in range(count):
        pkt = IP(src=f"10.0.0.{i % 255}", dst="10.0.0.1") / TCP(sport=12345 + i, dport=80, flags="S")
        pkt.time = 1700000000.0 + i * interval
        packets.append(pkt)
    wrpcap(str(path), packets)


class TestReplayEngine:
    def setup_method(self):
        self.test_dir = Path(tempfile.mkdtemp())
        self.pcap_path = self.test_dir / "test.pcap"
        _make_test_pcap(self.pcap_path, count=20, interval=0.05)

    def teardown_method(self):
        import shutil
        shutil.rmtree(self.test_dir, ignore_errors=True)

    @pytest.mark.asyncio
    async def test_replay_yields_events(self):
        engine = ReplayEngine(self.pcap_path, speed=100.0)
        events = []
        async for event in engine.replay():
            events.append(event)
        assert len(events) == 20

    @pytest.mark.asyncio
    async def test_replay_stats(self):
        engine = ReplayEngine(self.pcap_path, speed=100.0)
        async for _ in engine.replay():
            pass
        assert engine.stats.packets_read == 20
        assert engine.stats.packets_parsed == 20
        assert engine.stats.bytes_read > 0

    @pytest.mark.asyncio
    async def test_replay_stop(self):
        engine = ReplayEngine(self.pcap_path, speed=1.0)
        count = 0

        async for _event in engine.replay():
            count += 1
            if count >= 5:
                engine.stop()
        assert count <= 6

    @pytest.mark.asyncio
    async def test_replay_speed_affects_timing(self):
        import time
        engine_fast = ReplayEngine(self.pcap_path, speed=1000.0)
        start = time.monotonic()
        async for _ in engine_fast.replay():
            pass
        fast_time = time.monotonic() - start
        assert fast_time < 2.0

    @pytest.mark.asyncio
    async def test_high_speed_replay_skips_sub_millisecond_scheduler_delays(self):
        import time
        engine = ReplayEngine(self.pcap_path, speed=100_000.0)
        start = time.monotonic()
        async for _ in engine.replay():
            pass
        assert time.monotonic() - start < 0.5

    def test_invalid_speed(self):
        with pytest.raises(ValueError):
            ReplayEngine(self.pcap_path, speed=0)
        with pytest.raises(ValueError):
            ReplayEngine(self.pcap_path, speed=-1)

    def test_missing_file(self):
        with pytest.raises(FileNotFoundError):
            ReplayEngine("/nonexistent/file.pcap")

    @pytest.mark.asyncio
    async def test_empty_pcap(self):
        empty_path = self.test_dir / "empty.pcap"
        wrpcap(str(empty_path), [])
        engine = ReplayEngine(empty_path, speed=1.0)
        events = []
        async for event in engine.replay():
            events.append(event)
        assert len(events) == 0
