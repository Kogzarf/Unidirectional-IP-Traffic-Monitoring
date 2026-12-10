"""Timing-preserving PCAP replay engine.

Reads packets sequentially from a PCAP file and emits PacketEvents
with original inter-packet timing preserved (or scaled by a speed factor).

This is a READ-ONLY operation. No packets are injected back.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import AsyncIterator, Callable, Optional

from scapy.all import PcapReader
from scapy.packet import Packet

from src.packets.parser import PacketParser
from src.packets.schema import ARPFrame, CaptureDirection, PacketEvent

logger = logging.getLogger(__name__)

# ``asyncio.sleep`` still performs a scheduler round trip for microsecond
# delays. At high replay speeds that makes replay CPU-bound on task switching
# rather than packet processing. Sub-millisecond timing is below the practical
# resolution of the event loop on the supported platforms, so skip it.
MIN_SCHEDULABLE_DELAY_SECONDS = 0.001


class ReplayStats:
    """Statistics collected during a replay."""

    def __init__(self) -> None:
        self.packets_read: int = 0
        self.packets_parsed: int = 0
        self.packets_dropped: int = 0
        self.bytes_read: int = 0
        self.start_time: float = 0.0
        self.end_time: float = 0.0
        self.pcap_duration: float = 0.0
        self.protocols: dict[str, int] = {}
        self.arp_frames: int = 0

    @property
    def elapsed_real(self) -> float:
        return self.end_time - self.start_time

    @property
    def parsed_ratio(self) -> float:
        if self.packets_read == 0:
            return 0.0
        return self.packets_parsed / self.packets_read

    def summary(self) -> str:
        proto_str = ", ".join(
            f"{k} {v}" for k, v in sorted(self.protocols.items(), key=lambda x: -x[1])
        )
        return (
            f"Packets read: {self.packets_read}\n"
            f"Packets parsed: {self.packets_parsed}\n"
            f"Packets dropped (unparseable): {self.packets_dropped}\n"
            f"Bytes read: {self.bytes_read:,}\n"
            f"PCAP duration: {self.pcap_duration:.2f} s\n"
            f"Real elapsed: {self.elapsed_real:.2f} s\n"
            f"Protocols: {proto_str}"
        )


class ReplayEngine:
    """Reads a PCAP file and yields PacketEvents with timing control.

    Usage:
        engine = ReplayEngine("path/to/file.pcap", speed=1.0)
        async for event in engine.replay():
            process(event)
    """

    def __init__(
        self,
        pcap_path: str | Path,
        speed: float = 1.0,
        direction: CaptureDirection = CaptureDirection.UNKNOWN,
        packet_callback: Optional[Callable[[PacketEvent | ARPFrame], None]] = None,
    ):
        if speed <= 0:
            raise ValueError("Speed must be positive")
        self.pcap_path = Path(pcap_path)
        if not self.pcap_path.exists():
            raise FileNotFoundError(f"PCAP not found: {self.pcap_path}")
        self.speed = speed
        self.parser = PacketParser(
            capture_file=str(self.pcap_path),
            direction=direction,
        )
        self.packet_callback = packet_callback
        self._stopped = False
        self._paused = False
        self.stats = ReplayStats()

    def stop(self) -> None:
        """Signal the replay to stop after the current packet."""
        self._stopped = True

    def pause(self) -> None:
        """Pause the replay."""
        self._paused = True

    def resume(self) -> None:
        """Resume a paused replay."""
        self._paused = False

    def _read_batch(self, reader: PcapReader, size: int = 64) -> list[Packet]:
        """Read a small batch from the PcapReader (runs in a worker thread)."""
        packets: list[Packet] = []
        for _ in range(size):
            try:
                pkt = reader.read_packet()
            except EOFError:
                break
            except Exception:
                logger.exception("PCAP read error at %s", self.pcap_path)
                break
            if pkt is None:
                break
            packets.append(pkt)
        return packets

    async def replay(self) -> AsyncIterator[PacketEvent | ARPFrame]:
        """Replay the PCAP file, yielding IP events and ARP frames.

        Packets are read incrementally from disk in small batches so large
        captures are never loaded into memory all at once. Inter-packet
        delays match the original capture, scaled by ``speed``. ARP frames
        carry Layer 2 observations and never enter the IP flow manager.
        """
        self._stopped = False
        self._paused = False
        self.stats = ReplayStats()

        logger.info("Opening PCAP: %s (speed=%.1fx)", self.pcap_path, self.speed)

        loop = asyncio.get_running_loop()
        reader = PcapReader(str(self.pcap_path))
        self.stats.start_time = time.monotonic()

        prev_ts: Optional[float] = None
        first_ts: Optional[float] = None
        last_ts: Optional[float] = None
        index = 0

        try:
            while not self._stopped:
                packets = await loop.run_in_executor(None, self._read_batch, reader)
                if not packets:
                    break

                for pkt in packets:
                    if self._stopped:
                        break

                    while self._paused:
                        await asyncio.sleep(0.05)
                        if self._stopped:
                            break

                    try:
                        ts = float(pkt.time)
                    except (AttributeError, TypeError):
                        ts = prev_ts if prev_ts is not None else 0.0

                    if first_ts is None:
                        first_ts = ts
                    last_ts = ts

                    if prev_ts is not None and ts > prev_ts:
                        delay = (ts - prev_ts) / self.speed
                        if delay >= MIN_SCHEDULABLE_DELAY_SECONDS:
                            await asyncio.sleep(delay)

                    prev_ts = ts
                    index += 1
                    self.stats.packets_read = index
                    self.stats.bytes_read += len(pkt)

                    event = self.parser.parse_any(pkt)
                    if event is None:
                        self.stats.packets_dropped += 1
                        continue

                    self.stats.packets_parsed += 1
                    if isinstance(event, ARPFrame):
                        self.stats.arp_frames += 1
                    proto = event.protocol.value
                    self.stats.protocols[proto] = self.stats.protocols.get(proto, 0) + 1

                    if self.packet_callback:
                        self.packet_callback(event)

                    yield event
        finally:
            reader.close()
            self.stats.end_time = time.monotonic()
            if first_ts is not None and last_ts is not None:
                self.stats.pcap_duration = last_ts - first_ts

        if self._stopped:
            logger.info("Replay stopped at packet %d", index)
        logger.info("Replay complete.\n%s", self.stats.summary())


def replay_sync(
    pcap_path: str | Path,
    speed: float = 1.0,
    direction: CaptureDirection = CaptureDirection.UNKNOWN,
) -> ReplayStats:
    """Synchronous replay for CLI and testing — prints stats when done.

    This is a convenience wrapper. For the real pipeline, use the async replay.
    """
    engine = ReplayEngine(pcap_path, speed=speed, direction=direction)

    async def _run() -> ReplayStats:
        async for _event in engine.replay():
            pass
        return engine.stats

    stats = asyncio.run(_run())
    return stats
