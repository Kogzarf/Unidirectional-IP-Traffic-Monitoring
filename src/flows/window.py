"""Rolling time-window state for aggregate traffic analysis.

Tracks per-window packet samples for DDoS, scanning, and other
window-based detections. Windows are bounded both by time and by a
maximum entry count so a long live capture cannot grow without limit.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field


@dataclass
class WindowEntry:
    """A single timestamped packet sample in a sliding window."""

    ts: float
    value: float = 1.0
    src_ip: str = ""
    dst_ip: str = ""
    dst_port: int | None = None
    tcp_syn: bool = False


@dataclass
class SlidingWindow:
    """A single sliding window of a given duration."""

    duration_seconds: float
    entries: deque[WindowEntry] = field(default_factory=deque)
    max_entries: int = 200_000

    def add(
        self,
        ts: float,
        value: float = 1.0,
        src_ip: str = "",
        dst_ip: str = "",
        dst_port: int | None = None,
        tcp_syn: bool = False,
    ) -> None:
        """Add a timestamped sample to the window."""
        self.entries.append(
            WindowEntry(
                ts=ts,
                value=value,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                tcp_syn=tcp_syn,
            )
        )
        self._evict(ts)
        while len(self.entries) > self.max_entries:
            self.entries.popleft()

    def _evict(self, current_ts: float) -> None:
        """Remove entries older than the window duration."""
        cutoff = current_ts - self.duration_seconds
        while self.entries and self.entries[0].ts < cutoff:
            self.entries.popleft()

    def count(self, current_ts: float | None = None) -> int:
        if current_ts is not None:
            self._evict(current_ts)
        return len(self.entries)

    def total_value(self, current_ts: float | None = None) -> float:
        if current_ts is not None:
            self._evict(current_ts)
        return sum(e.value for e in self.entries)

    def unique_sources(self, current_ts: float | None = None) -> set[str]:
        if current_ts is not None:
            self._evict(current_ts)
        return {e.src_ip for e in self.entries if e.src_ip}

    def unique_destinations(self, current_ts: float | None = None) -> set[str]:
        if current_ts is not None:
            self._evict(current_ts)
        return {e.dst_ip for e in self.entries if e.dst_ip}

    def unique_ports(self, current_ts: float | None = None) -> set[int]:
        if current_ts is not None:
            self._evict(current_ts)
        return {e.dst_port for e in self.entries if e.dst_port is not None}


@dataclass
class SourceWindowTracker:
    """Tracks per-source sliding windows for scan detection."""

    duration_seconds: float
    windows: dict[str, SlidingWindow] = field(default_factory=dict)

    def add(self, source_ip: str, ts: float) -> None:
        if source_ip not in self.windows:
            self.windows[source_ip] = SlidingWindow(self.duration_seconds)
        self.windows[source_ip].add(ts, src_ip=source_ip)

    def get_count(self, source_ip: str, ts: float) -> int:
        if source_ip not in self.windows:
            return 0
        return self.windows[source_ip].count(ts)

    def evict_stale(self, current_ts: float) -> None:
        empty = [ip for ip, w in self.windows.items() if w.count(current_ts) == 0]
        for ip in empty:
            del self.windows[ip]


class WindowManager:
    """Manages multiple rolling windows for aggregate traffic analysis."""

    def __init__(self, window_sizes: list[float] | None = None):
        if window_sizes is None:
            window_sizes = [1.0, 5.0, 30.0, 60.0]

        self.windows: dict[float, SlidingWindow] = {
            size: SlidingWindow(duration_seconds=size) for size in window_sizes
        }
        self.total_packets: int = 0
        self.total_bytes: int = 0

    def reset(self) -> None:
        for window in self.windows.values():
            window.entries.clear()
        self.total_packets = 0
        self.total_bytes = 0

    def add_packet(
        self,
        ts: float,
        src_ip: str,
        dst_ip: str,
        dst_port: int | None,
        length: int,
        tcp_syn: bool = False,
    ) -> None:
        self.total_packets += 1
        self.total_bytes += length
        for window in self.windows.values():
            window.add(
                ts,
                value=length,
                src_ip=src_ip,
                dst_ip=dst_ip,
                dst_port=dst_port,
                tcp_syn=tcp_syn,
            )

    def get_stats(self, window_size: float, ts: float) -> dict:
        if window_size not in self.windows:
            return {}

        window = self.windows[window_size]
        window._evict(ts)
        return {
            "packet_count": len(window.entries),
            "unique_sources": len(window.unique_sources()),
            "unique_destinations": len(window.unique_destinations()),
            "unique_ports": len(window.unique_ports()),
            "byte_count": int(window.total_value()),
        }

    def get_source_stats(self, window_size: float, source_ip: str, ts: float) -> dict:
        """Return scan-relevant window data for one initiating source only.

        Global port counts include reply packets whose destination is a client's
        ephemeral port. Those ports are not scan targets, so port-scan logic
        must always operate on packets sent by the potential scanner itself.
        """
        if window_size not in self.windows or not source_ip:
            return {
                "packet_count": 0,
                "unique_destinations": 0,
                "unique_ports": 0,
                "syn_count": 0,
            }
        window = self.windows[window_size]
        window._evict(ts)
        entries = [entry for entry in window.entries if entry.src_ip == source_ip]
        return {
            "packet_count": len(entries),
            "unique_destinations": len({entry.dst_ip for entry in entries if entry.dst_ip}),
            "unique_ports": len(
                {entry.dst_port for entry in entries if entry.dst_port is not None}
            ),
            "syn_count": sum(1 for entry in entries if entry.tcp_syn),
        }

    def get_packets_per_second(self, window_size: float, ts: float) -> float:
        if window_size not in self.windows:
            return 0.0
        window = self.windows[window_size]
        window._evict(ts)
        if not window.entries:
            return 0.0
        effective_duration = ts - window.entries[0].ts
        if effective_duration <= 0:
            return float(len(window.entries))
        return len(window.entries) / effective_duration

    def get_bytes_per_second(self, window_size: float, ts: float) -> float:
        if window_size not in self.windows:
            return 0.0
        window = self.windows[window_size]
        window._evict(ts)
        if not window.entries:
            return 0.0
        effective_duration = ts - window.entries[0].ts
        if effective_duration <= 0:
            return float(window.total_value())
        return window.total_value() / effective_duration
