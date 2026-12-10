"""Flow state — the internal representation of a network flow.

A flow is a bidirectional (or unidirectional) sequence of packets sharing
a normalized 5-tuple. Each flow tracks counters, timing, and visibility.
"""

from __future__ import annotations

import bisect
import enum
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Optional

MAX_INTER_ARRIVALS = 4096


class Visibility(str, enum.Enum):
    """Visibility of the flow relative to the monitoring point.

    This is critical: features requiring reverse traffic are only
    valid when visibility is BIDIRECTIONAL.
    """

    BIDIRECTIONAL = "BIDIRECTIONAL"
    UNIDIRECTIONAL_S2D = "UNIDIRECTIONAL_S2D"
    UNIDIRECTIONAL_D2S = "UNIDIRECTIONAL_D2S"
    UNKNOWN = "UNKNOWN"


@dataclass
class FlowStats:
    """Running statistics for a flow — packet sizes and inter-arrival times."""

    packet_count: int = 0
    byte_count: int = 0
    first_seen: float = 0.0
    last_seen: float = 0.0

    # Per-direction counters
    s2d_packet_count: int = 0
    s2d_byte_count: int = 0
    d2s_packet_count: int = 0
    d2s_byte_count: int = 0

    # Packet size stats
    min_packet_size: int = 65535
    max_packet_size: int = 0
    _size_sum: float = 0.0
    _size_sum_sq: float = 0.0

    # Inter-arrival times, bounded to avoid unbounded per-flow memory.
    inter_arrivals: deque[float] = field(
        default_factory=lambda: deque(maxlen=MAX_INTER_ARRIVALS)
    )

    # Timing samples are kept sorted to handle out-of-order capture/replay.
    _timestamps: deque[float] = field(
        default_factory=lambda: deque(maxlen=MAX_INTER_ARRIVALS),
        repr=False,
        compare=False,
    )
    out_of_order_packets: int = 0

    def update(
        self,
        ts: float,
        length: int,
        direction: str,
    ) -> None:
        """Update flow stats with a new packet.

        Inter-arrival samples are bounded. Out-of-order timestamps are inserted
        into a sorted sample buffer and the affected IATs are rebuilt; this
        keeps timing features meaningful without allowing memory growth.
        """
        self.packet_count += 1
        self.byte_count += length

        if self.packet_count == 1 or ts < self.first_seen:
            self.first_seen = ts
        if ts > self.last_seen:
            self.last_seen = ts

        if direction == "s2d":
            self.s2d_packet_count += 1
            self.s2d_byte_count += length
        else:
            self.d2s_packet_count += 1
            self.d2s_byte_count += length

        if length < self.min_packet_size:
            self.min_packet_size = length
        if length > self.max_packet_size:
            self.max_packet_size = length

        self._size_sum += length
        self._size_sum_sq += length * length

        self._record_timestamp(ts)

    def _record_timestamp(self, ts: float) -> None:
        if not self._timestamps:
            self._timestamps.append(ts)
            return

        if ts >= self._timestamps[-1]:
            self._timestamps.append(ts)
            if len(self._timestamps) > 1:
                self.inter_arrivals.append(ts - self._timestamps[-2])
            if len(self.inter_arrivals) > len(self._timestamps) - 1:
                self.inter_arrivals.popleft()
            return

        self.out_of_order_packets += 1
        bisect.insort(self._timestamps, ts)
        self.inter_arrivals.clear()
        previous: Optional[float] = None
        for timestamp in self._timestamps:
            if previous is not None:
                self.inter_arrivals.append(timestamp - previous)
            previous = timestamp

    @property
    def duration(self) -> float:
        """Flow duration in seconds."""
        if self.packet_count < 2:
            return 0.0
        return self.last_seen - self.first_seen

    @property
    def mean_packet_size(self) -> float:
        if self.packet_count == 0:
            return 0.0
        return self._size_sum / self.packet_count

    @property
    def std_packet_size(self) -> float:
        if self.packet_count < 2:
            return 0.0
        var = (self._size_sum_sq / self.packet_count) - (self._mean_size ** 2)
        return max(0.0, var) ** 0.5

    @property
    def _mean_size(self) -> float:
        if self.packet_count == 0:
            return 0.0
        return self._size_sum / self.packet_count

    @property
    def packets_per_second(self) -> float:
        d = self.duration
        if d <= 0:
            return 0.0
        return self.packet_count / d

    @property
    def bytes_per_second(self) -> float:
        d = self.duration
        if d <= 0:
            return 0.0
        return self.byte_count / d

    @property
    def outbound_ratio(self) -> float:
        """Ratio of s2d bytes to d2s bytes. None if unidirectional."""
        if self.d2s_byte_count == 0:
            return float("inf") if self.s2d_byte_count > 0 else 0.0
        return self.s2d_byte_count / self.d2s_byte_count


@dataclass
class FlowState:
    """Complete state of a network flow.

    Identified by a normalized 5-tuple. Tracks all statistics needed
    for feature extraction and detection.
    """

    flow_id: str = field(default_factory=lambda: f"F-{uuid.uuid4().hex[:12]}")

    # 5-tuple (normalized)
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    protocol: str = ""

    # Visibility tracking — never fabricated
    visibility: Visibility = Visibility.UNKNOWN

    # The endpoint that sent the first observed packet (the flow initiator as
    # observed). Direction is relative to this endpoint, not merely this IP.
    original_src_ip: str = ""
    original_src_port: int = 0
    original_dst_ip: str = ""
    original_dst_port: int = 0

    # Running stats
    stats: FlowStats = field(default_factory=FlowStats)

    # Protocol-specific state
    syn_count: int = 0
    ack_count: int = 0
    rst_count: int = 0
    fin_count: int = 0
    icmp_echo_requests: int = 0

    # DNS state (aggregated for this flow)
    dns_query_count: int = 0
    dns_response_count: int = 0
    dns_long_queries: int = 0
    dns_nxdomain_count: int = 0
    dns_query_names: list[str] = field(default_factory=list)

    # TLS state
    tls_handshake_seen: bool = False
    tls_handshake_count: int = 0
    tls_version: Optional[str] = None
    tls_sni: Optional[str] = None

    # Last activity timestamp (for timeout checking)
    last_activity: float = 0.0

    def update_visibility(self, new_direction: str) -> None:
        """Update visibility based on observed packet direction.

        If we see traffic in both directions, mark as BIDIRECTIONAL.
        """
        if self.visibility == Visibility.BIDIRECTIONAL:
            return  # Already fully visible

        if new_direction == "s2d":
            if self.visibility == Visibility.UNIDIRECTIONAL_D2S:
                self.visibility = Visibility.BIDIRECTIONAL
            elif self.visibility == Visibility.UNKNOWN:
                self.visibility = Visibility.UNIDIRECTIONAL_S2D
        elif new_direction == "d2s":
            if self.visibility == Visibility.UNIDIRECTIONAL_S2D:
                self.visibility = Visibility.BIDIRECTIONAL
            elif self.visibility == Visibility.UNKNOWN:
                self.visibility = Visibility.UNIDIRECTIONAL_D2S

    @property
    def is_bidirectional(self) -> bool:
        return self.visibility == Visibility.BIDIRECTIONAL

    @property
    def age(self) -> float:
        """Seconds since last activity."""
        import time
        # Packet timestamps are Unix epoch times, not monotonic-clock values.
        return max(0.0, time.time() - self.last_activity) if self.last_activity > 0 else 0.0
