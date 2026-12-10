"""Flow manager — creates, updates, and expires flows.

Receives PacketEvents and routes them to the correct FlowState.
Emits completed flows for feature extraction.
"""

from __future__ import annotations

import logging
from collections import OrderedDict
from collections.abc import Callable

from src.flows.flow import FlowState, Visibility
from src.flows.window import WindowManager
from src.packets.schema import PacketEvent, Protocol

logger = logging.getLogger(__name__)


def build_flow_key(event: PacketEvent) -> tuple[str, str, int, int, str]:
    """Build a collision-free, direction-independent flow key.

    The key is the unordered pair of complete endpoints ``(ip, port)``, not
    independently sorted IPs and ports. Sorting IPs and ports separately can
    pair the wrong address with the wrong port (e.g. A:1234 -> B:80 and
    A:80 -> B:1234 would otherwise collide).

    Protocols without ports use port 0 and sort only by address.
    """
    if event.protocol in (Protocol.TCP, Protocol.UDP):
        first = (event.src_ip, event.src_port if event.src_port is not None else 0)
        second = (event.dst_ip, event.dst_port if event.dst_port is not None else 0)
        left, right = sorted((first, second))
        return (left[0], right[0], left[1], right[1], event.protocol.value)

    ips = sorted((event.src_ip, event.dst_ip))
    return (ips[0], ips[1], 0, 0, event.protocol.value)


def _endpoint(event: PacketEvent, source: bool = True) -> tuple[str, int]:
    ip = event.src_ip if source else event.dst_ip
    port = event.src_port if source else event.dst_port
    return (ip, port if port is not None else 0)


def _determine_direction(event: PacketEvent, flow: FlowState) -> str:
    """Determine S2D/D2S relative to the first observed sender.

    Comparing only the source IP fails when two hosts have multiple flows, or
    when both endpoints share an IP (tests/loopback). The port is part of the
    endpoint identity.
    """
    if _endpoint(event) == (flow.original_src_ip, flow.original_src_port):
        return "s2d"
    return "d2s"


class FlowManager:
    """Manages the lifecycle of flows.

    Receives PacketEvents, updates flow state, handles timeouts,
    and emits completed flows via a callback.
    """

    def __init__(
        self,
        idle_timeout: float = 60.0,
        max_duration: float = 3600.0,
        max_flows: int = 1_000_000,
        window_sizes: list[float] | None = None,
        on_flow_closed: Callable[[FlowState], None] | None = None,
        timeout_check_interval: float = 1.0,
    ):
        self.idle_timeout = idle_timeout
        self.max_duration = max_duration
        self.max_flows = max_flows
        self.on_flow_closed = on_flow_closed
        self.timeout_check_interval = max(0.0, timeout_check_interval)

        # Active flows indexed by flow key
        self._flows: OrderedDict[tuple, FlowState] = OrderedDict()

        # Global window manager for aggregate stats
        self.window_manager = WindowManager(window_sizes)

        # Per-source window for scan detection
        self._source_windows: dict[float, dict[str, list[float]]] = {}

        # Stats and observable drop/closure accounting
        self.total_packets: int = 0
        self.dropped_packets: int = 0
        self.dropped_invalid_transport: int = 0
        self.total_flows_created: int = 0
        self.total_flows_closed: int = 0
        self.closure_reasons: dict[str, int] = {
            "idle": 0,
            "max_duration": 0,
            "memory_pressure": 0,
            "shutdown": 0,
        }
        self._last_timeout_check = None

    @property
    def active_flow_count(self) -> int:
        return len(self._flows)

    def process_packet(self, event: PacketEvent) -> FlowState | None:
        """Process a single packet event.

        Returns the FlowState if the packet was processed, or None if dropped.
        If a flow was closed due to timeout, returns the closed FlowState
        via the on_flow_closed callback.
        """
        self.total_packets += 1

        # Every parsed IP packet contributes to aggregate traffic windows,
        # including non-first fragments that correctly have no transport ports.
        # Such fragments cannot safely be placed in a 5-tuple flow, so they are
        # counted here and then excluded from per-flow state below.
        self.window_manager.add_packet(
            ts=event.ts,
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
            dst_port=event.dst_port,
            length=event.length,
            tcp_syn=(
                event.protocol == Protocol.TCP
                and bool(event.tcp_flags)
                and "SYN" in event.tcp_flags
                and "ACK" not in event.tcp_flags
            ),
        )
        if event.protocol in (Protocol.TCP, Protocol.UDP) and (
            event.src_port is None or event.dst_port is None
        ):
            self.dropped_packets += 1
            self.dropped_invalid_transport += 1
            return None

        key = build_flow_key(event)

        # Find or create flow
        if key in self._flows:
            flow = self._flows[key]
        else:
            flow = self._create_flow(event, key)

        # Determine direction
        direction = _determine_direction(event, flow)

        # Update flow
        flow.stats.update(
            ts=event.ts,
            length=event.length,
            direction=direction,
        )
        flow.update_visibility(direction)
        flow.last_activity = event.ts

        # Update protocol-specific state
        self._update_protocol_state(flow, event)

        # Move to end of OrderedDict (most recently active)
        self._flows.move_to_end(key)

        # Check for expired flows
        self.check_timeouts(event.ts)

        # Enforce memory limit
        self._enforce_limit()

        return flow

    def _create_flow(self, event: PacketEvent, key: tuple) -> FlowState:
        """Create a new flow from a packet event.

        Stats are initialized clean — the caller will call stats.update()
        immediately after this returns.
        """
        flow = FlowState(
            src_ip=key[0],
            dst_ip=key[1],
            src_port=key[2],
            dst_port=key[3],
            protocol=key[4],
            visibility=Visibility.UNKNOWN,
            original_src_ip=event.src_ip,
            original_src_port=event.src_port or 0,
            original_dst_ip=event.dst_ip,
            original_dst_port=event.dst_port or 0,
        )
        flow.last_activity = event.ts

        # Initial visibility based on first packet direction
        if event.src_ip == flow.original_src_ip:
            flow.visibility = Visibility.UNIDIRECTIONAL_S2D
        else:
            flow.visibility = Visibility.UNIDIRECTIONAL_D2S

        self._flows[key] = flow
        self.total_flows_created += 1
        logger.debug("New flow: %s (%s:%d -> %s:%d)", flow.flow_id, key[0], key[2], key[1], key[3])

        return flow

    def _update_protocol_state(self, flow: FlowState, event: PacketEvent) -> None:
        """Update protocol-specific counters on the flow."""
        if event.protocol == Protocol.TCP and event.tcp_flags:
            flags = event.tcp_flags
            if "SYN" in flags and "ACK" not in flags:
                flow.syn_count += 1
            elif "ACK" in flags:
                flow.ack_count += 1
            if "RST" in flags:
                flow.rst_count += 1
            if "FIN" in flags:
                flow.fin_count += 1

        if event.protocol in (Protocol.ICMP, Protocol.ICMPV6) and event.icmp_type in (8, 128):
            # ICMP echo request (IPv4 type 8) / ICMPv6 echo request (type 128).
            flow.icmp_echo_requests += 1

        if event.dns:
            if event.dns.query_name:
                flow.dns_query_count += 1
                if len(event.dns.query_name) > 50:
                    flow.dns_long_queries += 1
                if len(flow.dns_query_names) < 5000:
                    flow.dns_query_names.append(event.dns.query_name)
            if event.dns.response_code:
                flow.dns_response_count += 1
                if event.dns.response_code == "NXDOMAIN":
                    flow.dns_nxdomain_count += 1

        if event.tls:
            flow.tls_handshake_seen = True
            flow.tls_handshake_count += 1
            if event.tls.version:
                flow.tls_version = event.tls.version
            if event.tls.sni:
                flow.tls_sni = event.tls.sni

    def check_timeouts(self, current_ts: float) -> list[FlowState]:
        """Close flows that have exceeded idle or max duration timeout.

        Public so live-capture loops can call it periodically even when no
        new packets arrive (otherwise idle flows would never be flushed).
        Returns the list of flows closed by this call.
        """
        # A replay may contain out-of-order timestamps. Never let its clock move
        # backwards and repeatedly rescan or extend already-expired flow state.
        if self._last_timeout_check is not None:
            current_ts = max(current_ts, self._last_timeout_check)
            if (
                self.timeout_check_interval > 0
                and current_ts - self._last_timeout_check < self.timeout_check_interval
            ):
                return []
        self._last_timeout_check = current_ts

        expired_keys: list[tuple] = []
        reasons: dict[tuple, str] = {}
        for key, flow in self._flows.items():
            idle_time = current_ts - flow.last_activity
            duration = current_ts - flow.stats.first_seen

            if duration > self.max_duration:
                expired_keys.append(key)
                reasons[key] = "max_duration"
            elif idle_time > self.idle_timeout:
                expired_keys.append(key)
                reasons[key] = "idle"

        closed: list[FlowState] = []

        for key in expired_keys:
            flow = self._flows.pop(key)
            self.total_flows_closed += 1
            self.closure_reasons[reasons[key]] += 1
            closed.append(flow)
            logger.debug("Flow closed (timeout): %s", flow.flow_id)
            if self.on_flow_closed:
                self.on_flow_closed(flow)

        return closed

    def _enforce_limit(self) -> None:
        """Evict oldest flows if memory limit exceeded."""
        while len(self._flows) > self.max_flows:
            _key, flow = self._flows.popitem(last=False)
            self.total_flows_closed += 1
            self.closure_reasons["memory_pressure"] += 1
            logger.debug("Flow evicted (memory limit): %s", flow.flow_id)
            if self.on_flow_closed:
                self.on_flow_closed(flow)

    def close_all(self) -> list[FlowState]:
        """Close all active flows. Called at end of replay."""
        closed = []
        while self._flows:
            _key, flow = self._flows.popitem(last=False)
            self.total_flows_closed += 1
            self.closure_reasons["shutdown"] += 1
            closed.append(flow)
            if self.on_flow_closed:
                self.on_flow_closed(flow)
        return closed

    def get_active_flows(self) -> list[FlowState]:
        """Return a list of all active flows."""
        return list(self._flows.values())
