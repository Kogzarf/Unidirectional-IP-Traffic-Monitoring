"""Unit tests for flow engine — FlowState, FlowManager, direction, visibility."""

import pytest
from src.flows.flow import FlowState, FlowStats, Visibility
from src.flows.flow_manager import FlowManager, build_flow_key
from src.flows.window import SlidingWindow, WindowManager
from src.packets.schema import PacketEvent, Protocol, CaptureDirection
from src.packets.schema import FragmentMetadata


def _make_event(
    ts: float,
    src_ip: str = "10.0.0.1",
    dst_ip: str = "10.0.0.2",
    src_port: int = 12345,
    dst_port: int = 80,
    protocol: Protocol = Protocol.TCP,
    length: int = 64,
    tcp_flags: str | None = None,
) -> PacketEvent:
    return PacketEvent(
        ts=ts,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        length=length,
        tcp_flags=tcp_flags,
    )


class TestFlowKey:
    def test_normalized_key(self):
        e1 = _make_event(ts=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80)
        e2 = _make_event(ts=1, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=12345)
        k1 = build_flow_key(e1)
        k2 = build_flow_key(e2)
        assert k1 == k2

    def test_different_flows(self):
        e1 = _make_event(ts=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80)
        e2 = _make_event(ts=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=443)
        assert build_flow_key(e1) != build_flow_key(e2)

    def test_endpoint_pairs_do_not_collide_when_ports_are_reversed(self):
        """The port must stay paired with its IP address in a flow key."""
        first = _make_event(
            ts=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80
        )
        second = _make_event(
            ts=0, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=80, dst_port=12345
        )
        assert build_flow_key(first) != build_flow_key(second)


class TestFlowStats:
    def test_update_counters(self):
        stats = FlowStats()
        stats.update(ts=1.0, length=100, direction="s2d")
        stats.update(ts=2.0, length=200, direction="d2s")
        assert stats.packet_count == 2
        assert stats.byte_count == 300
        assert stats.s2d_packet_count == 1
        assert stats.s2d_byte_count == 100
        assert stats.d2s_packet_count == 1
        assert stats.d2s_byte_count == 200

    def test_duration(self):
        stats = FlowStats()
        stats.update(ts=10.0, length=64, direction="s2d")
        stats.update(ts=15.0, length=64, direction="s2d")
        assert stats.duration == 5.0

    def test_inter_arrival(self):
        stats = FlowStats()
        stats.update(ts=1.0, length=64, direction="s2d")
        stats.update(ts=1.5, length=64, direction="s2d")
        stats.update(ts=2.5, length=64, direction="s2d")
        assert len(stats.inter_arrivals) == 2
        assert stats.inter_arrivals[0] == pytest.approx(0.5)
        assert stats.inter_arrivals[1] == pytest.approx(1.0)

    def test_packet_size_stats(self):
        stats = FlowStats()
        stats.update(ts=1.0, length=100, direction="s2d")
        stats.update(ts=2.0, length=200, direction="s2d")
        stats.update(ts=3.0, length=150, direction="s2d")
        assert stats.min_packet_size == 100
        assert stats.max_packet_size == 200
        assert stats.mean_packet_size == pytest.approx(150.0)

    def test_rates(self):
        stats = FlowStats()
        stats.update(ts=0.0, length=1000, direction="s2d")
        stats.update(ts=1.0, length=1000, direction="s2d")
        assert stats.packets_per_second == pytest.approx(2.0)
        assert stats.bytes_per_second == pytest.approx(2000.0)

    def test_age_uses_epoch_packet_timestamp(self, monkeypatch):
        flow = FlowState()
        flow.last_activity = 100.0
        monkeypatch.setattr("time.time", lambda: 105.0)
        assert flow.age == pytest.approx(5.0)


class TestVisibility:
    def test_initial_unknown(self):
        flow = FlowState()
        assert flow.visibility == Visibility.UNKNOWN

    def test_unidirectional_s2d(self):
        flow = FlowState()
        flow.update_visibility("s2d")
        assert flow.visibility == Visibility.UNIDIRECTIONAL_S2D

    def test_unidirectional_d2s(self):
        flow = FlowState()
        flow.update_visibility("d2s")
        assert flow.visibility == Visibility.UNIDIRECTIONAL_D2S

    def test_becomes_bidirectional(self):
        flow = FlowState()
        flow.update_visibility("s2d")
        assert flow.visibility == Visibility.UNIDIRECTIONAL_S2D
        flow.update_visibility("d2s")
        assert flow.visibility == Visibility.BIDIRECTIONAL

    def test_stays_bidirectional(self):
        flow = FlowState()
        flow.update_visibility("s2d")
        flow.update_visibility("d2s")
        flow.update_visibility("s2d")
        assert flow.visibility == Visibility.BIDIRECTIONAL


class TestFlowManager:
    def test_create_flow(self):
        fm = FlowManager()
        event = _make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2")
        flow = fm.process_packet(event)
        assert flow is not None
        assert fm.active_flow_count == 1

    def test_same_flow_updated(self):
        fm = FlowManager()
        e1 = _make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2")
        e2 = _make_event(ts=2.0, src_ip="10.0.0.1", dst_ip="10.0.0.2")
        fm.process_packet(e1)
        fm.process_packet(e2)
        assert fm.active_flow_count == 1
        flow = fm.get_active_flows()[0]
        assert flow.stats.packet_count == 2

    def test_bidirectional_flow(self):
        fm = FlowManager()
        e1 = _make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2")
        e2 = _make_event(ts=2.0, src_ip="10.0.0.2", dst_ip="10.0.0.1", src_port=80, dst_port=12345)
        fm.process_packet(e1)
        fm.process_packet(e2)
        flow = fm.get_active_flows()[0]
        assert flow.visibility == Visibility.BIDIRECTIONAL
        assert flow.is_bidirectional

    def test_bidirectional_flow_when_both_endpoints_share_an_ip(self):
        fm = FlowManager()
        fm.process_packet(
            _make_event(ts=1.0, src_ip="127.0.0.1", dst_ip="127.0.0.1", src_port=50000, dst_port=8000)
        )
        fm.process_packet(
            _make_event(ts=2.0, src_ip="127.0.0.1", dst_ip="127.0.0.1", src_port=8000, dst_port=50000)
        )
        flow = fm.get_active_flows()[0]
        assert flow.visibility == Visibility.BIDIRECTIONAL
        assert flow.stats.s2d_packet_count == 1
        assert flow.stats.d2s_packet_count == 1

    def test_timeout_closes_flow(self):
        fm = FlowManager(idle_timeout=10.0)
        e1 = _make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2")
        fm.process_packet(e1)
        assert fm.active_flow_count == 1
        # Process packet that triggers timeout check
        e_other = _make_event(ts=100.0, src_ip="10.0.0.3", dst_ip="10.0.0.4")
        fm.process_packet(e_other)
        assert fm.active_flow_count == 1  # other flow, but first should be expired
        # The first flow should have been closed

    def test_close_all(self):
        fm = FlowManager()
        fm.process_packet(_make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2"))
        fm.process_packet(_make_event(ts=1.0, src_ip="10.0.0.3", dst_ip="10.0.0.4"))
        closed = fm.close_all()
        assert len(closed) == 2
        assert fm.active_flow_count == 0

    def test_callback_on_close(self):
        closed_flows = []
        fm = FlowManager(on_flow_closed=lambda f: closed_flows.append(f))
        fm.process_packet(_make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2"))
        fm.close_all()
        assert len(closed_flows) == 1

    def test_tcp_flags_tracked(self):
        fm = FlowManager()
        fm.process_packet(_make_event(ts=1.0, tcp_flags="SYN"))
        fm.process_packet(_make_event(ts=2.0, tcp_flags="SYN-ACK"))
        fm.process_packet(_make_event(ts=3.0, tcp_flags="ACK"))
        flow = fm.get_active_flows()[0]
        assert flow.syn_count == 1
        assert flow.ack_count == 2  # SYN-ACK + ACK

    def test_window_manager_updated(self):
        fm = FlowManager()
        fm.process_packet(_make_event(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2"))
        assert fm.window_manager.total_packets == 1

    def test_non_first_fragment_counts_in_window_but_not_a_flow(self):
        fm = FlowManager()
        fragment = _make_event(ts=1.0, src_port=None, dst_port=None, protocol=Protocol.TCP)
        fragment = fragment.model_copy(
            update={"fragment": FragmentMetadata(is_fragment=True, first_fragment=False, offset=1)}
        )
        assert fm.process_packet(fragment) is None
        assert fm.active_flow_count == 0
        assert fm.window_manager.total_packets == 1
        assert fm.dropped_invalid_transport == 1


class TestSlidingWindow:
    def test_add_and_count(self):
        w = SlidingWindow(duration_seconds=10.0)
        w.add(ts=1.0)
        w.add(ts=5.0)
        w.add(ts=15.0)  # Outside window if current_ts=20
        assert w.count(20.0) == 1  # Only the 15.0 entry

    def test_count_within_window(self):
        w = SlidingWindow(duration_seconds=10.0)
        w.add(ts=1.0)
        w.add(ts=5.0)
        w.add(ts=9.0)
        assert w.count(10.0) == 3

    def test_eviction(self):
        w = SlidingWindow(duration_seconds=5.0)
        w.add(ts=1.0)
        w.add(ts=6.0)
        w.add(ts=8.0)
        w._evict(10.0)
        assert len(w.entries) == 2  # 6.0 and 8.0 remain (within 5s of 10.0)


class TestWindowManager:
    def test_add_packet(self):
        wm = WindowManager(window_sizes=[1.0, 5.0])
        wm.add_packet(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, length=64)
        assert wm.total_packets == 1
        assert wm.total_bytes == 64

    def test_get_stats(self):
        wm = WindowManager(window_sizes=[5.0])
        wm.add_packet(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, length=64)
        wm.add_packet(ts=2.0, src_ip="10.0.0.3", dst_ip="10.0.0.2", dst_port=443, length=128)
        stats = wm.get_stats(5.0, 3.0)
        assert stats["packet_count"] == 2
        assert stats["unique_sources"] == 2
        assert stats["unique_destinations"] == 1
        assert stats["unique_ports"] == 2
