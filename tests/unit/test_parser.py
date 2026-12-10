"""Unit tests for packet parsing."""

import pytest
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.dns import DNS, DNSQR
from scapy.packet import Raw

from src.packets.parser import PacketParser, _parse_tcp_flags, _dns_type_name, _dns_rcode_name
from src.packets.schema import CaptureDirection, Protocol, PacketEvent


class TestTcpFlags:
    def test_syn(self):
        assert _parse_tcp_flags(0x02) == "SYN"

    def test_ack(self):
        assert _parse_tcp_flags(0x10) == "ACK"

    def test_syn_ack(self):
        assert _parse_tcp_flags(0x12) == "SYN-ACK"

    def test_fin_ack(self):
        assert _parse_tcp_flags(0x11) == "FIN-ACK"

    def test_psh_ack(self):
        assert _parse_tcp_flags(0x18) == "PSH-ACK"

    def test_rst(self):
        assert _parse_tcp_flags(0x04) == "RST"

    def test_empty(self):
        assert _parse_tcp_flags(0x00) == "NONE"

    def test_all_flags(self):
        result = _parse_tcp_flags(0x3F)
        assert "FIN" in result
        assert "SYN" in result
        assert "RST" in result
        assert "PSH" in result
        assert "ACK" in result
        assert "URG" in result


class TestDnsTypes:
    def test_a_record(self):
        assert _dns_type_name(1) == "A"

    def test_aaaa_record(self):
        assert _dns_type_name(28) == "AAAA"

    def test_txt_record(self):
        assert _dns_type_name(16) == "TXT"

    def test_unknown(self):
        assert _dns_type_name(99) == "TYPE99"


class TestDnsRcodes:
    def test_noerror(self):
        assert _dns_rcode_name(0) == "NOERROR"

    def test_nxdomain(self):
        assert _dns_rcode_name(3) == "NXDOMAIN"

    def test_unknown(self):
        assert _dns_rcode_name(99) == "RCODE99"


class TestPacketParser:
    def setup_method(self):
        self.parser = PacketParser(
            capture_file="test.pcap",
            direction=CaptureDirection.S2D,
        )

    def test_parse_tcp_packet(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="S")
        event = self.parser.parse(pkt)
        assert event is not None
        assert event.src_ip == "10.0.0.1"
        assert event.dst_ip == "10.0.0.2"
        assert event.src_port == 12345
        assert event.dst_port == 80
        assert event.protocol == Protocol.TCP
        assert event.tcp_flags == "SYN"
        assert event.capture_file == "test.pcap"
        assert event.capture_direction == CaptureDirection.S2D

    def test_parse_udp_packet(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5353, dport=53)
        event = self.parser.parse(pkt)
        assert event is not None
        assert event.protocol == Protocol.UDP
        assert event.src_port == 5353
        assert event.dst_port == 53

    def test_parse_icmp_packet(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / ICMP()
        event = self.parser.parse(pkt)
        assert event is not None
        assert event.protocol == Protocol.ICMP
        assert event.src_port is None
        assert event.dst_port is None

    def test_non_ip_packet_returns_none(self):
        pkt = Raw(b"not an IP packet")
        event = self.parser.parse(pkt)
        assert event is None

    def test_packet_length(self):
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=80) / Raw(b"hello")
        event = self.parser.parse(pkt)
        assert event is not None
        assert event.length == len(pkt)

    def test_no_payload_stored(self):
        """Verify that no raw payload content is stored in PacketEvent."""
        pkt = IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=80, dport=80) / Raw(b"secret data")
        event = self.parser.parse(pkt)
        assert event is not None
        event_dict = event.model_dump()
        assert "payload" not in event_dict
        assert "data" not in event_dict
        assert "raw" not in event_dict


class TestPacketEventSchema:
    def test_valid_event(self):
        event = PacketEvent(
            ts=1700000000.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=12345,
            dst_port=80,
            protocol=Protocol.TCP,
            length=64,
        )
        assert event.src_ip == "10.0.0.1"
        assert event.protocol == Protocol.TCP

    def test_frozen_model(self):
        event = PacketEvent(
            ts=1700000000.0,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            protocol=Protocol.UDP,
            length=64,
        )
        with pytest.raises(Exception):
            event.src_ip = "10.0.0.99"
