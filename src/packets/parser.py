"""Scapy-based packet parser — converts raw packets to PacketEvents.

Extracts only metadata. No payload is stored or logged. TLS handling reads
only the ClientHello header fields needed for a fingerprint/SNI; application
payload is never decrypted or retained.

Supported packet shapes:
- IPv4 and IPv6 (including IPv6 extension headers as decoded by Scapy)
- Ethernet, single/double VLAN tags, and raw IP links
- TCP, UDP, ICMP, and ICMPv6
- IPv4 and IPv6 fragments (first fragment is parsed; non-first fragments are
  metadata-only and never get invented ports)

Unsupported or malformed packets are counted and dropped; they are never
turned into synthetic events.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrFragment, _ICMPv6
from scapy.layers.l2 import ARP, Dot1Q, Ether
from scapy.layers.tls.handshake import TLSClientHello
from scapy.packet import NoPayload, Packet

from src.packets.schema import (
    ARPFrame,
    ARPOperation,
    CaptureDirection,
    DNSMetadata,
    FragmentMetadata,
    L2Metadata,
    PacketEvent,
    Protocol,
    TLSMetadata,
)

logger = logging.getLogger(__name__)


@dataclass
class ParseStats:
    """Observable parser accounting. A packet is parsed xor dropped."""

    packets_seen: int = 0
    packets_parsed: int = 0
    dropped_no_ip: int = 0
    dropped_malformed: int = 0
    dropped_non_first_fragment: int = 0
    dropped_unsupported: int = 0
    truncated: int = 0
    ipv4_packets: int = 0
    ipv6_packets: int = 0
    vlan_tagged: int = 0
    fragmented_packets: int = 0
    arp_frames: int = 0
    ethernet_frames: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "packets_seen": self.packets_seen,
            "packets_parsed": self.packets_parsed,
            "dropped_no_ip": self.dropped_no_ip,
            "dropped_malformed": self.dropped_malformed,
            "dropped_non_first_fragment": self.dropped_non_first_fragment,
            "dropped_unsupported": self.dropped_unsupported,
            "truncated": self.truncated,
            "ipv4_packets": self.ipv4_packets,
            "ipv6_packets": self.ipv6_packets,
            "vlan_tagged": self.vlan_tagged,
            "fragmented_packets": self.fragmented_packets,
            "arp_frames": self.arp_frames,
            "ethernet_frames": self.ethernet_frames,
        }


def _parse_tcp_flags(flags: int) -> str:
    """Convert TCP flags bitmask to human-readable string."""
    flag_names = []
    if flags & 0x01:
        flag_names.append("FIN")
    if flags & 0x02:
        flag_names.append("SYN")
    if flags & 0x04:
        flag_names.append("RST")
    if flags & 0x08:
        flag_names.append("PSH")
    if flags & 0x10:
        flag_names.append("ACK")
    if flags & 0x20:
        flag_names.append("URG")
    return "-".join(flag_names) if flag_names else "NONE"


def _parse_dns(packet: Packet) -> Optional[DNSMetadata]:
    """Extract DNS metadata from a DNS packet."""
    try:
        dns_layer = packet.getlayer(DNS)
        if dns_layer is None:
            return None

        query_name = None
        query_type = None
        # Scapy 2.7 represents DNS sections as lists. ``getfieldval`` avoids
        # its deprecated compatibility accessor while remaining compatible
        # with older packet objects.
        qd = dns_layer.getfieldval("qd")
        if isinstance(qd, list):
            qd = qd[0] if qd else None
        if dns_layer.qr == 0 and qd is not None:
            qname = getattr(qd, "qname", None)
            if qname is not None:
                raw = qname.decode("utf-8", errors="replace") if isinstance(qname, bytes) else str(qname)
                query_name = raw.rstrip(".")
            query_type = _dns_type_name(int(qd.qtype))

        response_code = None
        response_data = None
        if dns_layer.qr == 1:
            response_code = _dns_rcode_name(int(dns_layer.rcode))
            answer = dns_layer.getfieldval("an")
            if isinstance(answer, list):
                answer = answer[0] if answer else None
            rdata = getattr(answer, "rdata", None) if answer is not None else None
            if rdata:
                if isinstance(rdata, bytes):
                    response_data = rdata.decode("utf-8", errors="replace")[:512]
                else:
                    response_data = str(rdata)[:512]

        return DNSMetadata(
            query_name=query_name,
            query_type=query_type,
            response_code=response_code,
            response_data=response_data,
            is_recursive=bool(dns_layer.ra),
        )
    except Exception:
        logger.debug("Failed to parse DNS metadata", exc_info=True)
        return None


def _parse_tls(packet: Packet) -> Optional[TLSMetadata]:
    """Extract visible TLS metadata — no decryption.

    Tries Scapy TLSClientHello layer first, then falls back to
    raw byte inspection for TLS records written by wrpcap.
    """
    try:
        client_hello = packet.getlayer(TLSClientHello)
        if client_hello is not None:
            version = None
            if getattr(client_hello, "version", None):
                version = _tls_version_name(client_hello.version)

            sni = None
            extensions = getattr(client_hello, "extensions", None)
            if extensions:
                for ext in extensions:
                    servernames = getattr(ext, "servernames", None)
                    if servernames:
                        for sn in servernames:
                            servername = getattr(sn, "servername", None)
                            if servername:
                                sni = servername.decode("utf-8", errors="replace")
                                break

            return TLSMetadata(version=version, sni=sni, payload_inspected=False)

        # Fallback: detect a TLS ClientHello from the first TCP segment.
        # Only the record/handshake header and SNI are read.
        tcp = packet.getlayer(TCP)
        if tcp is None:
            return None
        payload = bytes(tcp.payload)
        if len(payload) < 6:
            return None
        if payload[0] == 0x16 and payload[1] == 0x03 and payload[2] in (0x00, 0x01, 0x02, 0x03):
            version = _tls_version_name(int.from_bytes(payload[1:3], "big"))
            record_len = min(int.from_bytes(payload[3:5], "big"), len(payload) - 5)
            if len(payload) >= 6 and payload[5] == 0x01:
                sni = _parse_sni_from_raw_clienthello(payload[5:5 + record_len])
                return TLSMetadata(version=version, sni=sni, payload_inspected=False)
    except Exception:
        logger.debug("Failed to parse TLS metadata", exc_info=True)
    return None


def _parse_sni_from_raw_clienthello(hs_data: bytes) -> Optional[str]:
    """Extract SNI from raw ClientHello handshake data."""
    try:
        if len(hs_data) < 43:
            return None
        offset = 43

        sid_len = hs_data[offset]
        offset += 1 + sid_len

        if offset + 2 > len(hs_data):
            return None
        cipher_len = int.from_bytes(hs_data[offset:offset + 2], "big")
        offset += 2 + cipher_len

        if offset >= len(hs_data):
            return None
        comp_len = hs_data[offset]
        offset += 1 + comp_len

        if offset + 2 > len(hs_data):
            return None
        ext_len = int.from_bytes(hs_data[offset:offset + 2], "big")
        ext_end = min(offset + 2 + ext_len, len(hs_data))
        offset += 2

        while offset + 4 <= ext_end:
            ext_type = int.from_bytes(hs_data[offset:offset + 2], "big")
            ext_data_len = int.from_bytes(hs_data[offset + 2:offset + 4], "big")
            ext_data = hs_data[offset + 4:offset + 4 + ext_data_len]

            if ext_type == 0x0000:
                if len(ext_data) >= 5:
                    name_len = int.from_bytes(ext_data[3:5], "big")
                    return ext_data[5:5 + name_len].decode("utf-8", errors="replace")
                return ""

            offset += 4 + ext_data_len

    except (IndexError, ValueError):
        pass
    return None


def _dns_type_name(qtype: int) -> str:
    """Map DNS query type integer to name."""
    type_map = {
        1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
        15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
    }
    return type_map.get(qtype, f"TYPE{qtype}")


def _dns_rcode_name(rcode: int) -> str:
    """Map DNS response code to name."""
    rcode_map = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP"}
    return rcode_map.get(rcode, f"RCODE{rcode}")


def _tls_version_name(version: int) -> str:
    """Map TLS version number to name."""
    version_map = {
        0x0300: "SSLv3", 0x0301: "TLSv1.0", 0x0302: "TLSv1.1",
        0x0303: "TLSv1.2", 0x0304: "TLSv1.3",
    }
    return version_map.get(version, f"0x{version:04x}")


def _protocol_from_ip_number(number: int) -> Protocol:
    return {6: Protocol.TCP, 17: Protocol.UDP, 1: Protocol.ICMP, 58: Protocol.ICMPV6}.get(
        number, Protocol.OTHER
    )


def _walk_layers(packet: Packet):
    """Yield each decoded layer once without following Scapy's NoPayload loop."""
    layer: Packet | NoPayload = packet
    seen: set[int] = set()
    while isinstance(layer, Packet) and not isinstance(layer, NoPayload):
        # Defensive guard for malformed packets or custom Scapy layers that
        # point their payload back to themselves.
        if id(layer) in seen:
            break
        seen.add(id(layer))
        yield layer
        layer = layer.payload


def _vlan_ids(packet: Packet) -> list[int]:
    return [int(layer.vlan) for layer in _walk_layers(packet) if isinstance(layer, Dot1Q)]


def _normalize_mac(value: object) -> Optional[str]:
    """Return a canonical lower-case MAC address or None if unavailable."""
    if value is None:
        return None
    if isinstance(value, bytes):
        if len(value) != 6:
            return None
        return ":".join(f"{byte:02x}" for byte in value)
    text = str(value).strip().lower().replace("-", ":")
    parts = text.split(":")
    if len(parts) != 6:
        return None
    if not all(len(part) == 2 and all(char in "0123456789abcdef" for char in part) for part in parts):
        return None
    return text


def _l2_metadata(packet: Packet) -> Optional[L2Metadata]:
    ether = packet.getlayer(Ether)
    if ether is None:
        return None
    return L2Metadata(
        src_mac=_normalize_mac(getattr(ether, "src", None)),
        dst_mac=_normalize_mac(getattr(ether, "dst", None)),
        ethertype=int(getattr(ether, "type", 0) or 0),
    )


def _is_truncated(packet: Packet) -> bool:
    wirelen = getattr(packet, "wirelen", None)
    try:
        return bool(wirelen and int(wirelen) > len(packet))
    except (TypeError, ValueError):
        return False


class PacketParser:
    """Parses raw Scapy packets into PacketEvents.

    Stateless with respect to flows; parse accounting lives in ``stats``.
    """

    def __init__(
        self,
        capture_file: Optional[str] = None,
        direction: CaptureDirection = CaptureDirection.UNKNOWN,
    ):
        self.capture_file = capture_file
        self.default_direction = direction
        self.stats = ParseStats()

    def parse(self, packet: Packet) -> Optional[PacketEvent]:
        """Parse a single Scapy packet into a PacketEvent.

        Returns None if the packet cannot be parsed safely. Drop accounting is
        available through ``self.stats``. ARP frames are dropped here and must
        be read through :meth:`parse_any` or :meth:`parse_arp`.
        """
        self.stats.packets_seen += 1
        try:
            event = self._parse_inner(packet)
        except Exception:
            self.stats.dropped_malformed += 1
            logger.debug("Malformed packet dropped", exc_info=True)
            return None

        if event is None:
            return None
        self.stats.packets_parsed += 1
        if event.l2 is not None:
            self.stats.ethernet_frames += 1
        return event

    def parse_any(self, packet: Packet) -> Optional[PacketEvent | ARPFrame]:
        """Parse an IP packet or an ARP frame without inventing IP data."""
        if packet.getlayer(ARP) is not None:
            return self.parse_arp(packet)
        return self.parse(packet)

    def parse_arp(self, packet: Packet) -> Optional[ARPFrame]:
        """Parse a Layer 2 ARP frame into an ``ARPFrame``.

        ARP is kept out of the IP flow path. ``parse()`` intentionally
        continues to drop ARP as ``dropped_no_ip``; ingestion paths that want
        Layer 2 visibility call this method (or ``parse_any``).
        """
        self.stats.packets_seen += 1
        try:
            arp = packet.getlayer(ARP)
            if arp is None:
                self.stats.dropped_no_ip += 1
                return None

            op_code = int(getattr(arp, "op", 0) or 0)
            operation = {
                1: ARPOperation.REQUEST,
                2: ARPOperation.REPLY,
            }.get(op_code, ARPOperation.UNKNOWN)

            sender_ip = str(getattr(arp, "psrc", "0.0.0.0"))
            target_ip = str(getattr(arp, "pdst", "0.0.0.0"))
            ether = packet.getlayer(Ether)
            vlan_ids = _vlan_ids(packet)
            if vlan_ids:
                self.stats.vlan_tagged += 1
            truncated = _is_truncated(packet)
            if truncated:
                self.stats.truncated += 1

            frame = ARPFrame(
                ts=self._event_time(packet),
                src_ip=sender_ip,
                dst_ip=target_ip,
                operation=operation,
                sender_mac=_normalize_mac(getattr(arp, "hwsrc", None)),
                target_mac=_normalize_mac(getattr(arp, "hwdst", None)),
                source_mac=_normalize_mac(getattr(ether, "src", None)) if ether else None,
                destination_mac=_normalize_mac(getattr(ether, "dst", None)) if ether else None,
                length=len(packet),
                gratuitous=sender_ip == target_ip,
                vlan_ids=vlan_ids,
                encapsulation="vlan" if vlan_ids else ("ethernet" if ether else "raw-arp"),
                truncated=truncated,
                capture_direction=self.default_direction,
                capture_file=self.capture_file,
            )
        except Exception:
            self.stats.dropped_malformed += 1
            logger.debug("Malformed ARP frame dropped", exc_info=True)
            return None

        self.stats.packets_parsed += 1
        self.stats.arp_frames += 1
        if frame.source_mac is not None:
            self.stats.ethernet_frames += 1
        return frame

    def _parse_inner(self, packet: Packet) -> Optional[PacketEvent]:
        ip4 = packet.getlayer(IP)
        ip6 = None if ip4 is not None else packet.getlayer(IPv6)
        if ip4 is None and ip6 is None:
            self.stats.dropped_no_ip += 1
            return None

        vlan_ids = _vlan_ids(packet)
        if vlan_ids:
            self.stats.vlan_tagged += 1

        truncated = _is_truncated(packet)
        if truncated:
            self.stats.truncated += 1

        if ip4 is not None:
            event = self._parse_ipv4(packet, ip4, vlan_ids, truncated)
        else:
            event = self._parse_ipv6(packet, ip6, vlan_ids, truncated)

        if event is not None:
            if event.ip_version == 4:
                self.stats.ipv4_packets += 1
            else:
                self.stats.ipv6_packets += 1
            if event.fragment.is_fragment:
                self.stats.fragmented_packets += 1
        return event

    def _parse_ipv4(
        self, packet: Packet, ip: IP, vlan_ids: list[int], truncated: bool
    ) -> Optional[PacketEvent]:
        offset = int(getattr(ip, "frag", 0) or 0)
        more = bool(getattr(ip.flags, "MF", False))
        first = offset == 0
        fragment = FragmentMetadata(
            is_fragment=bool(offset or more),
            first_fragment=first,
            more_fragments=more,
            offset=offset,
            fragment_id=int(getattr(ip, "id", 0) or 0),
        )

        protocol = _protocol_from_ip_number(int(getattr(ip, "proto", 0) or 0))
        src_port = dst_port = None
        tcp_flags = None
        icmp_type = icmp_code = None
        dns_metadata = None
        tls_metadata = None

        if not first:
            # The transport header is not in this fragment. Never guess ports.
            self.stats.dropped_non_first_fragment += 1
        else:
            tcp = packet.getlayer(TCP)
            udp = packet.getlayer(UDP)
            icmp = packet.getlayer(ICMP)
            if tcp is not None:
                protocol = Protocol.TCP
                src_port, dst_port = int(tcp.sport), int(tcp.dport)
                tcp_flags = _parse_tcp_flags(int(tcp.flags))
                tls_metadata = _parse_tls(packet)
            elif udp is not None:
                protocol = Protocol.UDP
                src_port, dst_port = int(udp.sport), int(udp.dport)
            elif icmp is not None:
                protocol = Protocol.ICMP
                icmp_type = int(getattr(icmp, "type", 0) or 0)
                icmp_code = int(getattr(icmp, "code", 0) or 0)
            else:
                # IPv4 protocol number may indicate a protocol Scapy did not
                # dissect; preserve it as OTHER without inventing ports.
                if protocol not in (Protocol.OTHER, Protocol.ICMP):
                    self.stats.dropped_unsupported += 1

        if packet.getlayer(DNS) is not None:
            dns_metadata = _parse_dns(packet)

        ts = self._event_time(packet)
        return PacketEvent(
            ts=ts,
            src_ip=str(ip.src),
            dst_ip=str(ip.dst),
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=len(packet),
            ip_version=4,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            l2=_l2_metadata(packet),
            dns=dns_metadata,
            tls=tls_metadata,
            fragment=fragment,
            vlan_ids=vlan_ids,
            encapsulation="vlan" if vlan_ids else ("ethernet" if packet.getlayer(Ether) else "raw-ip"),
            truncated=truncated,
            capture_direction=self.default_direction,
            capture_file=self.capture_file,
        )

    def _parse_ipv6(
        self, packet: Packet, ip: IPv6, vlan_ids: list[int], truncated: bool
    ) -> Optional[PacketEvent]:
        frag_hdr = packet.getlayer(IPv6ExtHdrFragment)
        offset = int(getattr(frag_hdr, "offset", 0) or 0) if frag_hdr is not None else 0
        more = bool(getattr(frag_hdr, "m", False)) if frag_hdr is not None else False
        first = offset == 0
        fragment = FragmentMetadata(
            is_fragment=frag_hdr is not None,
            first_fragment=first,
            more_fragments=more,
            offset=offset,
            fragment_id=int(getattr(frag_hdr, "id", 0) or 0) if frag_hdr is not None else None,
        )

        next_header = int(getattr(frag_hdr, "nh", 0) or 0) if frag_hdr is not None else int(
            getattr(ip, "nh", 0) or 0
        )
        protocol = _protocol_from_ip_number(next_header)
        src_port = dst_port = None
        tcp_flags = None
        icmp_type = icmp_code = None
        dns_metadata = None
        tls_metadata = None

        if not first:
            self.stats.dropped_non_first_fragment += 1
        else:
            tcp = packet.getlayer(TCP)
            udp = packet.getlayer(UDP)
            icmpv6 = next(
                (layer for layer in _walk_layers(packet) if isinstance(layer, _ICMPv6)),
                None,
            )
            if tcp is not None:
                protocol = Protocol.TCP
                src_port, dst_port = int(tcp.sport), int(tcp.dport)
                tcp_flags = _parse_tcp_flags(int(tcp.flags))
                tls_metadata = _parse_tls(packet)
            elif udp is not None:
                protocol = Protocol.UDP
                src_port, dst_port = int(udp.sport), int(udp.dport)
            elif icmpv6 is not None:
                protocol = Protocol.ICMPV6
                icmp_type = int(getattr(icmpv6, "type", 0) or 0)
                icmp_code = int(getattr(icmpv6, "code", 0) or 0)

        if packet.getlayer(DNS) is not None:
            dns_metadata = _parse_dns(packet)

        ts = self._event_time(packet)
        return PacketEvent(
            ts=ts,
            src_ip=str(ip.src),
            dst_ip=str(ip.dst),
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            length=len(packet),
            ip_version=6,
            tcp_flags=tcp_flags,
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            l2=_l2_metadata(packet),
            dns=dns_metadata,
            tls=tls_metadata,
            fragment=fragment,
            vlan_ids=vlan_ids,
            encapsulation="vlan" if vlan_ids else ("ethernet" if packet.getlayer(Ether) else "raw-ip"),
            truncated=truncated,
            capture_direction=self.default_direction,
            capture_file=self.capture_file,
        )

    @staticmethod
    def _event_time(packet: Packet) -> float:
        try:
            ts = float(packet.time)
            return ts if ts >= 0 else 0.0
        except (AttributeError, TypeError, ValueError):
            return 0.0
