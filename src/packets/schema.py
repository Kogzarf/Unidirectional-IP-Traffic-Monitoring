"""Packet event schema — the internal representation of an observed packet.

Extracts only metadata. No payload is stored, logged, or retained.
"""

from __future__ import annotations

import enum
import ipaddress
from typing import Optional

from pydantic import BaseModel, Field, field_validator

PACKET_SCHEMA_VERSION = "2.0"


class CaptureDirection(str, enum.Enum):
    """Direction of the packet relative to the monitoring point."""

    S2D = "S2D"
    D2S = "D2S"
    UNKNOWN = "UNKNOWN"


class Protocol(str, enum.Enum):
    """Transport protocol identifiers we handle."""

    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"
    ICMPV6 = "ICMPV6"
    OTHER = "OTHER"
    ARP = "ARP"


class ARPOperation(str, enum.Enum):
    """ARP operation codes."""

    REQUEST = "REQUEST"
    REPLY = "REPLY"
    UNKNOWN = "UNKNOWN"


class L2Metadata(BaseModel):
    """Optional Ethernet metadata attached to an observed IP packet.

    Present only when the capture exposes Layer 2 headers (Ethernet). Raw-IP
    link types do not carry MAC addresses, so the field is absent rather than
    fabricated.
    """

    src_mac: Optional[str] = Field(default=None, max_length=32)
    dst_mac: Optional[str] = Field(default=None, max_length=32)
    ethertype: Optional[int] = Field(default=None, ge=0, le=65535)


class TLSMetadata(BaseModel):
    """Visible TLS/QUIC metadata from handshake or fingerprinting.

    payload_inspected is always False — we never decrypt.
    """

    version: Optional[str] = None
    cipher_suite: Optional[str] = None
    extensions: list[str] = Field(default_factory=list)
    ja3_hash: Optional[str] = None
    ja4_fingerprint: Optional[str] = None
    sni: Optional[str] = None
    payload_inspected: bool = False


class DNSMetadata(BaseModel):
    """Metadata extracted from DNS queries/responses."""

    query_name: Optional[str] = None
    query_type: Optional[str] = None
    response_code: Optional[str] = None
    response_data: Optional[str] = None
    is_recursive: bool = False


class FragmentMetadata(BaseModel):
    """IP fragmentation metadata.

    UniShield does not reassemble fragments. Non-first fragments do not carry
    a transport header, so ports are not invented; those packets contribute to
    aggregate window counters but not to flow statistics.
    """

    is_fragment: bool = False
    first_fragment: bool = True
    more_fragments: bool = False
    offset: int = Field(default=0, ge=0)
    fragment_id: Optional[int] = None


class PacketEvent(BaseModel):
    """Internal representation of a single observed packet.

    This is the atom of processing. Every downstream component
    (flow manager, feature engine, detectors) receives PacketEvents.

    ``ts`` is the capture/event time from the packet source. ``ingest_time``
    is the local monotonic/wall-clock time at which the sensor processed the
    packet. They are deliberately separate so replay latency is measurable
    without confusing it with capture time.
    """

    schema_version: str = Field(default=PACKET_SCHEMA_VERSION)
    ts: float = Field(ge=0.0, description="Packet event/capture timestamp (epoch seconds)")
    ingest_time: Optional[float] = Field(
        default=None, description="Local processing time (epoch seconds), not event time"
    )
    src_ip: str = Field(description="Source IP address")
    dst_ip: str = Field(description="Destination IP address")
    src_port: Optional[int] = Field(default=None, ge=0, le=65535)
    dst_port: Optional[int] = Field(default=None, ge=0, le=65535)
    protocol: Protocol = Field(description="Transport protocol")
    length: int = Field(ge=0, description="Observed packet length in bytes")
    ip_version: int = Field(default=4, ge=4, le=6)
    tcp_flags: Optional[str] = Field(
        default=None,
        description="TCP flags as string, e.g. 'SYN', 'ACK', 'SYN-ACK'",
    )
    icmp_type: Optional[int] = Field(
        default=None, ge=0, le=255, description="ICMP/ICMPv6 type, when present"
    )
    icmp_code: Optional[int] = Field(
        default=None, ge=0, le=255, description="ICMP/ICMPv6 code, when present"
    )
    l2: Optional[L2Metadata] = Field(
        default=None,
        description="Ethernet source/destination metadata when the capture exposes it",
    )
    dns: Optional[DNSMetadata] = None
    tls: Optional[TLSMetadata] = None
    fragment: FragmentMetadata = Field(default_factory=FragmentMetadata)
    vlan_ids: list[int] = Field(default_factory=list, max_length=8)
    encapsulation: str = Field(default="raw", max_length=32)
    truncated: bool = Field(
        default=False, description="Source indicated the packet was truncated"
    )
    capture_direction: CaptureDirection = Field(
        default=CaptureDirection.UNKNOWN,
        description="Direction relative to monitoring point",
    )
    capture_file: Optional[str] = Field(
        default=None,
        description="Source PCAP filename for traceability",
    )

    model_config = {"frozen": True}

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {value!r}") from exc
        return value

    @field_validator("src_port", "dst_port")
    @classmethod
    def _port_matches_protocol(cls, value: Optional[int]) -> Optional[int]:
        return value


class ARPFrame(BaseModel):
    """A Layer 2 ARP frame.

    ARP has no IP/transport header, so it is intentionally *not* a
    ``PacketEvent`` and never enters the flow manager. It is delivered
    alongside IP events so Layer 2 detectors can evaluate ARP traffic without
    inventing IP flows or ports.
    """

    schema_version: str = Field(default=PACKET_SCHEMA_VERSION)
    ts: float = Field(ge=0.0, description="Frame capture timestamp (epoch seconds)")
    ingest_time: Optional[float] = Field(
        default=None, description="Local processing time (epoch seconds), not event time"
    )
    src_ip: str = Field(description="ARP sender protocol address (SPA)")
    dst_ip: str = Field(description="ARP target protocol address (TPA)")
    protocol: Protocol = Field(default=Protocol.ARP)
    operation: ARPOperation = Field(default=ARPOperation.UNKNOWN)
    sender_mac: Optional[str] = Field(default=None, max_length=32)
    target_mac: Optional[str] = Field(default=None, max_length=32)
    source_mac: Optional[str] = Field(default=None, max_length=32)
    destination_mac: Optional[str] = Field(default=None, max_length=32)
    length: int = Field(default=0, ge=0)
    gratuitous: bool = Field(
        default=False, description="Sender and target protocol addresses are identical"
    )
    vlan_ids: list[int] = Field(default_factory=list, max_length=8)
    encapsulation: str = Field(default="ethernet", max_length=32)
    truncated: bool = False
    capture_direction: CaptureDirection = Field(default=CaptureDirection.UNKNOWN)
    capture_file: Optional[str] = None

    model_config = {"frozen": True}

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _valid_ip(cls, value: str) -> str:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError(f"invalid IP address: {value!r}") from exc
        return value
