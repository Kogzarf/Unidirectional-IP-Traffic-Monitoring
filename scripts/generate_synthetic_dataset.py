"""Generate a balanced, labelled flow-feature dataset without writing PCAPs.

The generator builds synthetic packet streams in memory and feeds them through
the same ``FlowManager`` and ``extract_features`` implementation used by live
capture and replay. That keeps the resulting parquet schema compatible with
``scripts/prepare_dataset.py`` while making it practical to produce a balanced,
10,000-flow corpus in a few minutes.

Traffic patterns deliberately mirror the bundled scenario captures created by
``scripts/generate_pcaps.py``:

* benign traffic is dominated by one-packet web/DNS flows and two-packet
  request/response pairs, just like the bundled benign captures;
* DDoS captures contain thousands of spoofed one-packet flows so their window
  aggregates match the real flood PCAPs;
* port scans use one scanner and sequential destination ports, with optional
  RST responses in the fast capture;
* C2, DNS-tunnel, DGA, encrypted-anomaly and exfiltration rows are generated
  as one long-lived flow per capture, like the bundled PCAPs.

Default layout: 10 flow-observable classes x 1,000 flows = 10,000 rows.
ARP and Ethernet source-MAC spoofing are intentionally excluded because they
have no flow representation; those attacks remain covered by the Layer 2 rule
detectors and their packet/ARP tests.

Usage:
    python scripts/generate_synthetic_dataset.py
    python scripts/generate_synthetic_dataset.py --rows 800 --output data/processed/smoke.parquet
"""

from __future__ import annotations

import argparse
import json
import math
import random
import string
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Ensure project root is on path when the script is run directly.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd

from src.config import window_sizes
from src.features.pipeline import extract_features
from src.flows.flow import FlowState
from src.flows.flow_manager import FlowManager
from src.packets.schema import DNSMetadata, PacketEvent, Protocol, TLSMetadata

LABELS = [
    "BENIGN",
    "DDOS",
    "PORT_SCAN",
    "C2_BEACON",
    "DNS_TUNNEL",
    "DGA",
    "ENCRYPTED_ANOMALY",
    "EXFILTRATION",
    "HOST_DISCOVERY",
    "LATERAL_MOVEMENT",
]

# These classes are represented by one long-lived flow per capture in the
# bundled PCAPs, so generate them the same way.
SINGLE_FLOW_CLASSES = {
    "C2_BEACON",
    "DNS_TUNNEL",
    "DGA",
    "ENCRYPTED_ANOMALY",
    "EXFILTRATION",
}

DEFAULT_ROWS = 10_000
SOURCE_NAME = "synthetic_balanced_v5"

WEB_PORTS = [80, 443, 8080, 8443]
BENIGN_DOMAINS = [
    "www.google.com",
    "github.com",
    "stackoverflow.com",
    "example.com",
    "python.org",
    "docs.python.org",
    "cdn.jsdelivr.net",
    "fonts.googleapis.com",
    "api.github.com",
    "www.microsoft.com",
    "login.microsoftonline.com",
    "aws.amazon.com",
    "cloudflare.com",
    "wikipedia.org",
    "reddit.com",
]
TUNNEL_DOMAINS = [
    "evil.com",
    "sync-update.com",
    "telemetry-svc.net",
    "cdn-metrics.org",
    "dns-relay.info",
    "update-check.net",
]
DGA_TLDS = [".com", ".net", ".org", ".info", ".xyz", ".top", ".biz", ".click"]
UDP_FLOOD_PORTS = [53, 123, 161, 1900]

# Fixed client ports used by the bundled scenario PCAPs. Keeping them makes the
# generated rows comparable with the real PCAPs used for verification.
C2_PORT = 44444
DNS_TUNNEL_PORT = 48888
DGA_PORT = 55555
ENCRYPTED_ANOMALY_PORT = 49443
EXFILTRATION_PORT = 47777


# ---------------------------------------------------------------------------
# Synthetic packet/flow model
# ---------------------------------------------------------------------------


@dataclass
class PacketSpec:
    """One packet inside a flow, relative to the flow start."""

    offset: float
    length: int
    from_client: bool = True
    tcp_flags: str | None = None
    icmp_type: int | None = None
    dns: DNSMetadata | None = None
    tls: TLSMetadata | None = None


@dataclass
class FlowSpec:
    """A single labelled 5-tuple flow before it enters the flow engine."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: Protocol
    packets: list[PacketSpec] = field(default_factory=list)
    label: str = "BENIGN"
    keep: bool = True

    @property
    def span(self) -> float:
        return max((packet.offset for packet in self.packets), default=0.0)

    @property
    def key(self) -> tuple[str, str, int, int, str]:
        first = (self.src_ip, self.src_port)
        second = (self.dst_ip, self.dst_port)
        left, right = sorted((first, second))
        return (left[0], right[0], left[1], right[1], self.protocol.value)


class CaptureContext:
    """Per-capture random state and unique ephemeral-port allocator."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self._used_sports: set[int] = set()

    def ephemeral_port(self) -> int:
        while True:
            port = self.rng.randint(20000, 65000)
            if port not in self._used_sports:
                self._used_sports.add(port)
                return port

    def client_ip(self) -> str:
        return f"192.168.1.{self.rng.randint(1, 254)}"

    def web_server_ip(self) -> str:
        return "10.0.0.1"

    def dns_server_ip(self) -> str:
        return "8.8.8.8"

    def external_server_ip(self) -> str:
        if self.rng.random() < 0.5:
            return f"203.0.113.{self.rng.randint(1, 254)}"
        return f"198.51.100.{self.rng.randint(1, 254)}"

    def ddos_source_ip(self) -> str:
        return f"172.16.{self.rng.randint(0, 255)}.{self.rng.randint(1, 254)}"


def _cumulative_offsets(
    rng: random.Random,
    count: int,
    low: float,
    high: float,
    *,
    first: float = 0.0,
) -> list[float]:
    offsets = [first]
    for _ in range(count - 1):
        offsets.append(offsets[-1] + rng.uniform(low, high))
    return offsets


# ---------------------------------------------------------------------------
# BENIGN generators (mirroring normal_web, normal_dns and mixed_benign)
# ---------------------------------------------------------------------------


def _benign_mixed_flow(ctx: CaptureContext, index: int, client: str) -> FlowSpec:
    """One packet from the mixed_benign capture (web, DNS or keepalive)."""
    rng = ctx.rng
    sport = ctx.ephemeral_port()
    kind = index % 3

    if kind == 0:
        spec = FlowSpec(
            src_ip=client,
            dst_ip=ctx.web_server_ip(),
            src_port=sport,
            dst_port=443,
            protocol=Protocol.TCP,
            label="BENIGN",
        )
        spec.packets.append(
            PacketSpec(offset=0.0, length=rng.randint(60, 76), tcp_flags="PSH-ACK")
        )
        return spec

    if kind == 1:
        spec = FlowSpec(
            src_ip=client,
            dst_ip=ctx.dns_server_ip(),
            src_port=sport,
            dst_port=53,
            protocol=Protocol.UDP,
            label="BENIGN",
        )
        spec.packets.append(
            PacketSpec(
                offset=0.0,
                length=rng.randint(62, 82),
                dns=DNSMetadata(
                    query_name=rng.choice(BENIGN_DOMAINS),
                    query_type="A",
                    is_recursive=True,
                ),
            )
        )
        return spec

    spec = FlowSpec(
        src_ip=client,
        dst_ip=ctx.web_server_ip(),
        src_port=sport,
        dst_port=8443,
        protocol=Protocol.TCP,
        label="BENIGN",
    )
    spec.packets.append(PacketSpec(offset=0.0, length=rng.randint(40, 52), tcp_flags="ACK"))
    return spec


def _benign_dns_flow(ctx: CaptureContext, index: int, client: str) -> FlowSpec:
    """One DNS query or response flow from the normal_dns capture.

    The bundled generator gives responses a fresh ephemeral port, so queries
    and responses are separate one-packet flows. Mirroring that keeps
    source-window aggregates (``source_window_unique_ports``) comparable.
    """
    rng = ctx.rng
    server = ctx.dns_server_ip()
    sport = ctx.ephemeral_port()
    spec = FlowSpec(
        src_ip=client,
        dst_ip=server,
        src_port=sport,
        dst_port=53,
        protocol=Protocol.UDP,
        label="BENIGN",
    )
    if index % 2 == 0:
        spec.packets.append(
            PacketSpec(
                offset=0.0,
                length=rng.randint(66, 86),
                dns=DNSMetadata(
                    query_name=rng.choice(BENIGN_DOMAINS),
                    query_type="A",
                    is_recursive=True,
                ),
            )
        )
    else:
        spec.packets.append(
            PacketSpec(
                offset=0.0,
                length=rng.randint(66, 90),
                from_client=False,
                dns=DNSMetadata(response_code="NOERROR", is_recursive=True),
            )
        )
    return spec


def _benign_inventory_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    """Legitimate network inventory sweep: ICMP probes to many hosts."""
    spec = FlowSpec(
        src_ip="192.168.1.77",
        dst_ip=f"192.168.1.{20 + index}",
        src_port=0,
        dst_port=0,
        protocol=Protocol.ICMP,
        label="BENIGN",
    )
    spec.packets.append(PacketSpec(offset=0.0, length=74, icmp_type=8))
    spec.packets.append(
        PacketSpec(offset=0.02, length=74, from_client=False, icmp_type=0)
    )
    return spec


def _benign_admin_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    """Legitimate admin/backup SMB fan-out, a hard negative for lateral movement."""
    spec = FlowSpec(
        src_ip="10.10.0.200",
        dst_ip=f"10.10.0.{51 + index % 5}",
        src_port=ctx.ephemeral_port(),
        dst_port=445,
        protocol=Protocol.TCP,
        label="BENIGN",
    )
    spec.packets.append(PacketSpec(offset=0.0, length=60, tcp_flags="SYN"))
    spec.packets.append(
        PacketSpec(
            offset=0.05,
            length=60,
            from_client=False,
            tcp_flags="SYN-ACK",
        )
    )
    spec.packets.append(PacketSpec(offset=0.10, length=52, tcp_flags="ACK"))
    return spec


def _benign_bulk_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    """Legitimate large upload to a CDN, a hard negative for exfiltration."""
    rng = ctx.rng
    spec = FlowSpec(
        src_ip=f"192.168.1.{index + 1}",
        dst_ip=ctx.external_server_ip(),
        src_port=ctx.ephemeral_port(),
        dst_port=443,
        protocol=Protocol.TCP,
        label="BENIGN",
    )
    offset = 0.0
    for packet_index in range(rng.randint(520, 700)):
        spec.packets.append(
            PacketSpec(offset=offset, length=1440, tcp_flags="PSH-ACK")
        )
        if packet_index % 6 == 0:
            spec.packets.append(
                PacketSpec(
                    offset=offset + 0.01,
                    length=40,
                    from_client=False,
                    tcp_flags="ACK",
                )
            )
        offset += rng.uniform(0.09, 0.11)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _benign_long_dns_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    """Legitimate telemetry with long CDN labels, hard for DGA/DNS-tunnel models."""
    rng = ctx.rng
    alphabet = string.ascii_lowercase + string.digits
    base = rng.choice(
        ["telemetry.azureedge.net", "metrics.cloudfront.net", "events.cdn.net"]
    )
    spec = FlowSpec(
        src_ip=f"192.168.1.{index % 254 + 1}",
        dst_ip="8.8.8.8",
        src_port=ctx.ephemeral_port(),
        dst_port=53,
        protocol=Protocol.UDP,
        label="BENIGN",
    )
    offset = 0.0
    for _ in range(rng.randint(24, 36)):
        label = "".join(rng.choices(alphabet, k=rng.randint(34, 46)))
        spec.packets.append(
            PacketSpec(
                offset=offset,
                length=rng.randint(95, 115),
                dns=DNSMetadata(query_name=f"{label}.{base}", query_type="A"),
            )
        )
        offset += rng.uniform(0.18, 0.32)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _benign_legacy_tls_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    """Old appliance repeatedly using TLS 1.0/1.1, a hard encrypted-anomaly negative."""
    rng = ctx.rng
    spec = FlowSpec(
        src_ip=f"192.168.1.{index % 254 + 1}",
        dst_ip=ctx.external_server_ip(),
        src_port=ctx.ephemeral_port(),
        dst_port=8443,
        protocol=Protocol.TCP,
        label="BENIGN",
    )
    cursor = 0.0
    for _ in range(rng.randint(3, 6)):
        spec.packets.append(PacketSpec(offset=cursor, length=40, tcp_flags="SYN"))
        cursor += rng.uniform(0.02, 0.06)
        spec.packets.append(
            PacketSpec(offset=cursor, length=44, from_client=False, tcp_flags="SYN-ACK")
        )
        cursor += rng.uniform(0.02, 0.06)
        spec.packets.append(
            PacketSpec(
                offset=cursor,
                length=rng.randint(60, 84),
                tcp_flags="PSH-ACK",
                tls=TLSMetadata(
                    version=rng.choice(["TLSv1.0", "TLSv1.1"]),
                    sni=None,
                    payload_inspected=False,
                ),
            )
        )
        cursor += rng.uniform(2.0, 8.0)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _benign_web_flow(ctx: CaptureContext, index: int, clients: list[str]) -> FlowSpec:
    """A normal_web-style request/response pair, or an occasional TLS session."""
    rng = ctx.rng
    client = rng.choice(clients)
    server = ctx.web_server_ip()
    sport = ctx.ephemeral_port()
    dport = rng.choice(WEB_PORTS)
    spec = FlowSpec(
        src_ip=client,
        dst_ip=server,
        src_port=sport,
        dst_port=dport,
        protocol=Protocol.TCP,
        label="BENIGN",
    )

    if rng.random() < 0.07:
        # Small hard negative: a normal TLS session with SNI and a modern
        # version, unlike the repeated weak-TLS/no-SNI anomaly class.
        cursor = 0.0
        spec.packets.append(PacketSpec(offset=cursor, length=40, tcp_flags="SYN"))
        cursor += rng.uniform(0.01, 0.08)
        spec.packets.append(
            PacketSpec(offset=cursor, length=44, from_client=False, tcp_flags="SYN-ACK")
        )
        cursor += rng.uniform(0.005, 0.04)
        spec.packets.append(PacketSpec(offset=cursor, length=40, tcp_flags="ACK"))
        cursor += rng.uniform(0.01, 0.08)
        spec.packets.append(
            PacketSpec(
                offset=cursor,
                length=rng.randint(260, 520),
                tcp_flags="PSH-ACK",
                tls=TLSMetadata(
                    version="TLSv1.3" if rng.random() < 0.6 else "TLSv1.2",
                    sni=rng.choice(BENIGN_DOMAINS),
                    payload_inspected=False,
                ),
            )
        )
        for _ in range(rng.randint(2, 5)):
            cursor += rng.uniform(0.02, 0.4)
            spec.packets.append(
                PacketSpec(offset=cursor, length=rng.randint(80, 900), tcp_flags="PSH-ACK")
            )
            if rng.random() < 0.8:
                spec.packets.append(
                    PacketSpec(
                        offset=cursor + rng.uniform(0.005, 0.2),
                        length=rng.randint(120, 1400),
                        from_client=False,
                        tcp_flags="PSH-ACK",
                    )
                )
        spec.packets.append(
            PacketSpec(
                offset=cursor + rng.uniform(0.02, 0.3),
                length=40,
                tcp_flags="FIN-ACK",
            )
        )
        spec.packets.sort(key=lambda packet: packet.offset)
        return spec

    # Two-packet request/response, like normal_web.pcap.
    spec.packets.append(
        PacketSpec(offset=0.0, length=rng.randint(60, 108), tcp_flags="PSH-ACK")
    )
    spec.packets.append(
        PacketSpec(
            offset=rng.uniform(0.03, 0.07),
            length=rng.randint(80, 180),
            from_client=False,
            tcp_flags="PSH-ACK",
        )
    )
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


# ---------------------------------------------------------------------------
# Attack generators
# ---------------------------------------------------------------------------


def _ddos_flow(ctx: CaptureContext, index: int, *, udp: bool) -> FlowSpec:
    """One spoofed flood flow: exactly one packet, like the bundled PCAPs."""
    rng = ctx.rng
    target = "10.0.0.1"
    source = ctx.ddos_source_ip()
    sport = ctx.ephemeral_port()
    if udp:
        spec = FlowSpec(
            src_ip=source,
            dst_ip=target,
            src_port=sport,
            dst_port=rng.choice(UDP_FLOOD_PORTS),
            protocol=Protocol.UDP,
            label="DDOS",
        )
        spec.packets.append(PacketSpec(offset=0.0, length=rng.randint(64, 1400)))
    else:
        spec = FlowSpec(
            src_ip=source,
            dst_ip=target,
            src_port=sport,
            dst_port=80,
            protocol=Protocol.TCP,
            label="DDOS",
        )
        spec.packets.append(PacketSpec(offset=0.0, length=40, tcp_flags="SYN"))
    return spec


def _port_scan_flow(
    ctx: CaptureContext,
    index: int,
    *,
    dport: int,
    fast: bool,
) -> FlowSpec:
    """One SYN probe; fast scans also receive a RST-ACK."""
    rng = ctx.rng
    spec = FlowSpec(
        src_ip="10.0.0.50",
        dst_ip="10.0.0.1",
        src_port=ctx.ephemeral_port(),
        dst_port=dport,
        protocol=Protocol.TCP,
        label="PORT_SCAN",
    )
    spec.packets.append(PacketSpec(offset=0.0, length=rng.randint(40, 48), tcp_flags="SYN"))
    if fast:
        spec.packets.append(
            PacketSpec(
                offset=rng.uniform(0.0005, 0.002),
                length=40,
                from_client=False,
                tcp_flags="RST-ACK",
            )
        )
    return spec


def _c2_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    rng = ctx.rng
    spec = FlowSpec(
        src_ip="192.168.1.100",
        dst_ip="203.0.113.50",
        src_port=C2_PORT,
        dst_port=443,
        protocol=Protocol.TCP,
        label="C2_BEACON",
    )
    beacons = rng.randint(12, 26)
    interval = math.exp(rng.uniform(math.log(10.0), math.log(60.0)))
    jitter_ratio = rng.uniform(0.0, 0.12)
    unidirectional = rng.random() < 0.9
    offset = 0.0
    for _ in range(beacons):
        spec.packets.append(
            PacketSpec(
                offset=offset,
                length=rng.randint(124, 140),
                tcp_flags="PSH-ACK",
            )
        )
        if not unidirectional and rng.random() < 0.3:
            spec.packets.append(
                PacketSpec(
                    offset=offset + rng.uniform(0.02, 0.3),
                    length=rng.randint(54, 70),
                    from_client=False,
                    tcp_flags="ACK",
                )
            )
        offset += interval * (1.0 + rng.uniform(-jitter_ratio, jitter_ratio))
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _dns_tunnel_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    rng = ctx.rng
    domain = rng.choice(TUNNEL_DOMAINS)
    spec = FlowSpec(
        src_ip="192.168.1.100",
        dst_ip="8.8.8.8",
        src_port=DNS_TUNNEL_PORT,
        dst_port=53,
        protocol=Protocol.UDP,
        label="DNS_TUNNEL",
    )
    queries = rng.choice([48, 49, 50, 50, 50, 51, 52])
    interval = rng.uniform(0.095, 0.105)
    offset = 0.0
    alphabet = string.ascii_lowercase + string.digits
    for _ in range(queries):
        label_len = rng.randint(40, 60)
        label = "".join(rng.choices(alphabet, k=label_len))
        qname = f"{label}.{domain}"
        spec.packets.append(
            PacketSpec(
                offset=offset,
                length=rng.randint(100, 116),
                dns=DNSMetadata(query_name=qname, query_type="TXT"),
            )
        )
        spec.packets.append(
            PacketSpec(
                offset=offset + rng.uniform(0.015, 0.025),
                length=rng.randint(90, 110),
                from_client=False,
                dns=DNSMetadata(
                    response_code="NXDOMAIN" if rng.random() < 0.02 else "NOERROR"
                ),
            )
        )
        offset += interval * rng.uniform(0.95, 1.05)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _dga_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    rng = ctx.rng
    spec = FlowSpec(
        src_ip="192.168.1.100",
        dst_ip="8.8.8.8",
        src_port=DGA_PORT,
        dst_port=53,
        protocol=Protocol.UDP,
        label="DGA",
    )
    queries = rng.randint(46, 54)
    offset = 0.0
    alphabet = string.ascii_lowercase + string.digits
    for query_index in range(queries):
        # Keep every generated domain longer than 50 characters, matching the
        # dga.pcap generator (32 hex + 16 hex + TLD).
        label_len = rng.randint(48, 56)
        label = "".join(rng.choices(alphabet, k=label_len))
        qname = f"{label}{rng.choice(DGA_TLDS)}"
        spec.packets.append(
            PacketSpec(
                offset=offset,
                length=rng.randint(90, 110),
                dns=DNSMetadata(query_name=qname, query_type="A"),
            )
        )
        if query_index % 5 == 0:
            spec.packets.append(
                PacketSpec(
                    offset=offset + rng.uniform(0.005, 0.02),
                    length=rng.randint(88, 108),
                    from_client=False,
                    dns=DNSMetadata(response_code="NXDOMAIN"),
                )
            )
        offset += rng.uniform(0.48, 0.52)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _encrypted_anomaly_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    """Repeated weak-TLS, no-SNI sessions on one 5-tuple, as in the PCAP."""
    rng = ctx.rng
    spec = FlowSpec(
        src_ip="192.168.1.100",
        dst_ip="198.51.100.23",
        src_port=ENCRYPTED_ANOMALY_PORT,
        dst_port=443,
        protocol=Protocol.TCP,
        label="ENCRYPTED_ANOMALY",
    )
    sessions = rng.randint(13, 17)
    interval = rng.uniform(1.9, 2.1)
    cursor = 0.0
    for _ in range(sessions):
        spec.packets.append(PacketSpec(offset=cursor, length=40, tcp_flags="SYN"))
        cursor += rng.uniform(0.03, 0.07)
        spec.packets.append(
            PacketSpec(offset=cursor, length=44, from_client=False, tcp_flags="SYN-ACK")
        )
        cursor += rng.uniform(0.03, 0.07)
        weak = rng.random() < 0.92
        version = rng.choice(["TLSv1.0", "TLSv1.1"]) if weak else "TLSv1.2"
        sni = None if rng.random() < 0.95 else rng.choice(BENIGN_DOMAINS)
        spec.packets.append(
            PacketSpec(
                offset=cursor,
                length=rng.randint(60, 84),
                tcp_flags="PSH-ACK",
                tls=TLSMetadata(version=version, sni=sni, payload_inspected=False),
            )
        )
        cursor += interval * rng.uniform(0.9, 1.1)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _exfiltration_flow(ctx: CaptureContext, index: int) -> FlowSpec:
    rng = ctx.rng
    spec = FlowSpec(
        src_ip="192.168.1.100",
        dst_ip="198.51.100.99",
        src_port=EXFILTRATION_PORT,
        dst_port=443,
        protocol=Protocol.TCP,
        label="EXFILTRATION",
    )
    data_packets = rng.randint(780, 820)
    interval = rng.uniform(0.098, 0.102)
    offset = 0.0
    for packet_index in range(data_packets):
        spec.packets.append(
            PacketSpec(offset=offset, length=1440, tcp_flags="PSH-ACK")
        )
        if packet_index % 5 == 0:
            spec.packets.append(
                PacketSpec(
                    offset=offset + 0.008,
                    length=40,
                    from_client=False,
                    tcp_flags="ACK",
                )
            )
        offset += interval * rng.uniform(0.98, 1.02)
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


def _host_discovery_flow(target_ip: str) -> FlowSpec:
    """One ICMP echo probe/response flow from a network sweep."""
    spec = FlowSpec(
        src_ip="192.168.1.88",
        dst_ip=target_ip,
        src_port=0,
        dst_port=0,
        protocol=Protocol.ICMP,
        label="HOST_DISCOVERY",
    )
    spec.packets.append(
        PacketSpec(offset=0.0, length=74, from_client=True, icmp_type=8)
    )
    spec.packets.append(
        PacketSpec(offset=0.02, length=74, from_client=False, icmp_type=0)
    )
    return spec


def _lateral_movement_flow(ctx: CaptureContext, target_ip: str) -> FlowSpec:
    """One successful SMB-style connection to an internal host."""
    rng = ctx.rng
    sport = ctx.ephemeral_port()
    spec = FlowSpec(
        src_ip="10.10.0.50",
        dst_ip=target_ip,
        src_port=sport,
        dst_port=445,
        protocol=Protocol.TCP,
        label="LATERAL_MOVEMENT",
    )
    spec.packets.append(PacketSpec(offset=0.0, length=60, tcp_flags="SYN"))
    spec.packets.append(
        PacketSpec(
            offset=rng.uniform(0.03, 0.08),
            length=60,
            from_client=False,
            tcp_flags="SYN-ACK",
        )
    )
    spec.packets.append(
        PacketSpec(
            offset=rng.uniform(0.08, 0.15),
            length=52,
            from_client=True,
            tcp_flags="ACK",
        )
    )
    spec.packets.sort(key=lambda packet: packet.offset)
    return spec


# ---------------------------------------------------------------------------
# Capture simulation
# ---------------------------------------------------------------------------


GENERATORS = {
    "C2_BEACON": _c2_flow,
    "DNS_TUNNEL": _dns_tunnel_flow,
    "DGA": _dga_flow,
    "ENCRYPTED_ANOMALY": _encrypted_anomaly_flow,
    "EXFILTRATION": _exfiltration_flow,
}

# (tail seconds, spread seconds) per capture type. Tail is the gap added after
# the longest flow; spread controls how far flow endings are distributed before
# the capture's final timestamp.
CAPTURE_TIMING = {
    "mixed": (30.0, 30.0),
    "dns": (60.0, 50.0),
    "web": (30.0, 25.0),
    "DDOS": (8.0, 5.0),
    "PORT_SCAN_FAST": (5.0, 1.0),
    "PORT_SCAN_SLOW": (60.0, 50.0),
    "C2_BEACON": (8.0, 5.0),
    "DNS_TUNNEL": (10.0, 6.0),
    "DGA": (15.0, 9.0),
    "ENCRYPTED_ANOMALY": (10.0, 6.0),
    "EXFILTRATION": (10.0, 6.0),
    "HOST_DISCOVERY": (8.0, 5.0),
    "LATERAL_MOVEMENT": (8.0, 5.0),
    "inventory": (8.0, 5.0),
    "admin": (8.0, 5.0),
    "bulk": (30.0, 20.0),
    "longdns": (20.0, 10.0),
    "legacytls": (30.0, 20.0),
}


def _flow_events(
    spec: FlowSpec,
    start: float,
    *,
    capture_file: str,
) -> Iterable[PacketEvent]:
    for packet in spec.packets:
        if packet.from_client:
            src_ip, dst_ip = spec.src_ip, spec.dst_ip
            src_port, dst_port = spec.src_port, spec.dst_port
        else:
            src_ip, dst_ip = spec.dst_ip, spec.src_ip
            src_port, dst_port = spec.dst_port, spec.src_port
        yield PacketEvent(
            ts=start + packet.offset,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=spec.protocol,
            length=packet.length,
            tcp_flags=packet.tcp_flags,
            icmp_type=packet.icmp_type,
            dns=packet.dns,
            tls=packet.tls,
            capture_file=capture_file,
        )


def simulate_capture(
    specs: list[FlowSpec],
    *,
    rng: random.Random,
    tail_seconds: float,
    spread_seconds: float,
    capture_file: str,
) -> list[dict[str, Any]]:
    """Feed one capture's flows through the production flow/feature code."""
    if not specs:
        return []

    lookup = {spec.key: spec for spec in specs}
    if len(lookup) != len(specs):
        raise RuntimeError("duplicate flow keys in synthetic capture")

    max_span = max(spec.span for spec in specs)
    capture_last = max_span + tail_seconds
    events: list[tuple[float, PacketEvent, int]] = []
    for flow_index, spec in enumerate(specs):
        # Align flow endings near the capture end so window features are
        # evaluated while the traffic is still active.
        end = capture_last - rng.uniform(0.0, min(spread_seconds, capture_last * 0.8))
        start = max(0.0, end - spec.span)
        for event in _flow_events(spec, start, capture_file=capture_file):
            events.append((event.ts, event, flow_index))
    events.sort(key=lambda item: item[0])

    manager = FlowManager(
        idle_timeout=max(3600.0, capture_last * 2.0),
        max_duration=1e9,
        window_sizes=window_sizes(),
        on_flow_closed=None,
        # Nothing can time out in these short synthetic captures.
        timeout_check_interval=1e9,
    )
    for _ts, event, _flow_index in events:
        manager.process_packet(event)

    last_ts = max((event.ts for _ts, event, _flow_index in events), default=0.0)
    closed = manager.close_all()
    rows: list[dict[str, Any]] = []
    seen_kept: set[tuple[str, str, int, int, str]] = set()
    kept_keys = {spec.key for spec in specs if spec.keep}
    for flow in closed:
        key = _state_key(flow)
        spec = lookup.get(key)
        if spec is None:
            raise RuntimeError(f"closed flow not found in synthetic lookup: {key}")
        if not spec.keep:
            continue
        seen_kept.add(key)
        features = extract_features(flow, manager.window_manager, ts=last_ts)
        features["label"] = spec.label
        features["source_pcap"] = capture_file
        rows.append(features)

    missing = kept_keys - seen_kept
    if missing:
        raise RuntimeError(f"{len(missing)} synthetic flows did not close")
    return rows


def _state_key(flow: FlowState) -> tuple[str, str, int, int, str]:
    first = (flow.src_ip, flow.src_port)
    second = (flow.dst_ip, flow.dst_port)
    left, right = sorted((first, second))
    return (left[0], right[0], left[1], right[1], flow.protocol)


# ---------------------------------------------------------------------------
# Capture plans
# ---------------------------------------------------------------------------


def _build_benign_capture(
    mode: str,
    ctx: CaptureContext,
    count: int,
) -> tuple[list[FlowSpec], str, float, float]:
    if mode == "mixed":
        client = ctx.client_ip()
        specs = [_benign_mixed_flow(ctx, index, client) for index in range(count)]
    elif mode == "dns":
        client = ctx.client_ip()
        specs = [_benign_dns_flow(ctx, index, client) for index in range(count)]
    elif mode == "web":
        clients = [ctx.client_ip() for _ in range(10)]
        specs = [_benign_web_flow(ctx, index, clients) for index in range(count)]
    elif mode == "inventory":
        specs = [_benign_inventory_flow(ctx, index) for index in range(count)]
    elif mode == "admin":
        specs = [_benign_admin_flow(ctx, index) for index in range(count)]
    elif mode == "bulk":
        specs = [_benign_bulk_flow(ctx, index) for index in range(count)]
    elif mode == "longdns":
        specs = [_benign_long_dns_flow(ctx, index) for index in range(count)]
    elif mode == "legacytls":
        specs = [_benign_legacy_tls_flow(ctx, index) for index in range(count)]
    else:
        raise ValueError(f"unknown benign mode: {mode}")
    tail, spread = CAPTURE_TIMING[mode]
    return specs, mode, tail, spread


def _build_ddos_capture(
    ctx: CaptureContext,
    count: int,
    capture_index: int,
) -> tuple[list[FlowSpec], str, float, float]:
    # The bundled corpus is 3,000 SYN + 2,000 UDP packets, so use a 60/40
    # capture mix instead of alternating evenly.
    udp = capture_index % 5 >= 3
    specs = [_ddos_flow(ctx, index, udp=udp) for index in range(count)]
    background_count = (2000 if udp else 3000) - count
    for index in range(background_count):
        background = _ddos_flow(ctx, index, udp=udp)
        background.keep = False
        specs.append(background)
    tail, spread = CAPTURE_TIMING["DDOS"]
    return specs, "udp" if udp else "syn", tail, spread


def _build_port_scan_capture(
    ctx: CaptureContext,
    count: int,
    capture_index: int,
) -> tuple[list[FlowSpec], str, float, float]:
    fast = capture_index < 8
    specs = [
        _port_scan_flow(ctx, index, dport=1 + index, fast=fast)
        for index in range(count)
    ]
    if fast:
        tail, spread = CAPTURE_TIMING["PORT_SCAN_FAST"]
    else:
        tail, spread = CAPTURE_TIMING["PORT_SCAN_SLOW"]
    return specs, "fast" if fast else "slow", tail, spread


def _build_single_capture(
    label: str,
    ctx: CaptureContext,
    capture_index: int,
) -> tuple[list[FlowSpec], str, float, float]:
    spec = GENERATORS[label](ctx, capture_index)
    tail, spread = CAPTURE_TIMING[label]
    return [spec], "", tail, spread


def _build_host_discovery_capture(
    _ctx: CaptureContext,
    count: int,
) -> tuple[list[FlowSpec], str, float, float]:
    specs = [
        _host_discovery_flow(f"192.168.1.{20 + index}") for index in range(count)
    ]
    tail, spread = CAPTURE_TIMING["HOST_DISCOVERY"]
    return specs, "sweep", tail, spread


def _build_lateral_movement_capture(
    ctx: CaptureContext,
    count: int,
) -> tuple[list[FlowSpec], str, float, float]:
    specs = [
        _lateral_movement_flow(ctx, f"10.10.0.{51 + index}") for index in range(count)
    ]
    tail, spread = CAPTURE_TIMING["LATERAL_MOVEMENT"]
    return specs, "smb", tail, spread


MULTI_FLOW_BUILDERS = {
    "HOST_DISCOVERY": (_build_host_discovery_capture, 25),
    "LATERAL_MOVEMENT": (_build_lateral_movement_capture, 5),
}


def _benign_plan() -> list[tuple[str, int]]:
    """Capture plan that sums to 1,000 benign rows for a 10,000-row corpus.

    A portion of benign rows are deliberate hard negatives (inventory sweeps,
    admin SMB, bulk uploads, long CDN DNS labels, legacy TLS) so evaluation
    reflects confusable real traffic rather than only trivially separated
    one-packet flows.
    """
    return [
        ("mixed", 100),
        ("mixed", 100),
        ("dns", 100),
        ("dns", 100),
        ("dns", 100),
        ("web", 50),
        ("web", 50),
        ("inventory", 80),
        ("admin", 80),
        ("bulk", 60),
        ("longdns", 80),
        ("legacytls", 100),
    ]


def generate_dataset(
    *,
    rows: int = DEFAULT_ROWS,
    seed: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    if rows % len(LABELS) != 0:
        raise ValueError(f"rows must be divisible by {len(LABELS)}")
    per_class = rows // len(LABELS)

    # Scale the fixed plans when a smaller smoke dataset is requested.
    benign_plan = _benign_plan()
    benign_total = sum(count for _mode, count in benign_plan)
    if benign_total != per_class:
        scale = per_class / benign_total
        benign_plan = [
            (mode, max(1, round(count * scale))) for mode, count in benign_plan
        ]

    all_rows: list[dict[str, Any]] = []
    generated_counts: dict[str, int] = {}
    capture_counts: dict[str, int] = {}
    started = time.perf_counter()

    for class_index, label in enumerate(LABELS):
        class_rows: list[dict[str, Any]] = []
        remaining = per_class
        capture_index = 0

        if label == "BENIGN":
            plan = benign_plan
            plan_index = 0
            while remaining > 0:
                mode, planned = plan[plan_index % len(plan)]
                count = min(planned, remaining)
                rng = random.Random(
                    seed + class_index * 1_000_003 + capture_index * 7919
                )
                ctx = CaptureContext(rng)
                specs, suffix, tail, spread = _build_benign_capture(mode, ctx, count)
                remaining -= count
                capture_file = (
                    f"{SOURCE_NAME}_{label.lower()}_{capture_index:04d}_{suffix}"
                )
                rows_for_capture = simulate_capture(
                    specs,
                    rng=rng,
                    tail_seconds=tail,
                    spread_seconds=spread,
                    capture_file=capture_file,
                )
                class_rows.extend(rows_for_capture)
                capture_index += 1
                plan_index += 1
                if plan_index > len(plan) * 4:
                    raise RuntimeError("benign plan did not reach the row target")
        elif label in MULTI_FLOW_BUILDERS:
            builder, batch_size = MULTI_FLOW_BUILDERS[label]
            while remaining > 0:
                count = min(batch_size, remaining)
                rng = random.Random(
                    seed + class_index * 1_000_003 + capture_index * 7919
                )
                ctx = CaptureContext(rng)
                specs, suffix, tail, spread = builder(ctx, count)
                remaining -= count
                capture_file = (
                    f"{SOURCE_NAME}_{label.lower()}_{capture_index:04d}_{suffix}"
                )
                rows_for_capture = simulate_capture(
                    specs,
                    rng=rng,
                    tail_seconds=tail,
                    spread_seconds=spread,
                    capture_file=capture_file,
                )
                class_rows.extend(rows_for_capture)
                capture_index += 1
        elif label == "PORT_SCAN":
            while remaining > 0:
                fast = capture_index < 8
                count = min(100 if fast else 50, remaining)
                rng = random.Random(
                    seed + class_index * 1_000_003 + capture_index * 7919
                )
                ctx = CaptureContext(rng)
                specs, suffix, tail, spread = _build_port_scan_capture(
                    ctx, count, capture_index
                )
                remaining -= count
                capture_file = (
                    f"{SOURCE_NAME}_{label.lower()}_{capture_index:04d}_{suffix}"
                )
                rows_for_capture = simulate_capture(
                    specs,
                    rng=rng,
                    tail_seconds=tail,
                    spread_seconds=spread,
                    capture_file=capture_file,
                )
                class_rows.extend(rows_for_capture)
                capture_index += 1
        else:
            while remaining > 0:
                if label in SINGLE_FLOW_CLASSES:
                    count = 1
                    rng = random.Random(
                        seed + class_index * 1_000_003 + capture_index * 7919
                    )
                    ctx = CaptureContext(rng)
                    specs, suffix, tail, spread = _build_single_capture(
                        label, ctx, capture_index
                    )
                else:
                    count = min(50, remaining)
                    rng = random.Random(
                        seed + class_index * 1_000_003 + capture_index * 7919
                    )
                    ctx = CaptureContext(rng)
                    specs, suffix, tail, spread = _build_ddos_capture(
                        ctx, count, capture_index
                    )
                remaining -= count
                capture_file = (
                    f"{SOURCE_NAME}_{label.lower()}_{capture_index:04d}"
                    + (f"_{suffix}" if suffix else "")
                )
                rows_for_capture = simulate_capture(
                    specs,
                    rng=rng,
                    tail_seconds=tail,
                    spread_seconds=spread,
                    capture_file=capture_file,
                )
                for row in rows_for_capture:
                    row["label"] = label
                class_rows.extend(rows_for_capture)
                capture_index += 1

        if len(class_rows) != per_class:
            raise RuntimeError(
                f"{label}: expected {per_class} rows, produced {len(class_rows)}"
            )
        generated_counts[label] = len(class_rows)
        capture_counts[label] = capture_index
        all_rows.extend(class_rows)
        print(f"  {label:<18} {len(class_rows):>5} rows from {capture_index:>4} captures")

    frame = pd.DataFrame(all_rows)

    # scan_source_ip is high-cardinality metadata, not a behavioural feature.
    frame = frame.drop(columns=["scan_source_ip"], errors="ignore")

    # Match prepare_dataset.py: replace non-finite values with nulls so the
    # dataset validator and the training loader see the same representation.
    numeric = frame.select_dtypes(include=["number"]).columns
    frame[numeric] = frame[numeric].replace([float("inf"), float("-inf")], pd.NA)

    duplicate_mask = frame.duplicated(
        subset=[column for column in frame.columns if column != "flow_id"]
    )
    if duplicate_mask.any():
        frame = frame.loc[frame.index[~duplicate_mask]].reset_index(drop=True)
    frame = frame.sample(frac=1.0, random_state=seed).reset_index(drop=True)

    if len(frame) != rows:
        raise RuntimeError(f"expected {rows} unique rows, produced {len(frame)}")

    elapsed = time.perf_counter() - started
    report = {
        "generator": "scripts/generate_synthetic_dataset.py",
        "created_at": datetime.now(UTC).isoformat(),
        "seed": seed,
        "rows": len(frame),
        "per_class": per_class,
        "capture_counts": capture_counts,
        "class_counts": {str(k): int(v) for k, v in frame["label"].value_counts().items()},
        "feature_count": len(frame.columns),
        "elapsed_seconds": round(elapsed, 2),
        "source": SOURCE_NAME,
        "note": (
            "Flows were generated as synthetic packet streams and passed through "
            "the production FlowManager and extract_features pipeline. The corpus "
            "includes benign hard negatives and excludes Layer 2-only ARP/IP "
            "spoofing. This is not real-world traffic; treat metrics as a "
            "reproducible benchmark, not a field guarantee."
        ),
    }
    return frame, report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=DEFAULT_ROWS)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("data/processed/flows.parquet"),
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("data/processed/synthetic_dataset_report.json"),
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    print(f"Generating {args.rows} synthetic flows (seed={args.seed})...")
    frame, report = generate_dataset(rows=args.rows, seed=args.seed)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    frame.to_parquet(args.output, index=False)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\nSaved {len(frame)} rows x {len(frame.columns)} columns -> {args.output}")
    print(f"Report -> {args.report}")
    print(f"Class counts: {report['class_counts']}")
    print(f"Elapsed: {report['elapsed_seconds']}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
