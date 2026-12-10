"""Synthetic PCAP generator — creates all required traffic scenarios.

All PCAPs are generated using Scapy. No external dependencies.
Each PCAP has known ground truth for validation.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.all import wrpcap


def _rand_ip(subnet: str = "10.0") -> str:
    """Generate a random IP. Subnet provides the first N octets, rest are random."""
    parts = subnet.split(".")
    octets = [int(p) for p in parts]
    while len(octets) < 4:
        octets.append(random.randint(1, 254))
    return ".".join(str(o) for o in octets[:4])


def _rand_port() -> int:
    return random.randint(1024, 65535)


def generate_benign_web(output_dir: Path, count: int = 50, interval: float = 0.5) -> None:
    """Normal HTTP/HTTPS-like traffic: multiple clients, varied ports."""
    packets = []
    base_ts = 1700000000.0
    clients = [_rand_ip("192.168.1") for _ in range(10)]
    server = "10.0.0.1"

    for i in range(count):
        client = random.choice(clients)
        ts = base_ts + i * interval + random.uniform(-0.1, 0.1)
        sport = _rand_port()
        dport = random.choice([80, 443, 8080, 8443])
        pkt = IP(src=client, dst=server) / TCP(sport=sport, dport=dport, flags="PA")
        pkt.time = ts
        pkt = pkt / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
        packets.append(pkt)
        # Server response
        resp = IP(src=server, dst=client) / TCP(sport=dport, dport=sport, flags="PA")
        resp.time = ts + 0.05
        resp = resp / Raw(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
        packets.append(resp)

    wrpcap(str(output_dir / "normal_web.pcap"), packets)
    print(f"  Generated normal_web.pcap: {len(packets)} packets")


def generate_benign_dns(output_dir: Path, count: int = 50, interval: float = 1.0) -> None:
    """Normal DNS queries: varied domains, known patterns."""
    packets = []
    base_ts = 1700000000.0
    domains = [
        "www.google.com", "github.com", "stackoverflow.com",
        "example.com", "python.org", "docs.python.org",
        "cdn.jsdelivr.net", "fonts.googleapis.com",
    ]
    client = "192.168.1.100"
    dns_server = "8.8.8.8"

    for i in range(count):
        domain = random.choice(domains)
        ts = base_ts + i * interval
        # Query
        q = IP(src=client, dst=dns_server) / UDP(sport=_rand_port(), dport=53)
        q.time = ts
        q = q / DNS(rd=1, qd=DNSQR(qname=domain, qtype="A"))
        packets.append(q)
        # Response
        r = IP(src=dns_server, dst=client) / UDP(sport=53, dport=_rand_port())
        r.time = ts + 0.02
        r = r / DNS(
            qr=1, rd=1, ra=1, rcode=0,
            qd=DNSQR(qname=domain, qtype="A"),
            an=DNSRR(rrname=domain, rdata=f"93.184.{i % 256}.{i % 254 + 1}"),
        )
        packets.append(r)

    wrpcap(str(output_dir / "normal_dns.pcap"), packets)
    print(f"  Generated normal_dns.pcap: {len(packets)} packets")


def generate_mixed_benign(output_dir: Path) -> None:
    """Mix of web, DNS, and general TCP traffic."""
    packets = []
    base_ts = 1700000000.0
    client = "192.168.1.50"
    server = "10.0.0.1"

    for i in range(100):
        ts = base_ts + i * 0.3
        if i % 3 == 0:
            # Web request
            pkt = IP(src=client, dst=server) / TCP(sport=_rand_port(), dport=443, flags="PA")
            pkt.time = ts
            pkt = pkt / Raw(b"GET /api/data HTTP/1.1\r\n\r\n")
        elif i % 3 == 1:
            # DNS query
            pkt = IP(src=client, dst="8.8.8.8") / UDP(sport=_rand_port(), dport=53)
            pkt.time = ts
            pkt = pkt / DNS(rd=1, qd=DNSQR(qname="api.example.com", qtype="A"))
        else:
            # TCP keepalive
            pkt = IP(src=client, dst=server) / TCP(sport=_rand_port(), dport=8443, flags="A")
            pkt.time = ts
        packets.append(pkt)

    wrpcap(str(output_dir / "mixed_benign.pcap"), packets)
    print(f"  Generated mixed_benign.pcap: {len(packets)} packets")


def generate_syn_flood(output_dir: Path, pps: int = 600, duration: float = 5.0) -> None:
    """SYN flood from many sources to one target."""
    packets = []
    base_ts = 1700000000.0
    target = "10.0.0.1"
    num_packets = int(pps * duration)
    interval = 1.0 / pps

    for i in range(num_packets):
        src = _rand_ip("172.16")
        ts = base_ts + i * interval
        pkt = IP(src=src, dst=target) / TCP(sport=_rand_port(), dport=80, flags="S")
        pkt.time = ts
        packets.append(pkt)

    wrpcap(str(output_dir / "syn_flood.pcap"), packets)
    print(f"  Generated syn_flood.pcap: {len(packets)} packets, ~{pps} pps")


def generate_udp_flood(output_dir: Path, pps: int = 400, duration: float = 5.0) -> None:
    """UDP volumetric flood."""
    packets = []
    base_ts = 1700000000.0
    target = "10.0.0.1"
    num_packets = int(pps * duration)
    interval = 1.0 / pps

    for i in range(num_packets):
        src = _rand_ip("172.16")
        ts = base_ts + i * interval
        pkt = IP(src=src, dst=target) / UDP(sport=_rand_port(), dport=random.choice([53, 123, 161, 1900]))
        pkt.time = ts
        pkt = pkt / Raw(b"\x00" * random.randint(64, 1400))
        packets.append(pkt)

    wrpcap(str(output_dir / "udp_flood.pcap"), packets)
    print(f"  Generated udp_flood.pcap: {len(packets)} packets, ~{pps} pps")


def generate_port_scan(output_dir: Path, num_ports: int = 100, interval: float = 0.01) -> None:
    """Sequential port scan from one source."""
    packets = []
    base_ts = 1700000000.0
    scanner = "10.0.0.50"
    target = "10.0.0.1"

    for i in range(num_ports):
        ts = base_ts + i * interval
        sport = _rand_port()
        dport = i + 1
        # SYN probe
        pkt = IP(src=scanner, dst=target) / TCP(sport=sport, dport=dport, flags="S")
        pkt.time = ts
        packets.append(pkt)
        # RST response (port closed)
        resp = IP(src=target, dst=scanner) / TCP(sport=dport, dport=sport, flags="RA")
        resp.time = ts + 0.001
        packets.append(resp)

    wrpcap(str(output_dir / "port_scan_fast.pcap"), packets)
    print(f"  Generated port_scan_fast.pcap: {len(packets)} packets, {num_ports} ports")


def generate_port_scan_slow(output_dir: Path, num_ports: int = 50, interval: float = 1.0) -> None:
    """Slow stealthy port scan."""
    packets = []
    base_ts = 1700000000.0
    scanner = "10.0.0.50"
    target = "10.0.0.1"

    for i in range(num_ports):
        ts = base_ts + i * interval
        sport = _rand_port()
        dport = i + 1
        pkt = IP(src=scanner, dst=target) / TCP(sport=sport, dport=dport, flags="S")
        pkt.time = ts
        packets.append(pkt)

    wrpcap(str(output_dir / "port_scan_slow.pcap"), packets)
    print(f"  Generated port_scan_slow.pcap: {len(packets)} packets, {num_ports} ports")


def generate_c2_beacon(output_dir: Path, interval: float = 30.0, num_beacons: int = 20) -> None:
    """C2 beaconing with regular interval and small jitter.

    Uses fixed sport=44444 so all beacons land in the same flow.
    No responses sent — the C2 detector works on unidirectional traffic
    and alternating request/response IATs would poison the CV calculation.
    """
    packets = []
    base_ts = 1700000000.0
    infected = "192.168.1.100"
    c2_server = "203.0.113.50"
    sport = 44444  # Fixed sport: all beacons share one flow

    for i in range(num_beacons):
        jitter = random.uniform(-0.3, 0.3)
        ts = base_ts + i * (interval + jitter)
        # Beacon out (no response — unidirectional C2 callback)
        pkt = IP(src=infected, dst=c2_server) / TCP(sport=sport, dport=443, flags="PA")
        pkt.time = ts
        pkt = pkt / Raw(b"\x00" * random.randint(64, 128))
        packets.append(pkt)

    wrpcap(str(output_dir / "c2_beacon.pcap"), packets)
    print(f"  Generated c2_beacon.pcap: {len(packets)} packets, ~{interval}s interval")


def generate_dns_tunnel(output_dir: Path, num_queries: int = 50, interval: float = 0.1) -> None:
    """DNS tunnelling: long high-entropy subdomain queries.

    Uses fixed sport=55555 so all queries land in the same flow,
    giving the DNS tunnel detector enough queries per flow.
    """
    packets = []
    base_ts = 1700000000.0
    client = "192.168.1.100"
    dns_server = "8.8.8.8"
    tunnel_domain = "evil.com"
    sport = 48888  # Fixed sport: all queries share one flow

    import string
    chars = string.ascii_lowercase + string.digits

    for i in range(num_queries):
        ts = base_ts + i * interval
        # Generate hex-like high-entropy subdomain (single label, max 63 chars)
        label_len = random.randint(40, 60)
        label = "".join(random.choices(chars, k=label_len))
        qname = f"{label}.{tunnel_domain}"

        q = IP(src=client, dst=dns_server) / UDP(sport=sport, dport=53)
        q.time = ts
        q = q / DNS(rd=1, qd=DNSQR(qname=qname, qtype="TXT"))
        packets.append(q)

        r = IP(src=dns_server, dst=client) / UDP(sport=53, dport=sport)
        r.time = ts + 0.02
        r = r / DNS(
            qr=1, rd=1, ra=1, rcode=0,
            qd=DNSQR(qname=qname, qtype="TXT"),
        )
        packets.append(r)

    wrpcap(str(output_dir / "dns_tunnel.pcap"), packets)
    print(f"  Generated dns_tunnel.pcap: {len(packets)} packets, {num_queries} queries")


def generate_dga(output_dir: Path, num_domains: int = 50, interval: float = 0.5) -> None:
    """DGA-generated domains: random-looking, high entropy.

    Uses fixed sport=55555 so all queries land in the same flow.
    Most domains are long (>50 chars) and most get no response,
    giving the DGA detector the signal it needs:
    long_query_ratio > 0.5 and response_ratio < 0.3.
    """
    packets = []
    base_ts = 1700000000.0
    client = "192.168.1.100"
    dns_server = "8.8.8.8"
    sport = 55555  # Fixed sport: all queries share one flow

    import hashlib
    for i in range(num_domains):
        ts = base_ts + i * interval
        # Generate DGA domain: long random hash + TLD (>50 chars total)
        seed = hashlib.md5(f"dga_seed_{i}".encode()).hexdigest()  # 32 hex chars
        prefix = hashlib.sha1(f"dga_prefix_{i}".encode()).hexdigest()[:16]
        tlds = [".com", ".net", ".org", ".info", ".xyz"]
        domain = f"{seed}{prefix}{random.choice(tlds)}"  # ~52 chars

        q = IP(src=client, dst=dns_server) / UDP(sport=sport, dport=53)
        q.time = ts
        q = q / DNS(rd=1, qd=DNSQR(qname=domain, qtype="A"))
        packets.append(q)

        # Only ~20% of DGA domains get a response (NXDOMAIN)
        if i % 5 == 0:
            r = IP(src=dns_server, dst=client) / UDP(sport=53, dport=sport)
            r.time = ts + 0.01
            r = r / DNS(
                qr=1, rd=1, ra=1, rcode=3,  # NXDOMAIN
                qd=DNSQR(qname=domain, qtype="A"),
            )
            packets.append(r)

    wrpcap(str(output_dir / "dga.pcap"), packets)
    print(f"  Generated dga.pcap: {len(packets)} packets, {num_domains} domains")


def generate_encrypted_anomaly(output_dir: Path, num_sessions: int = 15, interval: float = 2.0) -> None:
    """Suspicious encrypted sessions: weak TLS, no SNI, unusual timing.

    Uses manually-crafted TLS ClientHello bytes (TLSv1.0, no SNI extension)
    so the parser detects tls_handshake_seen=True via raw byte inspection.
    """
    import struct

    packets = []
    base_ts = 1700000000.0
    infected = "192.168.1.100"
    suspicious_server = "198.51.100.23"
    sport = 49443  # Fixed sport so all sessions share one flow

    # Build raw TLS ClientHello with TLSv1.0 (weak) and no SNI
    cipher_suites = bytes([0x00, 0x02, 0x00, 0x2f])
    comp_methods = bytes([0x01, 0x00])

    hs_body = b""
    hs_body += struct.pack(">H", 0x0301)  # client_version = TLSv1.0
    hs_body += b"\x00" * 32  # random
    hs_body += bytes([0x00])  # session_id_length = 0
    hs_body += struct.pack(">H", len(cipher_suites))
    hs_body += cipher_suites
    hs_body += bytes([len(comp_methods)])
    hs_body += comp_methods
    hs_body += struct.pack(">H", 0)  # extensions_length = 0 (no SNI)

    hs_msg = bytes([0x01]) + struct.pack(">I", len(hs_body))[1:] + hs_body
    tls_record = bytes([0x16, 0x03, 0x01]) + struct.pack(">H", len(hs_msg)) + hs_msg

    for i in range(num_sessions):
        ts = base_ts + i * interval

        # SYN
        syn = IP(src=infected, dst=suspicious_server) / TCP(sport=sport, dport=443, flags="S")
        syn.time = ts
        packets.append(syn)

        # SYN-ACK
        synack = IP(src=suspicious_server, dst=infected) / TCP(sport=443, dport=sport, flags="SA")
        synack.time = ts + 0.05
        packets.append(synack)

        # ACK + raw TLS ClientHello
        ack = IP(src=infected, dst=suspicious_server) / TCP(sport=sport, dport=443, flags="PA")
        ack.time = ts + 0.1
        ack = ack / Raw(load=tls_record)
        packets.append(ack)

    wrpcap(str(output_dir / "encrypted_anomaly.pcap"), packets)
    print(f"  Generated encrypted_anomaly.pcap: {len(packets)} packets")


def generate_exfiltration(output_dir: Path) -> None:
    """Data exfiltration: normal baseline then large outbound transfer.

    Phase 2 uses fixed sport=47777 so all exfil packets share one flow,
    and return ACKs make the flow BIDIRECTIONAL (required by the detector).
    Total outbound bytes > 1MB.
    """
    packets = []
    base_ts = 1700000000.0
    insider = "192.168.1.100"
    external = "198.51.100.99"
    exfil_sport = 47777  # Fixed sport for exfil flow

    # Phase 1: Normal activity (small flows to internal server)
    for i in range(50):
        ts = base_ts + i * 2.0
        sport = _rand_port()
        pkt = IP(src=insider, dst="10.0.0.1") / TCP(sport=sport, dport=443, flags="PA")
        pkt.time = ts
        pkt = pkt / Raw(b"\x00" * random.randint(100, 500))
        packets.append(pkt)
        # Response
        resp = IP(src="10.0.0.1", dst=insider) / TCP(sport=443, dport=sport, flags="PA")
        resp.time = ts + 0.05
        resp = resp / Raw(b"\x00" * random.randint(100, 500))
        packets.append(resp)

    # Phase 2: Exfiltration (large outbound to rare destination)
    # 150 packets × 1400 bytes = 210,000 bytes outbound
    # Need > 1MB so use 800 packets × 1400 bytes = 1,120,000 bytes
    exfil_start = base_ts + 120.0
    for i in range(800):
        ts = exfil_start + i * 0.1
        pkt = IP(src=insider, dst=external) / TCP(sport=exfil_sport, dport=443, flags="PA")
        pkt.time = ts
        pkt = pkt / Raw(b"\x00" * 1400)  # Large packets
        packets.append(pkt)
        # Return ACK (small, makes flow BIDIRECTIONAL)
        if i % 5 == 0:  # ACK every 5th packet to keep flow alive
            ack = IP(src=external, dst=insider) / TCP(sport=443, dport=exfil_sport, flags="A")
            ack.time = ts + 0.01
            packets.append(ack)

    wrpcap(str(output_dir / "large_upload.pcap"), packets)
    print(f"  Generated large_upload.pcap: {len(packets)} packets")


def generate_arp_sweep(output_dir: Path) -> None:
    """ARP host discovery: one scanner requests many distinct target IPs."""
    packets = []
    base_ts = 1700000000.0
    scanner_ip = "192.168.1.77"
    scanner_mac = "02:00:00:00:00:77"
    targets = [f"192.168.1.{octet}" for octet in range(20, 60)]

    for i, target_ip in enumerate(targets):
        ts = base_ts + i * 0.15
        request = Ether(src=scanner_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
            op=1,
            psrc=scanner_ip,
            hwsrc=scanner_mac,
            pdst=target_ip,
            hwdst="00:00:00:00:00:00",
        )
        request.time = ts
        packets.append(request)

        # Realistic reply from the target (unique IP -> unique MAC).
        target_mac = f"02:00:00:00:01:{i + 1:02x}"
        reply = Ether(src=target_mac, dst=scanner_mac) / ARP(
            op=2,
            psrc=target_ip,
            hwsrc=target_mac,
            pdst=scanner_ip,
            hwdst=scanner_mac,
        )
        reply.time = ts + 0.01
        packets.append(reply)

    wrpcap(str(output_dir / "arp_sweep.pcap"), packets)
    print(f"  Generated arp_sweep.pcap: {len(packets)} frames, {len(targets)} targets")


def generate_icmp_sweep(output_dir: Path) -> None:
    """ICMP host discovery: one scanner pings many distinct target IPs."""
    packets = []
    base_ts = 1700000000.0
    scanner_ip = "192.168.1.88"
    targets = [f"192.168.1.{octet}" for octet in range(20, 45)]

    for i, target_ip in enumerate(targets):
        ts = base_ts + i * 0.2
        request = IP(src=scanner_ip, dst=target_ip) / ICMP(type=8, id=0x1234, seq=i)
        request.time = ts
        packets.append(request)

        reply = IP(src=target_ip, dst=scanner_ip) / ICMP(type=0, id=0x1234, seq=i)
        reply.time = ts + 0.02
        packets.append(reply)

    wrpcap(str(output_dir / "icmp_sweep.pcap"), packets)
    print(f"  Generated icmp_sweep.pcap: {len(packets)} packets, {len(targets)} targets")


def generate_arp_poisoning(output_dir: Path) -> None:
    """ARP poisoning: a legitimate gateway binding is contradicted by another MAC."""
    packets = []
    base_ts = 1700000000.0
    gateway_ip = "192.168.1.1"
    victim_ip = "192.168.1.10"
    router_mac = "02:00:00:00:00:01"
    victim_mac = "02:00:00:00:00:10"
    attacker_mac = "02:00:00:00:00:66"

    # Establish the legitimate router -> gateway binding first.
    for i in range(3):
        ts = base_ts + i * 2.0
        legitimate = Ether(src=router_mac, dst=victim_mac) / ARP(
            op=2,
            psrc=gateway_ip,
            hwsrc=router_mac,
            pdst=victim_ip,
            hwdst=victim_mac,
        )
        legitimate.time = ts
        packets.append(legitimate)

    # One gratuitous poison frame, then repeated directed replies.
    gratuitous = Ether(src=attacker_mac, dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=2,
        psrc=gateway_ip,
        hwsrc=attacker_mac,
        pdst=gateway_ip,
        hwdst="00:00:00:00:00:00",
    )
    gratuitous.time = base_ts + 8.0
    packets.append(gratuitous)

    for i in range(3):
        ts = base_ts + 10.0 + i * 2.0
        poison = Ether(src=attacker_mac, dst=victim_mac) / ARP(
            op=2,
            psrc=gateway_ip,
            hwsrc=attacker_mac,
            pdst=victim_ip,
            hwdst=victim_mac,
        )
        poison.time = ts
        packets.append(poison)

    wrpcap(str(output_dir / "arp_poisoning.pcap"), packets)
    print(f"  Generated arp_poisoning.pcap: {len(packets)} ARP frames")


def generate_ip_spoofing(output_dir: Path) -> None:
    """IP spoofing: one source IP is used with two different Ethernet MACs."""
    packets = []
    base_ts = 1700000000.0
    claimed_ip = "192.168.1.100"
    router_mac = "02:00:00:00:00:01"
    legitimate_mac = "02:00:00:00:00:10"
    spoofing_mac = "02:00:00:00:00:66"

    for i in range(2):
        ts = base_ts + i * 1.0
        packet = Ether(src=legitimate_mac, dst=router_mac) / IP(
            src=claimed_ip, dst="203.0.113.10"
        ) / TCP(sport=45000 + i, dport=80, flags="PA") / Raw(b"GET / HTTP/1.1\r\n\r\n")
        packet.time = ts
        packets.append(packet)

    for i in range(3):
        ts = base_ts + 10.0 + i * 1.0
        packet = Ether(src=spoofing_mac, dst=router_mac) / IP(
            src=claimed_ip, dst="203.0.113.20"
        ) / TCP(sport=46000 + i, dport=443, flags="PA") / Raw(b"spoofed")
        packet.time = ts
        packets.append(packet)

    wrpcap(str(output_dir / "source_mac_conflict.pcap"), packets)
    print(f"  Generated source_mac_conflict.pcap: {len(packets)} Ethernet/IP packets")


def generate_lateral_movement(output_dir: Path) -> None:
    """Lateral movement: one internal host opens SMB sessions to many hosts."""
    packets = []
    base_ts = 1700000000.0
    attacker = "10.10.0.50"
    attacker_mac = "02:00:00:00:00:50"
    router_mac = "02:00:00:00:00:01"
    targets = [f"10.10.0.{octet}" for octet in range(11, 17)]

    for i, target in enumerate(targets):
        ts = base_ts + i * 5.0
        sport = 50000 + i
        syn = Ether(src=attacker_mac, dst=router_mac) / IP(
            src=attacker, dst=target
        ) / TCP(sport=sport, dport=445, flags="S")
        syn.time = ts
        packets.append(syn)

        syn_ack = Ether(src=router_mac, dst=attacker_mac) / IP(
            src=target, dst=attacker
        ) / TCP(sport=445, dport=sport, flags="SA")
        syn_ack.time = ts + 0.05
        packets.append(syn_ack)

        ack = Ether(src=attacker_mac, dst=router_mac) / IP(
            src=attacker, dst=target
        ) / TCP(sport=sport, dport=445, flags="A")
        ack.time = ts + 0.1
        packets.append(ack)

    wrpcap(str(output_dir / "smb_lateral.pcap"), packets)
    print(f"  Generated smb_lateral.pcap: {len(packets)} packets, {len(targets)} hosts")


def generate_all(output_dir: Path | None = None) -> None:
    """Generate all PCAP scenarios."""
    if output_dir is None:
        output_dir = Path("data/raw_pcaps")

    output_dir.mkdir(parents=True, exist_ok=True)
    for subdir in (
        "benign",
        "ddos",
        "scanning",
        "c2",
        "dns_tunneling",
        "dga",
        "encrypted_anomaly",
        "exfiltration",
        "host_discovery",
        "arp_spoofing",
        "ip_spoofing",
        "lateral_movement",
    ):
        (output_dir / subdir).mkdir(parents=True, exist_ok=True)

    print("Generating synthetic PCAPs...")
    generate_benign_web(output_dir / "benign")
    generate_benign_dns(output_dir / "benign")
    generate_mixed_benign(output_dir / "benign")
    generate_syn_flood(output_dir / "ddos")
    generate_udp_flood(output_dir / "ddos")
    generate_port_scan(output_dir / "scanning")
    generate_port_scan_slow(output_dir / "scanning")
    generate_c2_beacon(output_dir / "c2")
    generate_dns_tunnel(output_dir / "dns_tunneling")
    generate_dga(output_dir / "dga")
    generate_encrypted_anomaly(output_dir / "encrypted_anomaly")
    generate_exfiltration(output_dir / "exfiltration")
    generate_arp_sweep(output_dir / "host_discovery")
    generate_icmp_sweep(output_dir / "host_discovery")
    generate_arp_poisoning(output_dir / "arp_spoofing")
    generate_ip_spoofing(output_dir / "ip_spoofing")
    generate_lateral_movement(output_dir / "lateral_movement")
    print("\nAll PCAPs generated.")


if __name__ == "__main__":
    output = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    generate_all(output)
