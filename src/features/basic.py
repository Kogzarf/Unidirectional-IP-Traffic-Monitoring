"""Basic flow features — §11.1 of blueprint.

Extracts duration, counts, rates, packet-size stats, IP/port features.
All features are gated by flow visibility.
"""

from __future__ import annotations

from typing import Any, Optional

from src.flows.flow import FlowState, Visibility


def extract_basic_features(flow: FlowState) -> dict[str, Any]:
    """Extract basic flow features from a completed FlowState.

    Returns a flat dict suitable for ML training or rule evaluation.
    """
    stats = flow.stats
    features: dict[str, Any] = {}

    # Flow identifiers (not features, but needed for labeling)
    features["flow_id"] = flow.flow_id
    features["src_ip"] = flow.src_ip
    features["dst_ip"] = flow.dst_ip
    features["src_port"] = flow.src_port
    features["dst_port"] = flow.dst_port
    features["protocol"] = flow.protocol
    # Flow keys are direction-independent. Detection that needs to attribute
    # activity to the observed initiator must use the original sender.
    features["original_src_ip"] = flow.original_src_ip
    features["original_src_port"] = flow.original_src_port
    features["original_dst_ip"] = flow.original_dst_ip
    features["original_dst_port"] = flow.original_dst_port

    # Visibility
    features["visibility"] = flow.visibility.value
    features["is_bidirectional"] = flow.is_bidirectional

    # Duration
    features["duration"] = stats.duration

    # Counts
    features["packet_count"] = stats.packet_count
    features["byte_count"] = stats.byte_count

    # Rates
    features["packets_per_second"] = stats.packets_per_second
    features["bytes_per_second"] = stats.bytes_per_second

    # Packet size statistics
    features["min_packet_size"] = stats.min_packet_size if stats.packet_count > 0 else 0
    features["max_packet_size"] = stats.max_packet_size if stats.packet_count > 0 else 0
    features["mean_packet_size"] = stats.mean_packet_size
    features["std_packet_size"] = stats.std_packet_size

    # Directional counts
    features["s2d_packet_count"] = stats.s2d_packet_count
    features["s2d_byte_count"] = stats.s2d_byte_count
    features["d2s_packet_count"] = stats.d2s_packet_count
    features["d2s_byte_count"] = stats.d2s_byte_count

    # Direction ratio (only meaningful if bidirectional)
    if flow.is_bidirectional and stats.d2s_byte_count > 0:
        features["outbound_ratio"] = stats.s2d_byte_count / stats.d2s_byte_count
    elif stats.s2d_byte_count > 0:
        features["outbound_ratio"] = float("inf")
    else:
        features["outbound_ratio"] = 0.0

    # Protocol-specific
    features["syn_count"] = flow.syn_count
    features["ack_count"] = flow.ack_count
    features["rst_count"] = flow.rst_count
    features["fin_count"] = flow.fin_count
    features["icmp_echo_requests"] = flow.icmp_echo_requests

    # TCP completion ratio (only if bidirectional)
    if flow.is_bidirectional and flow.syn_count > 0:
        features["syn_ack_ratio"] = flow.ack_count / flow.syn_count
    else:
        features["syn_ack_ratio"] = None  # Not observable

    # DNS counts
    features["dns_query_count"] = flow.dns_query_count
    features["dns_response_count"] = flow.dns_response_count
    features["dns_long_queries"] = flow.dns_long_queries

    # TLS
    features["tls_handshake_seen"] = flow.tls_handshake_seen
    features["tls_version"] = flow.tls_version
    features["tls_sni"] = flow.tls_sni

    # IP representation (as integer for ML)
    features["src_ip_int"] = _ip_to_int(flow.src_ip)
    features["dst_ip_int"] = _ip_to_int(flow.dst_ip)

    # Port categories
    features["src_port_category"] = _port_category(flow.src_port)
    features["dst_port_category"] = _port_category(flow.dst_port)

    return features


def _ip_to_int(ip: str) -> int:
    """Convert dotted-quad IP to integer."""
    parts = ip.split(".")
    if len(parts) != 4:
        return 0
    try:
        return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])
    except ValueError:
        return 0


def _port_category(port: int) -> str:
    """Categorize a port number."""
    if port == 80 or port == 443 or port == 8080 or port == 8443:
        return "web"
    elif port == 22:
        return "ssh"
    elif port == 25 or port == 587 or port == 465:
        return "email"
    elif port == 53:
        return "dns"
    elif port == 21:
        return "ftp"
    elif port == 3389:
        return "rdp"
    elif port == 3306 or port == 5432 or port == 1433 or port == 27017:
        return "database"
    elif port < 1024:
        return "well_known"
    elif port < 49152:
        return "registered"
    else:
        return "dynamic"
