"""Feature extraction pipeline — orchestrates all feature groups.

Takes a FlowState and WindowManager, returns a complete feature dict.
"""

from __future__ import annotations

from typing import Any

from src.features.basic import extract_basic_features
from src.features.timing import extract_timing_features
from src.features.dns import extract_dns_features
from src.features.tls import extract_tls_features
from src.features.scan import extract_scan_features
from src.features.windowed import extract_windowed_features
from src.flows.flow import FlowState
from src.flows.window import WindowManager


FEATURE_SCHEMA_VERSION = "1.0"


def extract_features(
    flow: FlowState,
    window_manager: WindowManager | None = None,
    ts: float | None = None,
) -> dict[str, Any]:
    """Extract the complete feature vector for a flow.

    Combines all feature groups into a single dict.
    Features that depend on reverse traffic are set to None
    when visibility is not BIDIRECTIONAL. ``ts`` overrides the
    window evaluation time (used when finalizing closed flows).
    """
    features: dict[str, Any] = {}

    # Metadata
    features["feature_schema_version"] = FEATURE_SCHEMA_VERSION
    features["flow_id"] = flow.flow_id

    # Basic features
    features.update(extract_basic_features(flow))

    # Timing features
    features.update(extract_timing_features(flow))

    # DNS features
    features.update(extract_dns_features(flow))

    # TLS features
    features.update(extract_tls_features(flow))

    window_ts = ts
    if window_ts is None:
        window_ts = flow.stats.last_seen if flow.stats.last_seen > 0 else flow.stats.first_seen

    # Scan features
    features.update(extract_scan_features(flow, window_manager, ts=window_ts))

    # Windowed features (if window manager provided)
    if window_manager is not None:
        features.update(extract_windowed_features(window_manager, window_ts))
    else:
        # Fill with None for ML consistency
        for size in [1.0, 5.0, 30.0, 60.0]:
            prefix = f"w{int(size)}"
            for suffix in ["packet_count", "unique_sources", "unique_destinations",
                           "unique_ports", "pps", "bps"]:
                features[f"{prefix}_{suffix}"] = 0

    # Capture timestamps are needed for event-time deduplication and for
    # placing replay alerts on the correct timeline.
    features["first_seen"] = flow.stats.first_seen
    features["last_seen"] = flow.stats.last_seen

    # Gating: mark features that are unreliable due to unidirectional visibility
    if not flow.is_bidirectional:
        features["syn_ack_ratio"] = None
        features["outbound_ratio"] = None
        features["_visibility_limited"] = True
    else:
        features["_visibility_limited"] = False

    return features


def get_feature_names() -> list[str]:
    """Return the ordered list of feature names for ML training.

    This should match the output of extract_features().
    """
    return [
        # Basic
        "duration", "packet_count", "byte_count",
        "packets_per_second", "bytes_per_second",
        "min_packet_size", "max_packet_size", "mean_packet_size", "std_packet_size",
        "s2d_packet_count", "s2d_byte_count", "d2s_packet_count", "d2s_byte_count",
        "outbound_ratio",
        "syn_count", "ack_count", "rst_count", "fin_count",
        "syn_ack_ratio",
        "dns_query_count", "dns_response_count", "dns_long_queries", "dns_long_query_ratio",
        "tls_handshake_seen",
        "src_port", "dst_port",
        "src_ip_int", "dst_ip_int",

        # Timing
        "iat_count", "iat_mean", "iat_median", "iat_std", "iat_cv",
        "iat_min", "iat_max", "iat_range",
        "burstiness", "periodicity_score",

        # DNS
        "dns_has_responses", "dns_nxdomain_count", "dns_nxdomain_ratio",
        "dns_mean_query_length", "dns_max_query_length", "dns_mean_entropy",
        "dns_max_entropy", "dns_unique_domains", "dns_unique_ratio",
        "dns_high_entropy_ratio",

        # TLS
        "tls_version_is_weak", "tls_version_is_13", "tls_version_is_12",
        "tls_sni_length", "tls_sni_has_ip", "tls_sni_is_localhost",
        "tls_no_sni", "tls_weak_version_no_sni",

        # Scan
        "dst_port_is_well_known", "connection_attempts",
        "rst_ratio", "syn_only_ratio",
        "window_unique_sources", "window_unique_destinations",
        "window_unique_ports", "window_packet_count",

        # Windowed
        "w1_packet_count", "w1_unique_sources", "w1_unique_destinations",
        "w1_unique_ports", "w1_pps", "w1_bps",
        "w5_packet_count", "w5_unique_sources", "w5_unique_destinations",
        "w5_unique_ports", "w5_pps", "w5_bps",
        "w30_packet_count", "w30_unique_sources", "w30_unique_destinations",
        "w30_unique_ports", "w30_pps", "w30_bps",
        "w60_packet_count", "w60_unique_sources", "w60_unique_destinations",
        "w60_unique_ports", "w60_pps", "w60_bps",
    ]
