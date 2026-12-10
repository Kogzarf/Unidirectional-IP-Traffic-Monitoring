"""Scan features — §15 of blueprint.

Fan-out analysis, unique port/host counts per window,
scan scoring.
"""

from __future__ import annotations

from typing import Any

from src.flows.flow import FlowState
from src.flows.window import WindowManager


def extract_scan_features(
    flow: FlowState,
    window_manager: WindowManager | None = None,
    window_size: float = 60.0,
    ts: float | None = None,
) -> dict[str, Any]:
    """Extract port scanning / reconnaissance features.

    Combines per-flow features with window-based aggregate stats.
    ``ts`` lets callers evaluate a closed flow against the capture's
    current time instead of the flow's own last-seen time.
    """
    features: dict[str, Any] = {}

    # Per-flow scan indicators
    features["dst_port_is_well_known"] = flow.dst_port < 1024 if flow.dst_port else False
    features["connection_attempts"] = flow.syn_count

    # RST ratio — high RST ratio may indicate scanning (port closed responses)
    if flow.stats.packet_count > 0:
        features["rst_ratio"] = flow.rst_count / flow.stats.packet_count
    else:
        features["rst_ratio"] = 0.0

    # SYN-only ratio (SYN without completing handshake)
    if flow.syn_count > 0:
        features["syn_only_ratio"] = max(0, flow.syn_count - flow.ack_count) / flow.syn_count
    else:
        features["syn_only_ratio"] = 0.0

    # Window-based features (if window manager available)
    if window_manager is not None:
        window_ts = ts if ts is not None else flow.stats.last_seen
        stats = window_manager.get_stats(window_size, window_ts)
        source_ip = flow.original_src_ip or flow.src_ip
        source_stats = window_manager.get_source_stats(window_size, source_ip, window_ts)
        features["window_unique_sources"] = stats.get("unique_sources", 0)
        features["window_unique_destinations"] = stats.get("unique_destinations", 0)
        features["window_unique_ports"] = stats.get("unique_ports", 0)
        features["window_packet_count"] = stats.get("packet_count", 0)
        features["scan_source_ip"] = source_ip
        features["source_window_unique_destinations"] = source_stats["unique_destinations"]
        features["source_window_unique_ports"] = source_stats["unique_ports"]
        features["source_window_packet_count"] = source_stats["packet_count"]
        features["source_window_syn_count"] = source_stats["syn_count"]
    else:
        features["window_unique_sources"] = 0
        features["window_unique_destinations"] = 0
        features["window_unique_ports"] = 0
        features["window_packet_count"] = 0
        features["scan_source_ip"] = flow.original_src_ip or flow.src_ip
        features["source_window_unique_destinations"] = 0
        features["source_window_unique_ports"] = 0
        features["source_window_packet_count"] = 0
        features["source_window_syn_count"] = 0

    return features


def compute_scan_score(
    unique_ports: int,
    unique_hosts: int,
    attempts: int,
    window_seconds: float,
    thresholds: dict | None = None,
) -> float:
    """Compute a scan score based on multiple indicators.

    Returns a value between 0 and 1.
    """
    if thresholds is None:
        thresholds = {
            "unique_ports": 25,
            "unique_hosts": 10,
            "attempts": 100,
        }

    # Normalize each indicator
    port_score = min(unique_ports / thresholds["unique_ports"], 1.0)
    host_score = min(unique_hosts / thresholds["unique_hosts"], 1.0)
    attempt_score = min(attempts / thresholds["attempts"], 1.0)

    # Rate bonus: more attempts in shorter window = higher score
    rate = attempts / window_seconds if window_seconds > 0 else 0
    rate_score = min(rate / 50.0, 1.0)  # 50 attempts/sec is maximum score

    # Weighted combination
    score = (
        0.35 * port_score +
        0.25 * host_score +
        0.25 * attempt_score +
        0.15 * rate_score
    )

    return min(score, 1.0)
