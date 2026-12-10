"""Windowed feature aggregation — §11.3 of blueprint.

Computes rolling window statistics across multiple time windows.
"""

from __future__ import annotations

from typing import Any

from src.flows.window import WindowManager


def extract_windowed_features(
    window_manager: WindowManager,
    ts: float,
    window_sizes: list[float] | None = None,
) -> dict[str, Any]:
    """Extract aggregate features from all configured windows at a point in time.

    Returns features for each window size, prefixed by window duration.
    """
    if window_sizes is None:
        window_sizes = [1.0, 5.0, 30.0, 60.0]

    features: dict[str, Any] = {}

    for size in window_sizes:
        prefix = f"w{int(size)}"
        stats = window_manager.get_stats(size, ts)

        features[f"{prefix}_packet_count"] = stats.get("packet_count", 0)
        features[f"{prefix}_unique_sources"] = stats.get("unique_sources", 0)
        features[f"{prefix}_unique_destinations"] = stats.get("unique_destinations", 0)
        features[f"{prefix}_unique_ports"] = stats.get("unique_ports", 0)
        features[f"{prefix}_pps"] = window_manager.get_packets_per_second(size, ts)
        features[f"{prefix}_bps"] = window_manager.get_bytes_per_second(size, ts)

    return features


def compute_rate_change(
    current_rate: float,
    previous_rate: float,
) -> float:
    """Compute the ratio of rate change between windows.

    A large ratio indicates a sudden spike or drop.
    """
    if previous_rate <= 0:
        return float("inf") if current_rate > 0 else 0.0
    return current_rate / previous_rate
