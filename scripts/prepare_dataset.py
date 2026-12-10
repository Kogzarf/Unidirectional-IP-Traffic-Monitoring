"""Prepare labeled feature dataset from PCAPs.

Reads each PCAP, runs it through the flow engine + feature extraction,
and produces a labeled parquet file with ground truth labels.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pandas as pd

from src.config import flow_settings, window_sizes
from src.flows.flow_manager import FlowManager
from src.features.pipeline import extract_features


# Scenario → label mapping
SCENARIO_LABELS = {
    "normal_web.pcap": "BENIGN",
    "normal_dns.pcap": "BENIGN",
    "mixed_benign.pcap": "BENIGN",
    "syn_flood.pcap": "DDOS",
    "udp_flood.pcap": "DDOS",
    "port_scan_fast.pcap": "PORT_SCAN",
    "port_scan_slow.pcap": "PORT_SCAN",
    "c2_beacon.pcap": "C2_BEACON",
    "dns_tunnel.pcap": "DNS_TUNNEL",
    "dga.pcap": "DGA",
    "encrypted_anomaly.pcap": "ENCRYPTED_ANOMALY",
    "large_upload.pcap": "EXFILTRATION",
}


def process_pcap(pcap_path: Path, label: str) -> list[dict[str, Any]]:
    """Process a single PCAP and return labeled feature rows."""
    from scapy.all import PcapReader
    from src.packets.parser import PacketParser

    flow_cfg = flow_settings()
    flow_manager = FlowManager(
        idle_timeout=float(flow_cfg.get("idle_timeout_seconds", 60.0)),
        max_duration=float(flow_cfg.get("max_duration_seconds", 3600.0)),
        window_sizes=window_sizes(),
        on_flow_closed=None,
    )
    parser = PacketParser(capture_file=pcap_path.name)

    reader = PcapReader(str(pcap_path))
    last_ts = 0.0
    try:
        while True:
            try:
                pkt = reader.read_packet()
            except EOFError:
                break
            if pkt is None:
                break
            event = parser.parse(pkt)
            if event is not None:
                last_ts = event.ts
                flow_manager.process_packet(event)
    finally:
        reader.close()

    closed = flow_manager.close_all()

    rows = []
    for flow in closed:
        features = extract_features(flow, flow_manager.window_manager, ts=last_ts)
        features["label"] = label
        features["source_pcap"] = pcap_path.name
        rows.append(features)

    return rows


def build_dataset(
    pcap_dirs: list[Path] | None = None,
    output_path: Path | None = None,
) -> pd.DataFrame:
    """Build a labeled dataset from all PCAPs in the raw_pcaps directory."""
    if pcap_dirs is None:
        pcap_dirs = [Path("data/raw_pcaps")]

    if output_path is None:
        output_path = Path("data/processed/flows.parquet")

    all_rows: list[dict[str, Any]] = []

    for pcap_dir in pcap_dirs:
        for category_dir in pcap_dir.iterdir():
            if not category_dir.is_dir():
                continue
            for pcap_file in category_dir.glob("*.pcap"):
                label = SCENARIO_LABELS.get(pcap_file.name, "UNKNOWN")
                if label == "UNKNOWN":
                    print(f"  WARNING: No label for {pcap_file.name}, skipping")
                    continue
                print(f"  Processing {pcap_file.name} -> {label}")
                rows = process_pcap(pcap_file, label)
                all_rows.extend(rows)

    if not all_rows:
        print("ERROR: No data generated")
        return pd.DataFrame()

    df = pd.DataFrame(all_rows)

    # Drop non-numeric columns for ML
    ml_cols = [c for c in df.columns if c not in ("flow_id", "src_ip", "dst_ip", "tls_sni", "visibility")]
    ml_df = df[ml_cols].copy()

    # Convert boolean/object columns to numeric
    for col in ml_df.columns:
        if ml_df[col].dtype == bool:
            ml_df[col] = ml_df[col].astype(int)
        elif ml_df[col].dtype == object:
            try:
                ml_df[col] = pd.to_numeric(ml_df[col])
            except (ValueError, TypeError):
                ml_df[col] = ml_df[col].astype("category").cat.codes

    # Handle infinities
    ml_df = ml_df.replace([float("inf"), float("-inf")], None)

    # Save
    output_path.parent.mkdir(parents=True, exist_ok=True)
    ml_df.to_parquet(output_path, index=False)
    print(f"\nDataset saved: {output_path}")
    print(f"  Rows: {len(ml_df)}")
    print(f"  Columns: {len(ml_df.columns)}")
    print(f"  Labels:\n{ml_df['label'].value_counts().to_string()}")

    # Also save full dataset with metadata
    full_path = output_path.parent / "flows_full.parquet"
    df.to_parquet(full_path, index=False)
    print(f"  Full dataset: {full_path}")

    return ml_df


if __name__ == "__main__":
    print("Building labeled dataset from PCAPs...")
    df = build_dataset()
    if df.empty:
        sys.exit(1)
    print("\nDone.")
