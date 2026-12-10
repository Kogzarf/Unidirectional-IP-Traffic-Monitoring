"""Tests for ML training pipeline and feature extraction."""

from pathlib import Path

import pandas as pd
import pytest

from src.features.basic import extract_basic_features
from src.flows.flow import FlowState, FlowStats
from src.ml.train import load_dataset, train_model

IDENTIFIER_COLUMNS = {
    "flow_id",
    "src_ip",
    "dst_ip",
    "tls_sni",
    "source_pcap",
    "visibility",
    "_visibility_limited",
    "first_seen",
    "last_seen",
    "src_ip_int",
    "dst_ip_int",
    "original_src_ip",
    "original_src_port",
    "original_dst_ip",
    "original_dst_port",
    "scan_source_ip",
    "feature_schema_version",
}


def test_load_dataset():
    parquet = Path("data/processed/flows.parquet")
    if parquet.exists():
        X, y, feature_names = load_dataset(parquet)
        assert len(y) == 10_000
        assert len(feature_names) == 97
        assert X.shape[1] == len(feature_names)
        assert not IDENTIFIER_COLUMNS.intersection(feature_names)
    else:
        pytest.skip("Dataset not generated yet")


def test_synthetic_dataset_contract():
    parquet = Path("data/processed/flows.parquet")
    if not parquet.exists():
        pytest.skip("Dataset not generated yet")

    frame = pd.read_parquet(parquet)
    assert len(frame) == 10_000
    assert frame["label"].value_counts().to_dict() == {
        "BENIGN": 1_000,
        "DDOS": 1_000,
        "PORT_SCAN": 1_000,
        "C2_BEACON": 1_000,
        "DNS_TUNNEL": 1_000,
        "DGA": 1_000,
        "ENCRYPTED_ANOMALY": 1_000,
        "EXFILTRATION": 1_000,
        "HOST_DISCOVERY": 1_000,
        "LATERAL_MOVEMENT": 1_000,
    }
    identifier_columns = {
        "original_src_ip",
        "original_src_port",
        "original_dst_ip",
        "original_dst_port",
    }
    assert identifier_columns.issubset(frame.columns)
    assert frame.duplicated().sum() == 0


def test_train_model_runs(tmp_path):
    parquet = Path("data/processed/flows.parquet")
    if parquet.exists():
        result = train_model(parquet, output_dir=tmp_path)
        metrics = result["metrics"]
        assert 0.85 <= metrics["accuracy"] < 0.99
        assert 0.85 <= metrics["f1_macro"] < 0.99
        assert "classification_report" in metrics
        assert "confusion_matrix" in metrics
        assert metrics["split_strategy"] in {
            "capture_separated_stratified_group",
            "random_split_insufficient_capture_coverage",
        }
        card = result["model_card"]
        assert len(card["classes"]) == 10
        assert not IDENTIFIER_COLUMNS.intersection(card["features"])
    else:
        pytest.skip("Dataset not generated yet")


def test_flow_features_extractable():
    flow = FlowState(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=12345, dst_port=80, protocol="TCP")
    flow.stats = FlowStats()
    flow.stats.packet_count = 10
    flow.stats.byte_count = 5000
    flow.stats.first_seen = 0.0
    flow.stats.last_seen = 10.0
    flow.stats.d2s_packet_count = 5
    flow.stats.s2d_packet_count = 5
    flow.stats.d2s_byte_count = 2500
    flow.stats.s2d_byte_count = 2500
    flow.stats.protocol_stats = {"TCP": 10}
    flow.stats.src_ips = {"10.0.0.1"}
    flow.stats.dst_ips = {"10.0.0.2"}
    flow.stats.src_ports = {12345}
    flow.stats.dst_ports = {80}

    features = extract_basic_features(flow)
    assert features["packet_count"] == 10
    assert features["byte_count"] == 5000
    assert features["protocol"] == "TCP"
