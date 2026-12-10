"""Unit tests for feature extraction — basic, timing, DNS, TLS, scan, pipeline."""

import pytest
from src.features.basic import extract_basic_features, _ip_to_int, _port_category
from src.features.timing import extract_timing_features, _compute_periodicity, compute_autocorrelation
from src.features.dns import extract_dns_features, analyze_domain, shannon_entropy, ngram_score
from src.features.tls import extract_tls_features
from src.features.scan import extract_scan_features, compute_scan_score
from src.features.windowed import extract_windowed_features, compute_rate_change
from src.features.pipeline import extract_features, get_feature_names, FEATURE_SCHEMA_VERSION
from src.flows.flow import FlowState, FlowStats, Visibility
from src.flows.window import WindowManager


def _make_flow(**kwargs) -> FlowState:
    """Helper to create a FlowState with custom values."""
    flow = FlowState(**{k: v for k, v in kwargs.items() if hasattr(FlowState, k)})
    return flow


class TestBasicFeatures:
    def test_basic_features_completeness(self):
        flow = FlowState()
        flow.stats.packet_count = 100
        flow.stats.byte_count = 50000
        flow.stats.first_seen = 1.0
        flow.stats.last_seen = 10.0
        flow.visibility = Visibility.BIDIRECTIONAL
        features = extract_basic_features(flow)
        assert "duration" in features
        assert "packet_count" in features
        assert "byte_count" in features
        assert "packets_per_second" in features
        assert "bytes_per_second" in features
        assert features["packet_count"] == 100
        assert features["visibility"] == "BIDIRECTIONAL"
        assert features["is_bidirectional"] is True

    def test_ip_to_int(self):
        assert _ip_to_int("10.0.0.1") == 0x0A000001
        assert _ip_to_int("255.255.255.255") == 0xFFFFFFFF
        assert _ip_to_int("0.0.0.0") == 0
        assert _ip_to_int("invalid") == 0

    def test_port_category(self):
        assert _port_category(80) == "web"
        assert _port_category(443) == "web"
        assert _port_category(22) == "ssh"
        assert _port_category(53) == "dns"
        assert _port_category(25) == "email"
        assert _port_category(3306) == "database"
        assert _port_category(100) == "well_known"
        assert _port_category(8000) == "registered"
        assert _port_category(50000) == "dynamic"

    def test_bidirectional_features(self):
        flow = FlowState()
        flow.visibility = Visibility.BIDIRECTIONAL
        flow.stats.s2d_byte_count = 1000
        flow.stats.d2s_byte_count = 500
        features = extract_basic_features(flow)
        assert features["outbound_ratio"] == 2.0

    def test_unidirectional_features(self):
        flow = FlowState()
        flow.visibility = Visibility.UNIDIRECTIONAL_S2D
        flow.stats.s2d_byte_count = 1000
        flow.stats.d2s_byte_count = 0
        features = extract_basic_features(flow)
        assert features["outbound_ratio"] == float("inf")


class TestTimingFeatures:
    def test_empty_iats(self):
        flow = FlowState()
        flow.stats.inter_arrivals = []
        features = extract_timing_features(flow)
        assert features["iat_count"] == 0
        assert features["iat_mean"] is None
        assert features["periodicity_score"] is None

    def test_periodic_iats(self):
        flow = FlowState()
        flow.stats.inter_arrivals = [30.0, 30.1, 29.9, 30.0, 30.2, 29.8]
        features = extract_timing_features(flow)
        assert features["iat_mean"] == pytest.approx(30.0, abs=0.1)
        assert features["iat_cv"] is not None
        assert features["iat_cv"] < 0.1  # Very low CV = very periodic
        assert features["periodicity_score"] is not None
        assert features["periodicity_score"] > 0.9

    def test_random_iats(self):
        flow = FlowState()
        flow.stats.inter_arrivals = [0.1, 5.0, 0.01, 10.0, 0.5]
        features = extract_timing_features(flow)
        assert features["iat_cv"] is not None
        assert features["iat_cv"] > 1.0  # High CV = non-periodic

    def test_single_iat(self):
        flow = FlowState()
        flow.stats.inter_arrivals = [1.0]
        features = extract_timing_features(flow)
        assert features["iat_count"] == 1
        assert features["iat_mean"] == 1.0
        assert features["iat_std"] == 0.0

    def test_compute_periodicity(self):
        # Perfectly periodic
        assert _compute_periodicity([10.0, 10.0, 10.0, 10.0]) == pytest.approx(1.0, abs=0.01)
        # Not periodic
        assert _compute_periodicity([1.0, 100.0, 0.1, 50.0]) < 0.3

    def test_autocorrelation(self):
        # Perfectly periodic signal
        signal = [1.0, 0.0, 1.0, 0.0, 1.0, 0.0]
        ac = compute_autocorrelation(signal, lag=2)
        assert ac is not None
        assert ac > 0.5  # Positive autocorrelation at lag 2 for alternating signal


class TestDNSFeatures:
    def test_analyze_domain(self):
        features = analyze_domain("www.example.com")
        assert features["domain_length"] == 15
        assert features["label_count"] == 3
        assert features["domain_entropy"] > 0
        assert features["digit_ratio"] == 0.0

    def test_analyze_empty_domain(self):
        features = analyze_domain("")
        assert features == {}

    def test_high_entropy_domain(self):
        # Random-looking string (DGA-like)
        features = analyze_domain("xk4j9m2v8p1q3r7")
        assert features["domain_entropy"] > 3.0
        assert features["digit_ratio"] > 0

    def test_shannon_entropy(self):
        assert shannon_entropy("") == 0.0
        assert shannon_entropy("aaaa") == 0.0
        assert shannon_entropy("abcd") == 2.0
        assert shannon_entropy("ab") < shannon_entropy("abcdef")

    def test_ngram_score(self):
        score1 = ngram_score("hello", n=2)
        score2 = ngram_score("xzqjv", n=2)
        # Common text should have lower (better) ngram score with known model
        # But without a model, both are just unique ratios
        assert 0 <= score1 <= 1
        assert 0 <= score2 <= 1

    def test_extract_dns_features(self):
        flow = FlowState()
        flow.dns_query_count = 10
        flow.dns_long_queries = 3
        features = extract_dns_features(flow)
        assert features["dns_long_query_ratio"] == 0.3


class TestTLSFeatures:
    def test_no_tls(self):
        flow = FlowState()
        features = extract_tls_features(flow)
        assert features["tls_handshake_seen"] is False
        assert features["tls_version"] is None

    def test_tls_weak_version(self):
        flow = FlowState()
        flow.tls_handshake_seen = True
        flow.tls_version = "TLSv1.0"
        features = extract_tls_features(flow)
        assert features["tls_version_is_weak"] is True
        assert features["tls_version_is_13"] is False

    def test_tls_13(self):
        flow = FlowState()
        flow.tls_handshake_seen = True
        flow.tls_version = "TLSv1.3"
        features = extract_tls_features(flow)
        assert features["tls_version_is_weak"] is False
        assert features["tls_version_is_13"] is True

    def test_tls_no_sni(self):
        flow = FlowState()
        flow.tls_handshake_seen = True
        flow.tls_sni = None
        features = extract_tls_features(flow)
        assert features["tls_no_sni"] is True

    def test_tls_ip_sni(self):
        flow = FlowState()
        flow.tls_handshake_seen = True
        flow.tls_sni = "185.10.10.20"
        features = extract_tls_features(flow)
        assert features["tls_sni_has_ip"] is True


class TestScanFeatures:
    def test_extract_scan_features(self):
        flow = FlowState()
        flow.syn_count = 50
        flow.ack_count = 2
        flow.rst_count = 40
        flow.stats.packet_count = 100
        features = extract_scan_features(flow)
        assert features["connection_attempts"] == 50
        assert features["rst_ratio"] == 0.4
        assert features["syn_only_ratio"] > 0.9

    def test_compute_scan_score(self):
        # Low activity
        score_low = compute_scan_score(unique_ports=2, unique_hosts=1, attempts=5, window_seconds=10)
        assert score_low < 0.3

        # High activity (scan-like)
        score_high = compute_scan_score(unique_ports=50, unique_hosts=20, attempts=200, window_seconds=10)
        assert score_high > 0.7

    def test_compute_scan_score_zero_division(self):
        score = compute_scan_score(unique_ports=0, unique_hosts=0, attempts=0, window_seconds=0)
        assert score == 0.0


class TestWindowedFeatures:
    def test_extract_windowed_features(self):
        wm = WindowManager(window_sizes=[1.0, 5.0])
        wm.add_packet(ts=1.0, src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80, length=64)
        features = extract_windowed_features(wm, ts=1.5, window_sizes=[1.0, 5.0])
        assert "w1_packet_count" in features
        assert "w5_packet_count" in features
        assert features["w1_packet_count"] >= 1

    def test_compute_rate_change(self):
        assert compute_rate_change(100, 50) == 2.0
        assert compute_rate_change(50, 100) == 0.5
        assert compute_rate_change(100, 0) == float("inf")
        assert compute_rate_change(0, 0) == 0.0


class TestPipeline:
    def test_extract_features_completeness(self):
        flow = FlowState()
        flow.stats.packet_count = 10
        flow.stats.byte_count = 1000
        flow.stats.first_seen = 1.0
        flow.stats.last_seen = 5.0
        flow.visibility = Visibility.BIDIRECTIONAL
        flow.syn_count = 5
        flow.ack_count = 3

        features = extract_features(flow)
        assert features["feature_schema_version"] == FEATURE_SCHEMA_VERSION
        assert features["flow_id"] == flow.flow_id
        assert "duration" in features
        assert "iat_mean" in features
        assert "dns_query_count" in features
        assert "tls_handshake_seen" in features

    def test_feature_names_count(self):
        names = get_feature_names()
        assert len(names) > 50  # We have many features
        assert "duration" in names
        assert "iat_cv" in names
        assert "w5_pps" in names

    def test_visibility_limited_features(self):
        flow = FlowState()
        flow.visibility = Visibility.UNIDIRECTIONAL_S2D
        features = extract_features(flow)
        assert features["_visibility_limited"] is True
        assert features["syn_ack_ratio"] is None
        assert features["outbound_ratio"] is None

    def test_bidirectional_features_available(self):
        flow = FlowState()
        flow.visibility = Visibility.BIDIRECTIONAL
        flow.stats.s2d_byte_count = 100
        flow.stats.d2s_byte_count = 50
        flow.syn_count = 5
        flow.ack_count = 3
        features = extract_features(flow)
        assert features["_visibility_limited"] is False
        assert features["syn_ack_ratio"] is not None
        assert features["outbound_ratio"] is not None
