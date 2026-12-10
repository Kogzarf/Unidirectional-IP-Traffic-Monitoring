"""Tests for detectors and ML pipeline."""

from src.correlation.incident_engine import CorrelationEngine, DeduplicationManager
from src.detectors.base import AlertCandidate, Severity, ThreatClass
from src.detectors.c2 import C2BeaconDetector
from src.detectors.ddos import SYNFloodDetector
from src.detectors.dga import DGADetector
from src.detectors.dns_tunnel import DNSTunnelDetector
from src.detectors.encrypted import EncryptedAnomalyDetector
from src.detectors.exfiltration import ExfiltrationDetector
from src.detectors.scanning import PortScanDetector


class TestSYNFloodDetector:
    def test_no_alert_on_benign(self):
        det = SYNFloodDetector()
        features = {"syn_count": 1, "ack_count": 1, "w5_pps": 10, "w5_unique_sources": 1, "visibility": "BIDIRECTIONAL"}
        assert det.detect(features) == []

    def test_alert_on_flood(self):
        det = SYNFloodDetector()
        features = {
            "syn_count": 5000, "ack_count": 10, "w5_pps": 2000,
            "w5_unique_sources": 50, "visibility": "BIDIRECTIONAL",
            "flow_id": "F-001", "src_ip": "172.16.0.1", "dst_ip": "10.0.0.1",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.DDOS
        assert alerts[0].confidence > 0.5
        assert "syn_ack_ratio" in alerts[0].evidence

    def test_unidirectional_reduces_confidence(self):
        det = SYNFloodDetector()
        features_bidir = {
            "syn_count": 5000, "ack_count": 10, "w5_pps": 2000,
            "w5_unique_sources": 50, "visibility": "BIDIRECTIONAL",
        }
        features_uni = {
            "syn_count": 5000, "ack_count": 10, "w5_pps": 2000,
            "w5_unique_sources": 50, "visibility": "UNIDIRECTIONAL_S2D",
        }
        c_bidir = det.detect(features_bidir)[0].confidence
        c_uni = det.detect(features_uni)[0].confidence
        assert c_uni < c_bidir


class TestPortScanDetector:
    def test_no_alert_low_activity(self):
        det = PortScanDetector()
        features = {"w60_unique_ports": 2, "w60_unique_sources": 1, "w60_unique_destinations": 1,
                     "w60_packet_count": 5, "connection_attempts": 2, "rst_ratio": 0, "syn_only_ratio": 0}
        assert det.detect(features) == []

    def test_alert_on_scan(self):
        det = PortScanDetector()
        features = {
            "w60_unique_ports": 50, "w60_unique_sources": 1, "w60_unique_destinations": 1,
            "w60_packet_count": 200, "connection_attempts": 200, "rst_ratio": 0.9,
            "syn_only_ratio": 0.95, "flow_id": "F-001", "src_ip": "10.0.0.50", "dst_ip": "10.0.0.1",
            "visibility": "BIDIRECTIONAL",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.PORT_SCAN

    def test_no_alert_when_global_window_contains_normal_reply_ports(self):
        det = PortScanDetector()
        features = {
            # Global counts can be high during ordinary browsing because reply
            # packets target varied client ephemeral ports.
            "w60_unique_ports": 60, "w60_unique_destinations": 20,
            "w60_packet_count": 500,
            # The actual initiating source made only one web connection.
            "source_window_unique_ports": 1,
            "source_window_unique_destinations": 1,
            "source_window_syn_count": 1,
            "connection_attempts": 0, "rst_ratio": 1.0, "syn_only_ratio": 0.0,
        }
        assert det.detect(features) == []


class TestC2BeaconDetector:
    def test_no_alert_irregular(self):
        det = C2BeaconDetector()
        features = {"packet_count": 10, "iat_cv": 1.5, "periodicity_score": 0.2, "iat_mean": 5.0}
        assert det.detect(features) == []

    def test_alert_on_periodic(self):
        det = C2BeaconDetector()
        features = {
            "packet_count": 20, "iat_cv": 0.05, "periodicity_score": 0.95,
            "iat_mean": 30.0, "flow_id": "F-001", "src_ip": "192.168.1.100",
            "dst_ip": "203.0.113.50", "visibility": "BIDIRECTIONAL",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.C2_BEACON
        assert alerts[0].confidence > 0.5


class TestDNSTunnelDetector:
    def test_no_alert_few_queries(self):
        det = DNSTunnelDetector()
        features = {"dns_query_count": 2, "dns_long_queries": 0, "dns_long_query_ratio": 0, "w1_pps": 1}
        assert det.detect(features) == []

    def test_alert_on_tunnel(self):
        det = DNSTunnelDetector()
        features = {
            "dns_query_count": 50, "dns_long_queries": 30, "dns_long_query_ratio": 0.6,
            "w1_pps": 10, "flow_id": "F-001", "src_ip": "192.168.1.100", "dst_ip": "8.8.8.8",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.DNS_TUNNEL


class TestDGADetector:
    def test_no_alert_few_queries(self):
        det = DGADetector()
        features = {"dns_query_count": 5, "dns_response_count": 5, "dns_long_queries": 3}
        assert det.detect(features) == []

    def test_alert_on_dga(self):
        det = DGADetector()
        features = {
            "dns_query_count": 50, "dns_response_count": 5, "dns_long_queries": 40,
            "flow_id": "F-001", "src_ip": "192.168.1.100", "dst_ip": "8.8.8.8",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.DGA


class TestEncryptedAnomalyDetector:
    def test_no_alert_no_tls(self):
        det = EncryptedAnomalyDetector()
        features = {"tls_handshake_seen": False}
        assert det.detect(features) == []

    def test_alert_on_suspicious(self):
        det = EncryptedAnomalyDetector()
        features = {
            "tls_handshake_seen": True, "tls_version_is_weak": True,
            "tls_no_sni": True, "tls_sni_has_ip": False,
            "iat_cv": 0.05, "duration": 1.0,
            "flow_id": "F-001", "src_ip": "192.168.1.100", "dst_ip": "198.51.100.23",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.ENCRYPTED_ANOMALY
        assert alerts[0].payload_inspected is False

    def test_no_alert_for_legacy_tls_without_a_behavioural_signal(self):
        det = EncryptedAnomalyDetector()
        features = {
            "tls_handshake_seen": True, "tls_version_is_weak": True,
            "tls_no_sni": True, "tls_sni_has_ip": False,
            "iat_cv": 0.8, "duration": 0.5,
        }
        assert det.detect(features) == []


class TestExfiltrationDetector:
    def test_no_alert_no_bidirectional(self):
        det = ExfiltrationDetector()
        features = {"outbound_ratio": 10.0, "byte_count": 2000000, "visibility": "UNIDIRECTIONAL_S2D"}
        assert det.detect(features) == []

    def test_alert_on_exfil(self):
        det = ExfiltrationDetector()
        features = {
            "outbound_ratio": 10.0, "byte_count": 2000000, "s2d_byte_count": 1800000,
            "duration": 120, "visibility": "BIDIRECTIONAL",
            "flow_id": "F-001", "src_ip": "192.168.1.100", "dst_ip": "198.51.100.99",
        }
        alerts = det.detect(features)
        assert len(alerts) == 1
        assert alerts[0].threat_class == ThreatClass.EXFILTRATION


class TestDeduplication:
    def test_suppress_duplicate(self):
        dm = DeduplicationManager(cooldown_seconds=60)
        c1 = AlertCandidate(threat_class=ThreatClass.DDOS, confidence=0.9, severity=Severity.HIGH,
                            detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        c2 = AlertCandidate(threat_class=ThreatClass.DDOS, confidence=0.9, severity=Severity.HIGH,
                            detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        assert dm.should_suppress(c1) is False
        assert dm.should_suppress(c2) is True

    def test_different_threat_not_suppressed(self):
        dm = DeduplicationManager(cooldown_seconds=60)
        c1 = AlertCandidate(threat_class=ThreatClass.DDOS, confidence=0.9, severity=Severity.HIGH,
                            detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        c2 = AlertCandidate(threat_class=ThreatClass.PORT_SCAN, confidence=0.9, severity=Severity.HIGH,
                            detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        assert dm.should_suppress(c1) is False
        assert dm.should_suppress(c2) is False


class TestCorrelationEngine:
    def test_creates_incident(self):
        ce = CorrelationEngine()
        c = AlertCandidate(threat_class=ThreatClass.DDOS, confidence=0.9, severity=Severity.HIGH,
                           detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        result = ce.process_alert(c)
        assert result is not None
        assert "incident_id" in result

    def test_suppressed_alert_returns_none(self):
        ce = CorrelationEngine(cooldown_seconds=60)
        c1 = AlertCandidate(threat_class=ThreatClass.DDOS, confidence=0.9, severity=Severity.HIGH,
                            detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        c2 = AlertCandidate(threat_class=ThreatClass.DDOS, confidence=0.9, severity=Severity.HIGH,
                            detector="test", source_ip="10.0.0.1", destination_ip="10.0.0.2")
        ce.process_alert(c1)
        assert ce.process_alert(c2) is None
