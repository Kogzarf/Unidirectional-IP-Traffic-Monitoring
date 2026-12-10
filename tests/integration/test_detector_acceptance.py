"""Detector acceptance tests — validate each PCAP produces correct detection.

Each test replays a PCAP through the full pipeline (parser → flow manager →
feature extraction → detectors) and asserts the expected threat class is detected.
"""
import asyncio
from pathlib import Path

from src.ingestion.replay import ReplayEngine
from src.pipeline import DetectionPipeline

PCAP_DIR = Path("data/raw_pcaps")


def _replay_and_detect(pcap_path: Path) -> dict[str, int]:
    """Replay a PCAP through the production pipeline and count threat classes."""

    async def _run():
        pipeline = DetectionPipeline()
        engine = ReplayEngine(pcap_path, speed=99999)
        async for event in engine.replay():
            pipeline.process_event(event)
        pipeline.finalize()

        threat_counts: dict[str, int] = {}
        for alert in pipeline.alert_manager.get_alerts(100_000):
            threat_counts[alert.threat_class] = threat_counts.get(alert.threat_class, 0) + 1
        return threat_counts

    return asyncio.run(_run())


class TestBenignNoAlerts:
    """Benign traffic must produce zero alerts."""

    def test_normal_web(self):
        threats = _replay_and_detect(PCAP_DIR / "benign" / "normal_web.pcap")
        assert threats == {}, f"Benign web produced alerts: {threats}"

    def test_normal_dns(self):
        threats = _replay_and_detect(PCAP_DIR / "benign" / "normal_dns.pcap")
        assert threats == {}, f"Benign DNS produced alerts: {threats}"

    def test_mixed_benign(self):
        threats = _replay_and_detect(PCAP_DIR / "benign" / "mixed_benign.pcap")
        assert threats == {}, f"Benign mixed produced alerts: {threats}"


class TestSYNFlood:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "ddos" / "syn_flood.pcap")
        assert "DDOS" in threats, f"SYN flood not detected: {threats}"
        assert threats["DDOS"] > 10, f"Too few SYN flood alerts: {threats['DDOS']}"


class TestUDPFlood:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "ddos" / "udp_flood.pcap")
        assert "DDOS" in threats, f"UDP flood not detected: {threats}"
        assert threats["DDOS"] > 10, f"Too few UDP flood alerts: {threats['DDOS']}"


class TestPortScan:
    def test_fast_scan_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "scanning" / "port_scan_fast.pcap")
        assert "PORT_SCAN" in threats, f"Fast port scan not detected: {threats}"
        assert threats["PORT_SCAN"] >= 1, f"Too few port scan alerts: {threats['PORT_SCAN']}"

    def test_slow_scan_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "scanning" / "port_scan_slow.pcap")
        assert "PORT_SCAN" in threats, f"Slow port scan not detected: {threats}"


class TestC2Beacon:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "c2" / "c2_beacon.pcap")
        assert "C2_BEACON" in threats, f"C2 beacon not detected: {threats}"


class TestDNSTunnel:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "dns_tunneling" / "dns_tunnel.pcap")
        assert "DNS_TUNNEL" in threats, f"DNS tunnel not detected: {threats}"


class TestDGA:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "dga" / "dga.pcap")
        assert "DGA" in threats, f"DGA not detected: {threats}"
        # DGA domains are long → DNS tunnel detector also fires (realistic)
        assert "DNS_TUNNEL" in threats, "DNS tunnel also fired on DGA (expected)"


class TestEncryptedAnomaly:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "encrypted_anomaly" / "encrypted_anomaly.pcap")
        assert "ENCRYPTED_ANOMALY" in threats, f"Encrypted anomaly not detected: {threats}"


class TestExfiltration:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "exfiltration" / "large_upload.pcap")
        assert "EXFILTRATION" in threats, f"Exfiltration not detected: {threats}"
        # No port scan false positive from normal baseline traffic
        assert "PORT_SCAN" not in threats, f"Port scan false positive on exfil: {threats}"


class TestHostDiscovery:
    def test_arp_sweep_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "host_discovery" / "arp_sweep.pcap")
        assert threats.get("HOST_DISCOVERY", 0) >= 1, f"ARP sweep not detected: {threats}"
        assert "ARP_SPOOFING" not in threats, f"ARP sweep false positive: {threats}"

    def test_icmp_sweep_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "host_discovery" / "icmp_sweep.pcap")
        assert threats.get("HOST_DISCOVERY", 0) >= 1, f"ICMP sweep not detected: {threats}"
        assert "PORT_SCAN" not in threats, f"ICMP sweep false positive: {threats}"


class TestARPSpoofing:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "arp_spoofing" / "arp_poisoning.pcap")
        assert threats.get("ARP_SPOOFING", 0) >= 1, f"ARP poisoning not detected: {threats}"
        assert "HOST_DISCOVERY" not in threats, f"ARP poisoning false positive: {threats}"


class TestIPSpoofing:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "ip_spoofing" / "source_mac_conflict.pcap")
        assert threats.get("IP_SPOOFING", 0) >= 1, f"IP spoofing not detected: {threats}"


class TestLateralMovement:
    def test_detected(self):
        threats = _replay_and_detect(PCAP_DIR / "lateral_movement" / "smb_lateral.pcap")
        assert threats.get("LATERAL_MOVEMENT", 0) >= 1, f"Lateral movement not detected: {threats}"
        assert "PORT_SCAN" not in threats, f"Lateral movement false positive: {threats}"
