"""Quick smoke test: replay each PCAP through the full pipeline and report detections."""
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.flows.flow_manager import FlowManager
from src.features.pipeline import extract_features
from src.detectors.ddos import SYNFloodDetector, UDPFloodDetector
from src.detectors.scanning import PortScanDetector
from src.detectors.c2 import C2BeaconDetector
from src.detectors.dns_tunnel import DNSTunnelDetector
from src.detectors.dga import DGADetector
from src.detectors.encrypted import EncryptedAnomalyDetector
from src.detectors.exfiltration import ExfiltrationDetector
from src.ingestion.replay import ReplayEngine
from src.packets.schema import CaptureDirection

PCAP_DIR = Path("data/raw_pcaps")

SCENARIOS = [
    ("benign/normal_web.pcap", "Benign Web", []),
    ("benign/normal_dns.pcap", "Benign DNS", []),
    ("benign/mixed_benign.pcap", "Benign Mixed", []),
    ("ddos/syn_flood.pcap", "SYN Flood", ["DDOS"]),
    ("ddos/udp_flood.pcap", "UDP Flood", ["DDOS"]),
    ("scanning/port_scan_fast.pcap", "Port Scan", ["PORT_SCAN"]),
    ("scanning/port_scan_slow.pcap", "Port Scan Slow", ["PORT_SCAN"]),
    ("c2/c2_beacon.pcap", "C2 Beacon", ["C2_BEACON"]),
    ("dns_tunneling/dns_tunnel.pcap", "DNS Tunnel", ["DNS_TUNNEL"]),
    ("dga/dga.pcap", "DGA", ["DGA", "DNS_TUNNEL"]),
    ("encrypted_anomaly/encrypted_anomaly.pcap", "Encrypted Anomaly", ["ENCRYPTED_ANOMALY"]),
    ("exfiltration/large_upload.pcap", "Exfiltration", ["EXFILTRATION"]),
]

DETECTORS = [
    SYNFloodDetector(), UDPFloodDetector(), PortScanDetector(),
    C2BeaconDetector(), DNSTunnelDetector(), DGADetector(),
    EncryptedAnomalyDetector(), ExfiltrationDetector(),
]


async def run_scenario(pcap_rel: str, name: str, expected_threats: list[str]):
    pcap_path = PCAP_DIR / pcap_rel
    if not pcap_path.exists():
        print(f"  SKIP (file missing): {pcap_path}")
        return 0, set()

    flow_manager = FlowManager(idle_timeout=60.0, max_duration=3600.0)
    closed_flows = []
    flow_manager.on_flow_closed = lambda f: closed_flows.append(f)

    # Replay all packets (no per-packet detection - just build flows)
    engine = ReplayEngine(pcap_path, speed=99999, direction=CaptureDirection.UNKNOWN)
    last_ts = 0.0
    async for event in engine.replay():
        last_ts = event.ts
        flow_manager.process_packet(event)

    flow_manager.close_all()

    # Run detectors only on closed flows
    total = 0
    threats = set()
    for flow in closed_flows:
        features = extract_features(flow, flow_manager.window_manager, ts=last_ts)
        for det in DETECTORS:
            for candidate in det.detect(features):
                threats.add(candidate.threat_class.value)
                total += 1

    return total, threats


async def main():
    print("=" * 70)
    print("SMOKE TEST: Full pipeline replay for each scenario")
    print("=" * 70)
    passed = 0
    failed = 0
    for pcap_rel, name, expected in SCENARIOS:
        total, threats = await run_scenario(pcap_rel, name, expected)
        expected_set = set(expected)
        ok = (expected_set == threats) or (not expected and total == 0)
        status = "PASS" if ok else "FAIL"
        if ok:
            passed += 1
        else:
            failed += 1
        print(f"  [{status}] {name:25s} alerts={total:4d}  threats={threats}  expected={expected_set}")

    print("=" * 70)
    print(f"Results: {passed} PASSED, {failed} FAILED out of {passed + failed}")
    print("=" * 70)
    return failed == 0


if __name__ == "__main__":
    success = asyncio.run(main())
    sys.exit(0 if success else 1)
