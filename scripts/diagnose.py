"""Diagnostic: replay specific PCAPs and dump key features for debugging."""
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


async def diagnose(pcap_rel: str, name: str):
    pcap_path = PCAP_DIR / pcap_rel
    if not pcap_path.exists():
        print(f"  SKIP: {pcap_path}")
        return

    flow_manager = FlowManager(idle_timeout=60.0, max_duration=3600.0)
    closed_flows = []
    flow_manager.on_flow_closed = lambda f: closed_flows.append(f)

    engine = ReplayEngine(pcap_path, speed=99999, direction=CaptureDirection.UNKNOWN)
    last_ts = 0.0
    async for event in engine.replay():
        last_ts = event.ts
        flow_manager.process_packet(event)

    flow_manager.close_all()

    print(f"\n{'='*60}")
    print(f"  {name}: {flow_manager.total_packets} packets, {flow_manager.total_flows_closed} flows closed")
    print(f"  Active flows remaining: {flow_manager.active_flow_count}")
    print(f"  Closed flows: {len(closed_flows)}")

    for i, flow in enumerate(closed_flows):
        features = extract_features(flow, flow_manager.window_manager, ts=last_ts)
        # Print key features per flow
        print(f"\n  Flow {i}: {flow.flow_id} ({flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} {flow.protocol})")
        print(f"    visibility={flow.visibility} packets={flow.stats.packet_count} bytes={flow.stats.byte_count}")
        print(f"    syn={flow.syn_count} ack={flow.ack_count} rst={flow.rst_count}")
        print(f"    dns_q={flow.dns_query_count} dns_r={flow.dns_response_count} dns_long={flow.dns_long_queries}")
        print(f"    tls_seen={flow.tls_handshake_seen} tls_ver={flow.tls_version} tls_sni={flow.tls_sni}")
        print(f"    duration={features.get('duration'):.3f} iat_cv={features.get('iat_cv')} periodicity={features.get('periodicity_score')}")
        print(f"    outbound_ratio={features.get('outbound_ratio')} byte_count={features.get('byte_count')}")
        print(f"    syn_only_ratio={features.get('syn_only_ratio')} connection_attempts={features.get('connection_attempts')} rst_ratio={features.get('rst_ratio')}")
        print(f"    w60_ports={features.get('w60_unique_ports')} w60_sources={features.get('w60_unique_sources')} w60_destinations={features.get('w60_unique_destinations')} w60_pkts={features.get('w60_packet_count')}")

        # Run all detectors
        detectors = [
            SYNFloodDetector(), UDPFloodDetector(), PortScanDetector(),
            C2BeaconDetector(), DNSTunnelDetector(), DGADetector(),
            EncryptedAnomalyDetector(), ExfiltrationDetector(),
        ]
        for det in detectors:
            alerts = det.detect(features)
            if alerts:
                for a in alerts:
                    print(f"    ALERT: {a.threat_class.value} by {a.detector} conf={a.confidence} evidence={a.evidence}")

        if len(closed_flows) > 20:
            print(f"  ... (showing first 20 of {len(closed_flows)} flows)")
            break


async def main():
    scenarios = [
        ("benign/normal_web.pcap", "Benign Web"),
        ("c2/c2_beacon.pcap", "C2 Beacon"),
        ("dga/dga.pcap", "DGA"),
        ("encrypted_anomaly/encrypted_anomaly.pcap", "Encrypted Anomaly"),
        ("exfiltration/large_upload.pcap", "Exfiltration"),
        ("dns_tunneling/dns_tunnel.pcap", "DNS Tunnel"),
        ("ddos/syn_flood.pcap", "SYN Flood"),
        ("scanning/port_scan_fast.pcap", "Port Scan"),
    ]
    for pcap_rel, name in scenarios:
        await diagnose(pcap_rel, name)


if __name__ == "__main__":
    asyncio.run(main())
