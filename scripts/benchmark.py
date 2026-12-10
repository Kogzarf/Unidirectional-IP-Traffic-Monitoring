"""Benchmark script — §10 of blueprint.

Measures throughput (PCAP → alerts), latency per pipeline stage, and memory usage.
"""

import time
import tracemalloc
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.packets.parser import PacketParser
from src.ingestion.replay import ReplayEngine
from src.flows.flow_manager import FlowManager
from src.features.pipeline import extract_features
from src.detectors.ddos import SYNFloodDetector, UDPFloodDetector
from src.detectors.scanning import PortScanDetector
from src.detectors.c2 import C2BeaconDetector
from src.detectors.dns_tunnel import DNSTunnelDetector
from src.detectors.dga import DGADetector
from src.detectors.encrypted import EncryptedAnomalyDetector
from src.detectors.exfiltration import ExfiltrationDetector
from src.packets.schema import CaptureDirection

logger = logging.getLogger(__name__)

PCAP_DIR = Path("data/raw_pcaps")


def benchmark_pcap(pcap_path: Path, speed: float = 100.0) -> dict:
    """Benchmark a single PCAP through the full pipeline."""
    tracemalloc.start()

    t_start = time.perf_counter()

    # Stage 1: Parse
    t_parse_start = time.perf_counter()
    flow_manager = FlowManager(idle_timeout=60.0, max_duration=3600.0)
    detectors = [
        SYNFloodDetector(), UDPFloodDetector(), PortScanDetector(),
        C2BeaconDetector(), DNSTunnelDetector(), DGADetector(),
        EncryptedAnomalyDetector(), ExfiltrationDetector(),
    ]

    packet_count = 0
    last_ts = 0.0
    closed_flows = []

    def on_flow_closed(flow):
        closed_flows.append(flow)

    flow_manager.on_flow_closed = on_flow_closed

    async def run():
        nonlocal packet_count, last_ts
        engine = ReplayEngine(pcap_path, speed=speed, direction=CaptureDirection.UNKNOWN)
        async for event in engine.replay():
            packet_count += 1
            last_ts = event.ts
            flow_manager.process_packet(event)
        flow_manager.close_all()
        return engine.stats

    import asyncio
    stats = asyncio.run(run())
    t_parse_end = time.perf_counter()

    # Stage 2: Feature extraction + detection
    t_detect_start = time.perf_counter()
    alert_count = 0
    active_flows = flow_manager.get_active_flows()
    all_flows = list(active_flows) + closed_flows

    for flow in all_flows:
        features = extract_features(flow, flow_manager.window_manager, ts=last_ts)
        for det in detectors:
            for candidate in det.detect(features):
                alert_count += 1
    t_detect_end = time.perf_counter()

    t_end = time.perf_counter()

    current, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    total_time = t_end - t_start
    parse_time = t_parse_end - t_parse_start
    detect_time = t_detect_end - t_detect_start

    return {
        "pcap": pcap_path.name,
        "packet_count": packet_count,
        "flow_count": len(all_flows),
        "alert_count": alert_count,
        "total_time_s": round(total_time, 3),
        "parse_time_s": round(parse_time, 3),
        "detect_time_s": round(detect_time, 3),
        "throughput_pps": round(packet_count / total_time, 1) if total_time > 0 else 0,
        "memory_peak_mb": round(peak / 1024 / 1024, 2),
    }


def run_benchmarks():
    """Run benchmarks across all PCAP files."""
    pcaps = list(PCAP_DIR.rglob("*.pcap"))
    if not pcaps:
        print("No PCAP files found.")
        return

    results = []
    for pcap in sorted(pcaps):
        print(f"Benchmarking {pcap.name}...")
        try:
            r = benchmark_pcap(pcap, speed=100.0)
            results.append(r)
            print(f"  Packets: {r['packet_count']}, Flows: {r['flow_count']}, "
                  f"Alerts: {r['alert_count']}, Time: {r['total_time_s']}s, "
                  f"Throughput: {r['throughput_pps']} pps, "
                  f"Memory: {r['memory_peak_mb']} MB")
        except Exception as e:
            print(f"  ERROR: {e}")

    # Summary
    if results:
        total_pkts = sum(r["packet_count"] for r in results)
        total_time = sum(r["total_time_s"] for r in results)
        total_alerts = sum(r["alert_count"] for r in results)
        max_mem = max(r["memory_peak_mb"] for r in results)
        avg_throughput = total_pkts / total_time if total_time > 0 else 0

        print("\n" + "=" * 60)
        print("BENCHMARK SUMMARY")
        print("=" * 60)
        print(f"Total PCAPs tested:  {len(results)}")
        print(f"Total packets:       {total_pkts}")
        print(f"Total flows:         {sum(r['flow_count'] for r in results)}")
        print(f"Total alerts:        {total_alerts}")
        print(f"Total time:          {total_time:.3f}s")
        print(f"Avg throughput:      {avg_throughput:.0f} packets/sec")
        print(f"Peak memory:         {max_mem:.2f} MB")


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING)
    run_benchmarks()
