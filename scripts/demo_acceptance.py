#!/usr/bin/env python
"""UniShield Demo Acceptance Test — one-command validation.

Run: python scripts/demo_acceptance.py

Validates the entire detection pipeline:
1. All 17 bundled PCAP scenarios exist
2. Each scenario produces the expected threat classes
3. Benign traffic produces zero false positives
4. The full unit + integration test suite passes
5. Prints a summary table with PASS/FAIL per scenario

Exit code: 0 = all pass, 1 = any failure.
"""
from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.ingestion.replay import ReplayEngine
from src.pipeline import DetectionPipeline

PCAP_DIR = Path("data/raw_pcaps")

SCENARIOS = [
    ("benign/normal_web.pcap", "Benign Web Traffic", set()),
    ("benign/normal_dns.pcap", "Benign DNS Traffic", set()),
    ("benign/mixed_benign.pcap", "Benign Mixed Traffic", set()),
    ("ddos/syn_flood.pcap", "SYN Flood (DDoS)", {"DDOS"}),
    ("ddos/udp_flood.pcap", "UDP Flood (DDoS)", {"DDOS"}),
    ("scanning/port_scan_fast.pcap", "Fast Port Scan", {"PORT_SCAN"}),
    ("scanning/port_scan_slow.pcap", "Slow Port Scan", {"PORT_SCAN"}),
    ("c2/c2_beacon.pcap", "C2 Beaconing", {"C2_BEACON"}),
    ("dns_tunneling/dns_tunnel.pcap", "DNS Tunnelling", {"DNS_TUNNEL"}),
    ("dga/dga.pcap", "DGA Domains", {"DGA", "DNS_TUNNEL"}),
    ("encrypted_anomaly/encrypted_anomaly.pcap", "Encrypted Anomaly", {"ENCRYPTED_ANOMALY"}),
    ("exfiltration/large_upload.pcap", "Data Exfiltration", {"EXFILTRATION"}),
    ("host_discovery/arp_sweep.pcap", "Host Discovery (ARP Sweep)", {"HOST_DISCOVERY"}),
    ("host_discovery/icmp_sweep.pcap", "Host Discovery (ICMP Sweep)", {"HOST_DISCOVERY"}),
    ("arp_spoofing/arp_poisoning.pcap", "ARP Poisoning", {"ARP_SPOOFING"}),
    ("ip_spoofing/source_mac_conflict.pcap", "IP Spoofing (MAC Conflict)", {"IP_SPOOFING"}),
    ("lateral_movement/smb_lateral.pcap", "Lateral Movement (SMB)", {"LATERAL_MOVEMENT"}),
]


def replay_and_detect(pcap_path: Path) -> dict[str, int]:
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


def run_pytest() -> tuple[bool, str]:
    """Run the full test suite and return (success, output)."""
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/", "-v", "--tb=short", "-q"],
        capture_output=True, text=True, timeout=600,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
    output = result.stdout + result.stderr
    return result.returncode == 0, output


def main() -> int:
    print("=" * 72)
    print("  UniShield — Demo Acceptance Test")
    print("  SIH26145 Passive AI Cyber Threat Detection System")
    print("=" * 72)
    print()

    # ── Step 1: Check PCAPs exist ──
    print("[1/3] Checking PCAP files...")
    pcaps_ok = True
    for pcap_rel, name, _ in SCENARIOS:
        path = PCAP_DIR / pcap_rel
        exists = path.exists()
        size = path.stat().st_size if exists else 0
        status = f"OK ({size:,} bytes)" if exists else "MISSING"
        if not exists:
            pcaps_ok = False
        print(f"  {name:30s} {status}")
    if not pcaps_ok:
        print("\n  FAIL: Missing PCAP files. Run: python scripts/generate_pcaps.py")
        return 1
    print("  All PCAP files present.\n")

    # ── Step 2: Run detection pipeline ──
    print("[2/3] Running detection pipeline...")
    results = []
    all_pass = True
    for pcap_rel, name, expected in SCENARIOS:
        path = PCAP_DIR / pcap_rel
        t0 = time.time()
        threats = replay_and_detect(path)
        elapsed = time.time() - t0
        detected = set(threats.keys())
        ok = detected == expected
        if not ok:
            all_pass = False
        alert_total = sum(threats.values())
        results.append((name, expected, detected, alert_total, elapsed, ok))

    # Print results table
    print(f"  {'Scenario':30s} {'Expected':25s} {'Detected':25s} {'Alerts':>7s} {'Time':>7s} {'Result':>6s}")
    print("  " + "-" * 105)
    for name, expected, detected, alert_total, elapsed, ok in results:
        exp_str = ", ".join(sorted(expected)) if expected else "(none)"
        det_str = ", ".join(sorted(detected)) if detected else "(none)"
        status = "PASS" if ok else "FAIL"
        print(f"  {name:30s} {exp_str:25s} {det_str:25s} {alert_total:7d} {elapsed:6.2f}s {status:>6s}")
    print()

    # ── Step 3: Run test suite ──
    print("[3/3] Running test suite...")
    t0 = time.time()
    tests_ok, test_output = run_pytest()
    test_elapsed = time.time() - t0
    if tests_ok:
        # Extract pass count from output
        for line in test_output.split("\n"):
            if "passed" in line:
                print(f"  Tests: {line.strip()} ({test_elapsed:.1f}s)")
                break
        else:
            print(f"  Tests: ALL PASSED ({test_elapsed:.1f}s)")
    else:
        print(f"  Tests: FAILED ({test_elapsed:.1f}s)")
        print(test_output[-500:])
        all_pass = False
    print()

    # ── Summary ──
    print("=" * 72)
    if all_pass:
        print("  RESULT: ALL CHECKS PASSED — System is demo-ready!")
    else:
        print("  RESULT: SOME CHECKS FAILED — Review above output")
    print("=" * 72)
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
