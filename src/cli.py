"""UniShield CLI — entry point for PCAP replay and pipeline commands."""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
import time
from pathlib import Path

from src.alerts.schema import AlertEvent
from src.ingestion.live import LiveCaptureEngine
from src.ingestion.replay import ReplayEngine
from src.pipeline import DetectionPipeline


def _setup_logging(level: str = "INFO") -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )


def cmd_replay(args: argparse.Namespace) -> None:
    """Run PCAP replay and print statistics."""
    pcap = Path(args.pcap)
    if not pcap.exists():
        print(f"Error: PCAP not found: {pcap}", file=sys.stderr)
        sys.exit(1)

    engine = ReplayEngine(pcap, speed=args.speed)

    def on_alert(alert: AlertEvent) -> None:
        print(
            f"[ALERT] {alert.threat_class:18s} {alert.severity:8s} "
            f"conf={alert.confidence:.2f} {alert.source_ip} -> {alert.destination_ip} "
            f"({alert.detector})"
        )

    pipeline = DetectionPipeline(on_alert=on_alert)

    async def _run() -> None:
        count = 0
        async for event in engine.replay():
            count += 1
            if args.verbose and count <= 10:
                print(
                    f"  [{event.ts:.6f}] {event.src_ip}:{event.src_port} -> "
                    f"{event.dst_ip}:{event.dst_port} "
                    f"{event.protocol.value} len={event.length}"
                )
            pipeline.process_event(event)
        pipeline.finalize()
        print()
        print(engine.stats.summary())
        summary = pipeline.traffic_summary()
        print(f"Flows: {summary['total_flows']}  Alerts: {pipeline.stats.alerts}")

    asyncio.run(_run())


def cmd_live(args: argparse.Namespace) -> None:
    """Capture live traffic (Wireshark/Npcap) and print detections."""
    if not args.interface and not args.pcap_file:
        print("Error: provide --interface or --pcap-file", file=sys.stderr)
        sys.exit(1)

    def on_alert(alert: AlertEvent) -> None:
        print(
            f"[ALERT] {alert.threat_class:18s} {alert.severity:8s} "
            f"conf={alert.confidence:.2f} {alert.source_ip} -> {alert.destination_ip} "
            f"({alert.detector})"
        )

    pipeline = DetectionPipeline(on_alert=on_alert)
    engine = LiveCaptureEngine(
        interface=args.interface,
        bpf_filter=args.filter,
        pcap_file=args.pcap_file,
    )

    async def _run() -> None:
        engine.start()
        ticker = asyncio.create_task(_live_status(pipeline, engine))
        try:
            async for event in engine.events():
                pipeline.process_event(event)
        finally:
            ticker.cancel()
            engine.stop()
            pipeline.finalize()
            summary = pipeline.traffic_summary()
            print("\n--- Live capture summary ---")
            print(f"Mode:      {engine.stats.mode}")
            print(f"Packets:   {summary['total_packets']}")
            print(f"Flows:     {summary['total_flows']}")
            print(f"Alerts:    {pipeline.stats.alerts}")
            if engine.stats.error:
                print(f"Error:     {engine.stats.error}")

    try:
        asyncio.run(_run())
    except KeyboardInterrupt:
        print("\nStopped.")


async def _live_status(pipeline: DetectionPipeline, engine: LiveCaptureEngine) -> None:
    try:
        while True:
            await asyncio.sleep(1.0)
            pipeline.tick(time.time())
            summary = pipeline.traffic_summary()
            print(
                f"[live] mode={engine.stats.mode} packets={summary['total_packets']} "
                f"flows={summary['total_flows']} active={summary['active_flows']} "
                f"alerts={pipeline.stats.alerts}",
                flush=True,
            )
    except asyncio.CancelledError:
        raise


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="unishield",
        description="UniShield — Passive AI Threat Detection for Unidirectional Network Feeds",
    )
    subparsers = parser.add_subparsers(dest="command")

    # replay command
    replay_parser = subparsers.add_parser("replay", help="Replay a PCAP file")
    replay_parser.add_argument("--pcap", required=True, help="Path to PCAP file")
    replay_parser.add_argument(
        "--speed", type=float, default=1.0, help="Replay speed multiplier (default: 1.0)"
    )
    replay_parser.add_argument(
        "--verbose", "-v", action="store_true", help="Print first 10 packets"
    )
    replay_parser.add_argument(
        "--log-level", default="INFO", help="Logging level (default: INFO)"
    )

    # live command
    live_parser = subparsers.add_parser(
        "live", help="Capture live traffic (Wireshark/Npcap) and detect threats"
    )
    live_parser.add_argument(
        "--interface", "-i", help="Capture interface name or Wireshark device id"
    )
    live_parser.add_argument(
        "--pcap-file", help="Tail a pcap file that Wireshark/dumpcap is writing"
    )
    live_parser.add_argument(
        "--filter", "-f", default="", help="Optional BPF capture filter (e.g. 'tcp or udp')"
    )
    live_parser.add_argument(
        "--log-level", default="WARNING", help="Logging level (default: WARNING)"
    )

    args = parser.parse_args()

    if args.command == "replay":
        _setup_logging(args.log_level)
        cmd_replay(args)
    elif args.command == "live":
        _setup_logging(args.log_level)
        cmd_live(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
