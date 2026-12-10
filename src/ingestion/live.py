"""Real-time passive capture — the Wireshark bridge.

Three capture modes, selected automatically:

1. **Wireshark engine (recommended on Windows).** If Wireshark's
   ``dumpcap``/``tshark`` is installed (it ships with Npcap), UniShield
   starts it writing a temporary ``.pcap`` and tails that file. This is
   the same capture engine Wireshark itself uses.
2. **Follow an existing pcap file.** Point UniShield at a capture file
   that Wireshark (or ``dumpcap``) is actively writing.
3. **Scapy/Npcap direct sniff.** Fallback when only Npcap is installed.

All modes are passive and read-only. Nothing is transmitted.
"""

from __future__ import annotations

import asyncio
import logging
import os
import queue
import shutil
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import AsyncIterator, Optional

from src.packets.parser import PacketParser
from src.packets.schema import ARPFrame, CaptureDirection, PacketEvent

logger = logging.getLogger(__name__)

PCAP_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
PCAP_MAGIC_LE_NS = b"\x4d\x3c\xb2\xa1"
PCAP_MAGIC_BE_NS = b"\xa1\xb2\x3c\x4d"
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"

# Common libpcap link types emitted by dumpcap/Npcap. Ethernet is the default
# on Windows, while RAW is commonly used by loopback or exported captures.
DLT_EN10MB = 1
DLT_RAW = {12, 101}

WIRESHARK_PATHS = [
    Path(r"C:\Program Files\Wireshark"),
    Path(r"C:\Program Files (x86)\Wireshark"),
]

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_SKIP_IFACE_MARKERS = (
    "wfp",
    "qos packet scheduler",
    "lightweight filter",
    "native wifi filter",
    "virtual wifi filter",
    "virtualbox ndis",
    "kernel debugger",
    "pseudo-interface",
    "teredo",
    "ip-https",
    "6to4",
    "isatap",
)


def find_wireshark_tool() -> Optional[Path]:
    """Locate dumpcap.exe (preferred) or tshark.exe."""
    env_path = os.getenv("UNISHIELD_DUMPCAP")
    if env_path and Path(env_path).exists():
        return Path(env_path)

    for name in ("dumpcap", "tshark"):
        found = shutil.which(name)
        if found:
            return Path(found)

    for base in WIRESHARK_PATHS:
        for name in ("dumpcap.exe", "tshark.exe"):
            candidate = base / name
            if candidate.exists():
                return candidate
    return None


def _build_wireshark_command(
    tool: Path,
    interface: str,
    pcap_path: Path,
    bpf_filter: str = "",
) -> list[str]:
    """Build a passive capture command that writes classic pcap format."""
    command = [str(tool), "-i", str(interface), "-w", str(pcap_path), "-q"]
    if bpf_filter:
        command.extend(["-f", bpf_filter])
    name = tool.name.lower()
    if name.startswith("tshark"):
        command.extend(["-F", "pcap"])
    elif name.startswith("dumpcap"):
        command.append("-P")
    return command


def _parse_dumpcap_devices(output: str) -> list[dict]:
    interfaces = []
    for line in output.splitlines():
        line = line.strip()
        if not line or "." not in line:
            continue
        number, _, description = line.partition(".")
        if not number.strip().isdigit():
            continue
        description = description.strip()
        name = description
        device = description
        if description.endswith(")") and " (" in description:
            device, _, label = description.rpartition(" (")
            name = label[:-1] or device
        interfaces.append(
            {
                "id": number.strip(),
                "name": name,
                "device": device,
                "description": description,
            }
        )
    return interfaces


def list_capture_interfaces() -> dict:
    """List capture interfaces, preferring Wireshark's own device list."""
    tool = find_wireshark_tool()
    if tool is not None:
        try:
            result = subprocess.run(
                [str(tool), "-D"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=_NO_WINDOW,
            )
            interfaces = _parse_dumpcap_devices(result.stdout)
            if interfaces:
                return {
                    "wireshark_available": True,
                    "tool": str(tool),
                    "tool_name": tool.name,
                    "interfaces": interfaces,
                }
        except Exception:
            logger.exception("Failed to list interfaces through Wireshark")

    try:
        from scapy.all import conf

        interfaces = []
        seen: set[str] = set()
        for iface in conf.ifaces.values():
            name = getattr(iface, "name", str(iface))
            lowered = name.lower()
            if any(marker in lowered for marker in _SKIP_IFACE_MARKERS):
                continue
            if name in seen:
                continue
            seen.add(name)
            ips = getattr(iface, "ips", {}) or {}
            ipv4 = list(ips.get(4, [])) if hasattr(ips, "get") else []
            interfaces.append(
                {
                    "id": name,
                    "name": name,
                    "device": getattr(iface, "network_name", str(iface)),
                    "description": getattr(iface, "description", "") or "",
                    "ips": ipv4,
                }
            )
        return {
            "wireshark_available": False,
            "tool": None,
            "tool_name": None,
            "interfaces": interfaces,
        }
    except Exception as exc:
        return {
            "wireshark_available": False,
            "tool": None,
            "tool_name": None,
            "interfaces": [],
            "error": str(exc),
        }


@dataclass
class LiveCaptureStats:
    mode: str = "idle"
    interface: Optional[str] = None
    pcap_file: Optional[str] = None
    tool: Optional[str] = None
    status: str = "STOPPED"
    error: Optional[str] = None
    packets_read: int = 0
    packets_parsed: int = 0
    packets_dropped: int = 0
    arp_frames: int = 0
    queue_dropped: int = 0
    queue_capacity: int = 0
    bytes_read: int = 0
    start_time: float = 0.0
    last_packet_time: float = 0.0
    protocols: dict[str, int] = field(default_factory=dict)
    engine_log: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        elapsed = (
            max(0.0, time.time() - self.start_time) if self.start_time else 0.0
        )
        return {
            "mode": self.mode,
            "interface": self.interface,
            "pcap_file": self.pcap_file,
            "tool": self.tool,
            "status": self.status,
            "error": self.error,
            "packets_read": self.packets_read,
            "packets_parsed": self.packets_parsed,
            "packets_dropped": self.packets_dropped,
            "arp_frames": self.arp_frames,
            "queue_dropped": self.queue_dropped,
            "queue_capacity": self.queue_capacity,
            "bytes_read": self.bytes_read,
            "elapsed_seconds": round(elapsed, 1),
            "packets_per_second": round(self.packets_read / elapsed, 1) if elapsed else 0.0,
            "protocols": self.protocols,
            "engine_log": self.engine_log[-10:],
        }


class LiveCaptureEngine:
    """Passive live capture with a Wireshark-first strategy."""

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = "",
        pcap_file: Optional[str] = None,
        pcap_dir: str = "data/live",
        queue_size: int = 20000,
        poll_interval: float = 0.1,
        prefer_wireshark: bool = True,
    ):
        self.interface = interface
        self.bpf_filter = bpf_filter or ""
        self.manual_pcap_file = pcap_file
        self.pcap_dir = Path(pcap_dir)
        self.poll_interval = poll_interval
        self.prefer_wireshark = prefer_wireshark

        self._queue: queue.Queue[PacketEvent | ARPFrame] = queue.Queue(maxsize=queue_size)
        self._queue_size = queue_size
        self._stopping = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._process: Optional[subprocess.Popen] = None
        self._parser = PacketParser(capture_file="live", direction=CaptureDirection.UNKNOWN)
        self.stats = LiveCaptureStats(interface=interface, pcap_file=pcap_file)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stopping.clear()
        self.stats = LiveCaptureStats(
            interface=self.interface,
            pcap_file=self.manual_pcap_file,
            status="STARTING",
            start_time=time.time(),
            queue_capacity=self._queue_size,
        )
        self._thread = threading.Thread(target=self._run, name="unishield-live", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stopping.set()
        process = self._process
        if process is not None and process.poll() is None:
            try:
                process.terminate()
                process.wait(timeout=2)
            except Exception:
                try:
                    process.kill()
                except Exception:
                    pass
        self.stats.status = "STOPPED"
        if self._thread and self._thread.is_alive() and self._thread is not threading.current_thread():
            self._thread.join(timeout=3)

    @property
    def is_running(self) -> bool:
        return bool(self._thread and self._thread.is_alive() and not self._stopping.is_set())

    def status_dict(self) -> dict:
        """Return live engine and parser health for the API/dashboard."""
        status = self.stats.to_dict()
        status["queue_depth"] = self._queue.qsize()
        status["parser"] = self._parser.stats.to_dict()
        return status

    async def events(self) -> AsyncIterator[PacketEvent | ARPFrame]:
        """Yield parsed IP events and ARP frames as they arrive."""
        while True:
            worker_alive = bool(self._thread and self._thread.is_alive())
            if self._queue.empty() and (self._stopping.is_set() or not worker_alive):
                break
            try:
                event = await asyncio.to_thread(self._queue.get, True, 0.25)
            except queue.Empty:
                if self._queue.empty() and (self._stopping.is_set() or not worker_alive):
                    break
                continue
            yield event

    # ------------------------------------------------------------------
    # Capture backends
    # ------------------------------------------------------------------
    def _run(self) -> None:
        try:
            if self.manual_pcap_file:
                self.stats.mode = "pcap_tail"
                self.stats.status = "RUNNING"
                self._tail_pcap(Path(self.manual_pcap_file))
                return

            tool = find_wireshark_tool() if self.prefer_wireshark else None
            if tool is not None:
                self.stats.mode = "wireshark"
                self.stats.tool = str(tool)
                self.stats.status = "RUNNING"
                self._capture_with_wireshark(tool)
                return

            self.stats.mode = "scapy"
            self.stats.status = "RUNNING"
            self._capture_with_scapy()
        except Exception as exc:
            logger.exception("Live capture failed")
            self.stats.error = str(exc)
            self.stats.status = "ERROR"
        finally:
            if self._stopping.is_set() and self.stats.status != "ERROR":
                self.stats.status = "STOPPED"

    def _resolve_wireshark_interface(self, tool: Path) -> str:
        """Accept a device id, a device path or a friendly interface name."""
        interface = self.interface
        if not interface:
            return "1"
        if str(interface).isdigit() or str(interface).startswith("\\Device"):
            return str(interface)

        try:
            result = subprocess.run(
                [str(tool), "-D"],
                capture_output=True,
                text=True,
                timeout=10,
                creationflags=_NO_WINDOW,
            )
            wanted = str(interface).lower()
            for item in _parse_dumpcap_devices(result.stdout):
                haystack = f"{item['name']} {item['description']}".lower()
                if wanted == item["name"].lower() or wanted in haystack:
                    return item["id"]
        except Exception:
            logger.exception("Failed to resolve capture interface %s", interface)
        return str(interface)

    def _capture_with_wireshark(self, tool: Path) -> None:
        self.pcap_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        pcap_path = self.pcap_dir / f"live_{stamp}.pcap"
        self.stats.pcap_file = str(pcap_path)

        interface = self._resolve_wireshark_interface(tool)
        command = _build_wireshark_command(
            tool,
            interface,
            pcap_path,
            self.bpf_filter,
        )

        logger.info("Starting Wireshark capture: %s", " ".join(command))
        self._process = subprocess.Popen(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=_NO_WINDOW,
        )
        drain = threading.Thread(
            target=self._drain_stderr, args=(self._process,), daemon=True
        )
        drain.start()

        self._tail_pcap(pcap_path, wait_for_file=True)

        process = self._process
        if process is not None and process.poll() not in (None, 0) and not self._stopping.is_set():
            self.stats.error = f"Wireshark capture exited with code {process.returncode}"
            self.stats.status = "ERROR"

    def _drain_stderr(self, process: subprocess.Popen) -> None:
        if process.stderr is None:
            return
        for line in process.stderr:
            line = line.strip()
            if not line:
                continue
            logger.warning("capture: %s", line)
            if len(self.stats.engine_log) < 50:
                self.stats.engine_log.append(line)

    def _capture_with_scapy(self) -> None:
        from scapy.all import sniff

        logger.info("Starting Scapy capture on %s", self.interface or "default interface")
        kwargs = {"store": False, "prn": self._handle_scapy_packet}
        if self.interface:
            kwargs["iface"] = self.interface
        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter

        while not self._stopping.is_set():
            sniff(timeout=1, **kwargs)

    # ------------------------------------------------------------------
    # Packet handling
    # ------------------------------------------------------------------
    def _enqueue(self, event: PacketEvent | ARPFrame) -> None:
        self.stats.packets_parsed += 1
        self.stats.last_packet_time = event.ts
        if isinstance(event, ARPFrame):
            self.stats.arp_frames += 1
        proto = event.protocol.value
        self.stats.protocols[proto] = self.stats.protocols.get(proto, 0) + 1
        try:
            self._queue.put_nowait(event)
        except queue.Full:
            # Keep the newest packet under sustained load. The evicted event is
            # a real loss and must be visible to the dashboard/API.
            try:
                self._queue.get_nowait()
                self.stats.packets_dropped += 1
                self.stats.queue_dropped += 1
            except queue.Empty:
                pass
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                self.stats.packets_dropped += 1
                self.stats.queue_dropped += 1

    def _handle_scapy_packet(self, packet) -> None:
        self.stats.packets_read += 1
        self.stats.bytes_read += len(packet)
        event = self._parser.parse_any(packet)
        if event is None:
            self.stats.packets_dropped += 1
            return
        self._enqueue(event)

    def _tail_pcap(self, path: Path, wait_for_file: bool = False) -> None:
        """Tail a growing classic pcap file written by Wireshark/dumpcap."""
        deadline = time.time() + 15.0
        while not path.exists() and not self._stopping.is_set():
            if not wait_for_file or time.time() > deadline:
                raise FileNotFoundError(f"Capture file not found: {path}")
            time.sleep(self.poll_interval)

        if not path.exists():
            return

        with open(path, "rb") as fh:
            header = fh.read(24)
            while len(header) < 24:
                if self._stopping.is_set():
                    return
                time.sleep(self.poll_interval)
                header += fh.read(24 - len(header))

            if header[:4] == PCAPNG_MAGIC:
                raise ValueError(
                    "This is a pcapng file. Configure Wireshark/dumpcap to write "
                    "classic pcap format, or use the replay endpoint."
                )

            if header[:4] in (PCAP_MAGIC_LE, PCAP_MAGIC_LE_NS):
                endian = "<"
            elif header[:4] in (PCAP_MAGIC_BE, PCAP_MAGIC_BE_NS):
                endian = ">"
            else:
                raise ValueError(f"Unsupported capture format: {header[:4]!r}")

            nanosecond = header[:4] in (PCAP_MAGIC_LE_NS, PCAP_MAGIC_BE_NS)
            linktype = struct.unpack(endian + "I", header[20:24])[0]
            position = 24

            while not self._stopping.is_set():
                fh.seek(position)
                record_header = fh.read(16)
                if len(record_header) < 16:
                    time.sleep(self.poll_interval)
                    try:
                        if path.stat().st_size < position:
                            position = 24
                            fh.seek(position)
                    except OSError:
                        return
                    continue

                try:
                    ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(
                        endian + "IIII", record_header
                    )
                except struct.error:
                    time.sleep(self.poll_interval)
                    continue

                if incl_len == 0 or incl_len > 16 * 1024 * 1024:
                    self.stats.error = f"Invalid pcap record length: {incl_len}"
                    self.stats.status = "ERROR"
                    return

                payload = fh.read(incl_len)
                if len(payload) < incl_len:
                    time.sleep(self.poll_interval)
                    continue

                position = fh.tell()
                self.stats.packets_read += 1
                self.stats.bytes_read += incl_len
                divisor = 1_000_000_000 if nanosecond else 1_000_000
                timestamp = ts_sec + (ts_frac / divisor)
                self._parse_raw_packet(payload, timestamp, linktype)

    def _parse_raw_packet(self, payload: bytes, timestamp: float, linktype: int = DLT_EN10MB) -> None:
        """Decode a classic-PCAP record without assuming IPv4 Ethernet.

        dumpcap normally writes Ethernet frames, but loopback and imported
        captures can use raw-IP link types. Handling both keeps real-time IPv6
        traffic on those interfaces flowing through the same parser.
        """
        from scapy.layers.l2 import ARP, Ether
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6

        packet = None
        if linktype == DLT_EN10MB:
            try:
                packet = Ether(payload)
            except Exception:
                packet = None

        supported = (IP, IPv6, ARP)
        if packet is None or not any(packet.haslayer(layer) for layer in supported):
            # Raw-IP link types contain an IP header directly. This fallback
            # also handles captures where the link type is unavailable but the
            # payload clearly starts with an IPv4/IPv6 header.
            version = payload[0] >> 4 if payload else 0
            try:
                packet = IPv6(payload) if version == 6 else IP(payload) if version == 4 else None
            except Exception:
                packet = None
        if packet is None or not any(packet.haslayer(layer) for layer in supported):
            self.stats.packets_dropped += 1
            return
        packet.time = timestamp
        event = self._parser.parse_any(packet)
        if event is None:
            self.stats.packets_dropped += 1
            return
        self._enqueue(event)
