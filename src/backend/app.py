"""FastAPI application — REST + WebSocket for replay and live capture."""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager, suppress
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from src.alerts.manager import AlertManager
from src.alerts.schema import AlertEvent
from src.config import database_url, get_config
from src.correlation.incident_engine import CorrelationEngine
from src.flows.flow import FlowState
from src.ingestion.live import LiveCaptureEngine, list_capture_interfaces
from src.ingestion.replay import ReplayEngine
from src.ml.runtime import classifier_status, predict_features
from src.packets.schema import PacketEvent
from src.pipeline import DetectionPipeline
from src.storage.repository import Repository

logger = logging.getLogger(__name__)

@asynccontextmanager
async def application_lifespan(_app: FastAPI):
    yield
    await _shutdown_application()


app = FastAPI(
    title="UniShield",
    description="Passive AI-Based Detection of Cyber Threats in Unidirectional IP Traffic",
    version="0.2.0",
    lifespan=application_lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

CONFIG = get_config()
PCAP_ROOT = Path("data/raw_pcaps").resolve()
IMPORT_ROOT = Path("data/imports").resolve()
PCAP_MAGIC_BYTES = {
    b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
}

alert_manager = AlertManager(
    correlation_engine=CorrelationEngine(
        cooldown_seconds=float(
            CONFIG.get("thresholds", {}).get("dedup", {}).get("cooldown_seconds", 10.0)
        )
    )
)
repository = Repository(database_url())
ws_clients: list[WebSocket] = []
background_alert_tasks: set[asyncio.Task] = set()
MAX_PENDING_ALERT_TASKS = 1_000
PACKET_BROADCAST_INTERVAL_SECONDS = 0.1
PACKET_BROADCAST_BATCH_SIZE = 100
MAX_PENDING_PACKET_EVENTS = 2_000
packet_broadcast_buffer: deque[dict[str, Any]] = deque(maxlen=MAX_PENDING_PACKET_EVENTS)
packet_broadcast_task: asyncio.Task | None = None
# Serialize local-database writes while retaining a responsive detector loop.
persistence_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="unishield-db")
# ML inference is deliberately isolated from packet processing and persistence.
classifier_executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="unishield-ml")

state: dict[str, Any] = {
    "mode": "IDLE",
    "status": "STOPPED",
    "source": None,
    "speed": float(CONFIG.get("app", {}).get("replay", {}).get("default_speed", 1.0)),
    "error": None,
    "pipeline": None,
    "engine": None,
    "task": None,
    "ticker": None,
    "capture": None,
}


class CaptureStartRequest(BaseModel):
    """Validated input for passive live capture."""

    interface: str | None = Field(default=None, min_length=1, max_length=512)
    pcap_file: str | None = Field(default=None, min_length=1, max_length=2048)
    bpf_filter: str = Field(default="", max_length=512)
    prefer_wireshark: bool = True


class ReplayStartRequest(BaseModel):
    """Validated input for replaying a bundled PCAP scenario."""

    pcap: str = Field(min_length=1, max_length=512)
    speed: float | None = Field(default=None, gt=0)


def _handle_alert(alert: AlertEvent) -> None:
    """Queue alert persistence without blocking packet analysis."""
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        # Direct synchronous users (for example a standalone test) still
        # receive persistence, while FastAPI/live capture stays non-blocking.
        try:
            repository.save_alert(alert.model_dump())
        except Exception:
            logger.exception("Failed to persist alert %s", alert.alert_id)
        return

    if len(background_alert_tasks) >= MAX_PENDING_ALERT_TASKS:
        logger.error("Alert persistence queue saturated; alert %s was not persisted", alert.alert_id)
        loop.create_task(_broadcast_alert(alert))
        return

    task = loop.create_task(_persist_and_broadcast(alert))
    background_alert_tasks.add(task)
    task.add_done_callback(background_alert_tasks.discard)


def _handle_closed_flow(flow: FlowState, features: dict[str, Any]) -> None:
    """Persist a flow and its observation-only ML prediction asynchronously."""
    matching_alerts = [
        alert for alert in alert_manager.get_alerts(limit=10_000) if alert.flow_id == flow.flow_id
    ]
    threat_classes = sorted({alert.threat_class for alert in matching_alerts})
    flow_record = {
        "flow_id": flow.flow_id,
        "first_seen": flow.stats.first_seen,
        "last_seen": flow.stats.last_seen,
        "src_ip": flow.src_ip,
        "dst_ip": flow.dst_ip,
        "src_port": flow.src_port,
        "dst_port": flow.dst_port,
        "protocol": flow.protocol,
        "packet_count": flow.stats.packet_count,
        "byte_count": flow.stats.byte_count,
        "visibility": flow.visibility.value,
        "rule_verdict": "THREAT" if threat_classes else "NORMAL",
        "rule_threat_classes": ",".join(threat_classes) if threat_classes else None,
        "ml_status": "PENDING",
    }
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        try:
            flow_record.update(predict_features(features))
            repository.save_flow(flow_record)
        except Exception:
            logger.exception("Failed to persist flow %s", flow.flow_id)
        return

    if len(background_alert_tasks) >= MAX_PENDING_ALERT_TASKS:
        logger.error("Persistence queue saturated; flow %s was not persisted", flow.flow_id)
        return
    task = loop.create_task(_classify_and_persist_flow(flow_record, features))
    background_alert_tasks.add(task)
    task.add_done_callback(background_alert_tasks.discard)


def _handle_live_packet(event: PacketEvent, flow: FlowState | None) -> None:
    """Queue compact packet metadata for the dashboard's near-live packet feed."""
    global packet_broadcast_task
    packet_broadcast_buffer.append(
        {
            "packet_id": uuid.uuid4().hex,
            "timestamp": event.ts,
            "recorded_at": time.time(),
            "flow_id": flow.flow_id if flow is not None else None,
            "src_ip": event.src_ip,
            "dst_ip": event.dst_ip,
            "src_port": event.src_port,
            "dst_port": event.dst_port,
            "protocol": event.protocol.value,
            "length": event.length,
            "tcp_flags": event.tcp_flags,
        }
    )
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return
    if packet_broadcast_task is None or packet_broadcast_task.done():
        packet_broadcast_task = loop.create_task(_flush_live_packet_buffer())


async def _flush_live_packet_buffer() -> None:
    """Batch packet metadata so a busy interface cannot overwhelm the browser."""
    global packet_broadcast_task
    try:
        while packet_broadcast_buffer:
            await asyncio.sleep(PACKET_BROADCAST_INTERVAL_SECONDS)
            batch = []
            while packet_broadcast_buffer and len(batch) < PACKET_BROADCAST_BATCH_SIZE:
                batch.append(packet_broadcast_buffer.popleft())
            if batch:
                await _broadcast_message({"type": "PACKETS", "packets": batch})
    finally:
        packet_broadcast_task = None


async def _persist_and_broadcast(alert: AlertEvent) -> None:
    try:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(persistence_executor, repository.save_alert, alert.model_dump())
    except Exception:
        logger.exception("Failed to persist alert %s", alert.alert_id)
    await _broadcast_alert(alert)


async def _classify_and_persist_flow(flow_record: dict[str, Any], features: dict[str, Any]) -> None:
    """Persist a verdict immediately, then update it with shadow ML evidence."""
    try:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(persistence_executor, repository.save_flow, flow_record)
        prediction = await loop.run_in_executor(classifier_executor, predict_features, features)
        flow_record.update(prediction)
        await loop.run_in_executor(persistence_executor, repository.save_flow, flow_record)
    except Exception:
        logger.exception("Failed to classify or persist flow %s", flow_record.get("flow_id"))


alert_manager.register_callback(_handle_alert)


def _traffic() -> dict[str, Any]:
    pipeline = state.get("pipeline")
    if isinstance(pipeline, DetectionPipeline):
        return pipeline.traffic_summary()
    return {
        "total_packets": 0,
        "total_bytes": 0,
        "total_flows": 0,
        "active_flows": 0,
        "closed_flows": 0,
        "packets_per_second": 0.0,
        "elapsed_seconds": 0.0,
    }


def _detection_status() -> dict[str, Any]:
    pipeline = state.get("pipeline")
    detectors = pipeline.detectors if isinstance(pipeline, DetectionPipeline) else []
    return {
        "mode": "rule_based",
        "active": bool(detectors),
        "detectors": [detector.name for detector in detectors],
        "detector_details": (
            pipeline.detector_details() if isinstance(pipeline, DetectionPipeline) else []
        ),
        "detector_count": len(detectors),
        "telemetry": (
            pipeline.telemetry_status()
            if isinstance(pipeline, DetectionPipeline)
            else {
                "arp_visibility": "not_started",
                "ethernet_visibility": "not_started",
                "notes": {},
            }
        ),
    }


async def _alert_stats() -> dict[str, Any]:
    """Prefer persistent history while retaining a usable fallback on DB errors."""
    try:
        return await asyncio.to_thread(repository.alert_stats)
    except Exception:
        logger.exception("Unable to summarize persisted alerts")
        return alert_manager.get_stats()


def _is_running() -> bool:
    return state["status"] in ("STARTED", "RUNNING")


def _safe_replay_path(pcap_name: str) -> Path | None:
    if not pcap_name:
        return None
    if pcap_name.startswith("imports/"):
        root = IMPORT_ROOT
        relative_name = pcap_name.removeprefix("imports/")
    else:
        root = PCAP_ROOT
        relative_name = pcap_name
    candidate = (root / relative_name).resolve()
    try:
        candidate.relative_to(root)
    except ValueError:
        return None
    return candidate if candidate.exists() else None


def _max_pcap_bytes() -> int:
    return int(CONFIG.get("app", {}).get("security", {}).get("max_pcap_size_mb", 500)) * 1024 * 1024


def _safe_capture_file(path_value: str) -> tuple[Path | None, str | None]:
    """Validate a local, classic PCAP selected for passive tailing."""
    try:
        candidate = Path(path_value).expanduser().resolve(strict=True)
    except (OSError, RuntimeError):
        return None, "Capture file not found"
    if not candidate.is_file():
        return None, "Capture path must be a file"
    if candidate.suffix.lower() != ".pcap":
        return None, "Live tailing supports classic .pcap files only"
    try:
        if candidate.stat().st_size > _max_pcap_bytes():
            return None, "Capture file exceeds the configured size limit"
    except OSError:
        return None, "Unable to read capture file"
    return candidate, None


def _combined_alerts(
    limit: int, offset: int, threat_class: str | None, severity: str | None
) -> tuple[list[dict], int]:
    """Serve current alerts immediately and retain history across restarts."""
    current = [
        alert.model_dump()
        for alert in alert_manager.get_alerts(10_000, 0, threat_class, severity)
    ]
    try:
        stored = repository.get_alerts(1_000, 0, threat_class, severity)
        persisted_total = repository.count_alerts(threat_class, severity)
    except Exception:
        logger.exception("Unable to read persisted alerts")
        stored = []
        persisted_total = 0

    merged = {item["alert_id"]: item for item in stored}
    merged.update({item["alert_id"]: item for item in current})
    alerts = sorted(
        merged.values(),
        key=lambda item: item.get("recorded_at") or item.get("timestamp") or 0,
        reverse=True,
    )
    return alerts[offset:offset + limit], max(persisted_total, len(alerts))


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "version": "0.2.0",
        "mode": state["mode"],
        "feed_status": state["status"],
    }


@app.get("/status")
async def status():
    return {
        "replay_status": state["status"],
        "mode": state["mode"],
        "source": state["source"],
        "pcap": state["source"],
        "speed": state["speed"],
        "error": state["error"],
        "alert_stats": await _alert_stats(),
        "traffic": _traffic(),
        "capture": state["capture"],
        "detection": _detection_status(),
        "model": classifier_status(),
    }


@app.get("/alerts")
async def get_alerts(
    limit: int = 100,
    offset: int = 0,
    threat_class: str | None = None,
    severity: str | None = None,
):
    limit = max(1, min(limit, 1_000))
    offset = max(0, offset)
    alerts, total = _combined_alerts(limit, offset, threat_class, severity)
    return {
        "alerts": alerts,
        "total": total,
    }


@app.post("/alerts/clear")
async def clear_alerts():
    alert_manager.reset()
    deleted = await asyncio.to_thread(repository.clear_alerts)
    return {"status": "CLEARED", "total": 0, "deleted": deleted}


@app.post("/activity/clear")
async def clear_activity_log():
    """Clear persisted alerts and completed-flow history without stopping capture."""
    alert_manager.reset()
    packet_broadcast_buffer.clear()
    loop = asyncio.get_running_loop()
    deleted_alerts = await loop.run_in_executor(persistence_executor, repository.clear_alerts)
    deleted_flows = await loop.run_in_executor(persistence_executor, repository.clear_flows)
    return {
        "status": "CLEARED",
        "deleted_alerts": deleted_alerts,
        "deleted_flows": deleted_flows,
    }


@app.get("/alerts/{alert_id}")
async def get_alert(alert_id: str):
    alert = alert_manager.get_alert(alert_id)
    if alert is not None:
        return alert.model_dump()
    record = await asyncio.to_thread(repository.get_alert_by_id, alert_id)
    if record is None:
        return JSONResponse(status_code=404, content={"error": "Alert not found"})
    return record


@app.get("/traffic/summary")
async def traffic_summary():
    return _traffic()


@app.get("/flows")
async def get_flows(limit: int = 100, offset: int = 0):
    """List completed flows retained in the local history database."""
    limit = max(1, min(limit, 1_000))
    offset = max(0, offset)
    try:
        flows = await asyncio.to_thread(repository.get_flows, limit, offset)
        total = await asyncio.to_thread(repository.count_flows)
    except Exception:
        logger.exception("Unable to read persisted flow history")
        flows, total = [], 0
    return {"flows": flows, "total": total}


@app.get("/metrics")
async def metrics():
    return {
        "alerts": await _alert_stats(),
        "traffic": _traffic(),
        "feed": {
            "mode": state["mode"],
            "status": state["status"],
            "source": state["source"],
        },
        "detection": _detection_status(),
        "model": classifier_status(),
    }


@app.get("/scenarios")
async def scenarios():
    return {
        "scenarios": [
            {"id": "benign", "name": "Normal Traffic", "pcap": "benign/mixed_benign.pcap"},
            {"id": "syn_flood", "name": "SYN Flood", "pcap": "ddos/syn_flood.pcap"},
            {"id": "udp_flood", "name": "UDP Flood", "pcap": "ddos/udp_flood.pcap"},
            {"id": "port_scan", "name": "Port Scan", "pcap": "scanning/port_scan_fast.pcap"},
            {"id": "c2_beacon", "name": "C2 Beaconing", "pcap": "c2/c2_beacon.pcap"},
            {"id": "dns_tunnel", "name": "DNS Tunnelling", "pcap": "dns_tunneling/dns_tunnel.pcap"},
            {"id": "dga", "name": "DGA Domains", "pcap": "dga/dga.pcap"},
            {"id": "encrypted", "name": "Encrypted Anomaly", "pcap": "encrypted_anomaly/encrypted_anomaly.pcap"},
            {"id": "exfiltration", "name": "Data Exfiltration", "pcap": "exfiltration/large_upload.pcap"},
            {"id": "host_discovery_arp", "name": "Host Discovery (ARP Sweep)", "pcap": "host_discovery/arp_sweep.pcap"},
            {"id": "host_discovery_icmp", "name": "Host Discovery (ICMP Sweep)", "pcap": "host_discovery/icmp_sweep.pcap"},
            {"id": "arp_spoofing", "name": "ARP Poisoning", "pcap": "arp_spoofing/arp_poisoning.pcap"},
            {"id": "ip_spoofing", "name": "IP Spoofing (MAC Conflict)", "pcap": "ip_spoofing/source_mac_conflict.pcap"},
            {"id": "lateral_movement", "name": "Lateral Movement (SMB)", "pcap": "lateral_movement/smb_lateral.pcap"},
        ]
    }


@app.post("/replay/upload")
async def upload_replay_pcap(
    request: Request,
    x_filename: str = Header(default="", max_length=255),
):
    """Upload a bounded classic PCAP for replay from the dashboard.

    The endpoint accepts a raw request body instead of multipart form data so
    the project has no optional upload dependency. Files are assigned a UUID
    and stored outside the bundled scenario directory.
    """
    original_name = Path(x_filename).name
    if not original_name or Path(original_name).suffix.lower() != ".pcap":
        return JSONResponse(status_code=400, content={"error": "Upload a classic .pcap file"})

    declared_size = request.headers.get("content-length")
    if declared_size:
        try:
            if int(declared_size) > _max_pcap_bytes():
                return JSONResponse(status_code=413, content={"error": "PCAP exceeds the configured size limit"})
        except ValueError:
            return JSONResponse(status_code=400, content={"error": "Invalid content length"})

    IMPORT_ROOT.mkdir(parents=True, exist_ok=True)
    stored_name = f"{uuid.uuid4().hex}_{original_name}"
    destination = IMPORT_ROOT / stored_name
    bytes_written = 0
    header = bytearray()
    try:
        with destination.open("xb") as handle:
            async for chunk in request.stream():
                bytes_written += len(chunk)
                if bytes_written > _max_pcap_bytes():
                    raise ValueError("PCAP exceeds the configured size limit")
                if len(header) < 4:
                    header.extend(chunk[: 4 - len(header)])
                handle.write(chunk)
        if bytes_written < 24 or bytes(header) not in PCAP_MAGIC_BYTES:
            raise ValueError("Uploaded file is not a supported classic PCAP")
    except (OSError, ValueError) as exc:
        try:
            destination.unlink(missing_ok=True)
        except OSError:
            logger.warning("Unable to remove invalid uploaded capture %s", destination)
        return JSONResponse(status_code=400, content={"error": str(exc)})

    return {
        "status": "UPLOADED",
        "pcap": f"imports/{stored_name}",
        "filename": original_name,
        "bytes": bytes_written,
    }


# ----------------------------------------------------------------------
# Live capture (Wireshark / Npcap)
# ----------------------------------------------------------------------
@app.get("/capture/interfaces")
async def capture_interfaces():
    return await asyncio.to_thread(list_capture_interfaces)


@app.get("/capture/status")
async def capture_status():
    return {
        "feed": {
            "mode": state["mode"],
            "status": state["status"],
            "source": state["source"],
            "error": state["error"],
        },
        "capture": state["capture"],
        "traffic": _traffic(),
    }


@app.post("/capture/stop")
async def capture_stop():
    state["status"] = "STOPPED"
    engine = state.get("engine")
    if engine is not None:
        await asyncio.to_thread(engine.stop)
    task = state.get("task")
    if isinstance(task, asyncio.Task) and not task.done() and task is not asyncio.current_task():
        try:
            await asyncio.wait_for(asyncio.shield(task), timeout=5)
        except TimeoutError:
            logger.warning("Live capture task did not stop within five seconds")
    return {"status": "STOPPED"}


@app.post("/capture/start")
async def capture_start(body: CaptureStartRequest):
    if _is_running():
        return JSONResponse(status_code=409, content={"error": "A capture is already running"})

    interface = body.interface
    pcap_file = body.pcap_file
    bpf_filter = body.bpf_filter
    prefer_wireshark = body.prefer_wireshark

    if not interface and not pcap_file:
        return JSONResponse(
            status_code=400,
            content={"error": "Provide a capture interface or a pcap file to follow"},
        )

    if pcap_file:
        capture_path, error = _safe_capture_file(pcap_file)
        if error:
            return JSONResponse(status_code=400, content={"error": error})
        pcap_file = str(capture_path)

    if interface:
        interface_info = await asyncio.to_thread(list_capture_interfaces)
        interfaces = interface_info.get("interfaces", [])
        known_names = {
            str(value)
            for item in interfaces
            for value in (item.get("id"), item.get("name"), item.get("device"))
            if value
        }
        if known_names and interface not in known_names:
            return JSONResponse(status_code=400, content={"error": "Unknown capture interface"})

    live_cfg = CONFIG.get("app", {}).get("live_capture", {})
    engine = LiveCaptureEngine(
        interface=interface,
        bpf_filter=bpf_filter,
        pcap_file=pcap_file,
        pcap_dir=live_cfg.get("pcap_dir", "data/live"),
        queue_size=int(live_cfg.get("queue_size", 20000)),
        poll_interval=float(live_cfg.get("poll_interval_seconds", 0.1)),
        prefer_wireshark=prefer_wireshark,
    )

    state.update(
        {
            "mode": "LIVE",
            "status": "STARTED",
            "source": pcap_file or interface or "auto",
            "speed": 0,
            "error": None,
            "engine": engine,
            "capture": engine.status_dict(),
            "pipeline": None,
        }
    )
    state["task"] = asyncio.create_task(_run_live(engine))
    return {"status": "STARTED", "mode": "LIVE", "interface": interface, "pcap_file": pcap_file}


# ----------------------------------------------------------------------
# PCAP replay
# ----------------------------------------------------------------------
@app.post("/replay/start")
async def replay_start(body: ReplayStartRequest):
    if _is_running():
        return JSONResponse(status_code=409, content={"error": "A capture is already running"})

    pcap_name = body.pcap
    pcap_path = _safe_replay_path(pcap_name)
    if pcap_path is None:
        return JSONResponse(status_code=400, content={"error": f"Unknown PCAP: {pcap_name}"})

    replay_cfg = CONFIG.get("app", {}).get("replay", {})
    try:
        speed = float(body.speed if body.speed is not None else replay_cfg.get("default_speed", 1.0))
    except (TypeError, ValueError):
        speed = float(replay_cfg.get("default_speed", 1.0))
    speed = max(0.1, min(speed, float(replay_cfg.get("max_speed", 1000.0))))

    state.update(
        {
            "mode": "REPLAY",
            "status": "STARTED",
            "source": pcap_name,
            "speed": speed,
            "error": None,
            "engine": None,
            "capture": None,
            "pipeline": None,
        }
    )
    state["task"] = asyncio.create_task(_run_replay(pcap_path, speed))
    return {"replay_id": f"R-{int(time.time())}", "status": "STARTED", "speed": speed}


@app.post("/replay/stop")
async def replay_stop():
    state["status"] = "STOPPED"
    engine = state.get("engine")
    if isinstance(engine, ReplayEngine):
        engine.stop()
    return {"status": "STOPPED"}


async def _run_replay(pcap_path: Path, speed: float) -> None:
    pipeline = DetectionPipeline(alert_manager=alert_manager, on_flow_closed=_handle_closed_flow)
    state["pipeline"] = pipeline
    engine = ReplayEngine(pcap_path, speed=speed)
    state["engine"] = engine

    try:
        async for event in engine.replay():
            if state["status"] == "STOPPED":
                engine.stop()
                break
            pipeline.process_event(event)
            processed = pipeline.stats.packets + pipeline.stats.arp_frames
            if processed % 50 == 0:
                state["capture"] = {
                    "mode": "replay",
                    "status": "RUNNING",
                    "pcap_file": str(pcap_path),
                    **engine.stats.__dict__,
                }

        pipeline.finalize()
        if state["status"] != "STOPPED":
            state["status"] = "COMPLETED"
        state["capture"] = {
            "mode": "replay",
            "status": state["status"],
            "pcap_file": str(pcap_path),
            "packets_read": engine.stats.packets_read,
            "packets_parsed": engine.stats.packets_parsed,
            "packets_dropped": engine.stats.packets_dropped,
            "arp_frames": engine.stats.arp_frames,
            "bytes_read": engine.stats.bytes_read,
            "protocols": engine.stats.protocols,
            "pcap_duration": engine.stats.pcap_duration,
        }
    except Exception as exc:
        logger.exception("Replay error")
        state["error"] = str(exc)
        state["status"] = "ERROR"
    finally:
        state["pipeline"] = pipeline


async def _run_live(engine: LiveCaptureEngine) -> None:
    pipeline = DetectionPipeline(
        alert_manager=alert_manager,
        on_flow_closed=_handle_closed_flow,
        on_packet_observed=_handle_live_packet,
    )
    state["pipeline"] = pipeline
    engine.start()
    ticker = asyncio.create_task(_live_ticker(pipeline, engine))
    state["ticker"] = ticker

    try:
        async for event in engine.events():
            if state["status"] == "STOPPED":
                break
            pipeline.process_event(event)
            processed = pipeline.stats.packets + pipeline.stats.arp_frames
            if processed % 20 == 0:
                state["capture"] = engine.status_dict()

        pipeline.finalize()
        state["capture"] = engine.status_dict()
        engine_error = engine.stats.error
        if engine_error:
            state["error"] = engine_error
            state["status"] = "ERROR"
        elif state["status"] != "STOPPED":
            state["status"] = "COMPLETED"
    except Exception as exc:
        logger.exception("Live capture error")
        state["error"] = str(exc)
        state["status"] = "ERROR"
    finally:
        ticker.cancel()
        try:
            await ticker
        except asyncio.CancelledError:
            pass
        engine.stop()
        state["capture"] = engine.status_dict()
        state["pipeline"] = pipeline


async def _live_ticker(pipeline: DetectionPipeline, engine: LiveCaptureEngine) -> None:
    """Flush idle flows and refresh traffic counters while live capture runs."""
    try:
        while True:
            await asyncio.sleep(1.0)
            pipeline.tick(time.time())
            state["capture"] = engine.status_dict()
            if engine.stats.error:
                state["error"] = engine.stats.error
                state["status"] = "ERROR"
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception("Live ticker error")


async def _broadcast_message(payload: dict[str, Any]) -> None:
    """Send one compact event/batch to all connected dashboard clients."""
    message = json.dumps(payload)
    disconnected = []
    for ws in ws_clients:
        try:
            await ws.send_text(message)
        except (RuntimeError, WebSocketDisconnect):
            disconnected.append(ws)
    for ws in disconnected:
        if ws in ws_clients:
            ws_clients.remove(ws)


async def _broadcast_alert(alert: AlertEvent):
    await _broadcast_message({"type": "ALERT", "alert": alert.model_dump()})


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await websocket.accept()
    ws_clients.append(websocket)
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text(json.dumps({"type": "PONG"}))
    except WebSocketDisconnect:
        if websocket in ws_clients:
            ws_clients.remove(websocket)


async def _shutdown_application():
    """Release capture resources so restart never leaves dumpcap running."""
    state["status"] = "STOPPED"
    engine = state.get("engine")
    if isinstance(engine, LiveCaptureEngine):
        await asyncio.to_thread(engine.stop)
    task = state.get("task")
    if isinstance(task, asyncio.Task) and not task.done():
        task.cancel()
    if packet_broadcast_task is not None and not packet_broadcast_task.done():
        packet_broadcast_task.cancel()
        with suppress(asyncio.CancelledError):
            await packet_broadcast_task
    packet_broadcast_buffer.clear()
    if background_alert_tasks:
        await asyncio.gather(*list(background_alert_tasks), return_exceptions=True)
    persistence_executor.shutdown(wait=True, cancel_futures=False)
    classifier_executor.shutdown(wait=True, cancel_futures=False)
