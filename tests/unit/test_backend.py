"""Tests for FastAPI backend — §29 of blueprint."""

import asyncio
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from httpx import ASGITransport, AsyncClient
from scapy.all import IP, TCP, wrpcap

import src.backend.app as backend_module
from src.packets.schema import ARPFrame, ARPOperation, PacketEvent, Protocol

app = backend_module.app


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.mark.anyio
async def test_health(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.anyio
async def test_status(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["replay_status"] == "STOPPED"
    assert data["model"]["runtime_mode"] == "shadow_evaluation"
    assert data["model"]["inference_enabled"] is True
    assert "detection" in data


@pytest.mark.anyio
async def test_get_alerts_empty(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/alerts")
    assert resp.status_code == 200
    data = resp.json()
    assert "alerts" in data
    assert isinstance(data["alerts"], list)


@pytest.mark.anyio
async def test_get_alert_not_found(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/alerts/nonexistent-id")
    assert resp.status_code == 404


@pytest.mark.anyio
async def test_scenarios(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/scenarios")
    assert resp.status_code == 200
    data = resp.json()
    scenarios = data["scenarios"]
    ids = [scenario["id"] for scenario in scenarios]
    assert len(ids) == len(set(ids))
    assert {
        "benign",
        "syn_flood",
        "udp_flood",
        "port_scan",
        "c2_beacon",
        "dns_tunnel",
        "dga",
        "encrypted",
        "exfiltration",
        "host_discovery_arp",
        "host_discovery_icmp",
        "arp_spoofing",
        "ip_spoofing",
        "lateral_movement",
    } <= set(ids)
    pcap_root = Path("data/raw_pcaps")
    missing = [
        scenario["pcap"]
        for scenario in scenarios
        if not (pcap_root / scenario["pcap"]).is_file()
    ]
    assert not missing, f"scenario PCAPs missing: {missing}"


@pytest.mark.anyio
async def test_traffic_summary(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/traffic/summary")
    assert resp.status_code == 200


@pytest.mark.anyio
async def test_flow_history_endpoint(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/flows")
    assert resp.status_code == 200
    data = resp.json()
    assert isinstance(data["flows"], list)
    assert isinstance(data["total"], int)


@pytest.mark.anyio
async def test_metrics(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/metrics")
    assert resp.status_code == 200


@pytest.mark.anyio
async def test_replay_stop(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/replay/stop")
    assert resp.status_code == 200
    assert resp.json()["status"] == "STOPPED"


@pytest.mark.anyio
async def test_capture_interfaces(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/capture/interfaces")
    assert resp.status_code == 200
    data = resp.json()
    assert "wireshark_available" in data
    assert isinstance(data["interfaces"], list)


@pytest.mark.anyio
async def test_capture_start_requires_source(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/capture/start", json={})
    assert resp.status_code == 400


@pytest.mark.anyio
async def test_capture_start_missing_file(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/capture/start", json={"pcap_file": "C:\\nonexistent\\live.pcap"}
        )
    assert resp.status_code == 400


@pytest.mark.anyio
async def test_replay_start_unknown_pcap(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/replay/start", json={"pcap": "nope.pcap"})
    assert resp.status_code == 400


@pytest.mark.anyio
async def test_replay_endpoint_feeds_pipeline(tmp_path, monkeypatch, anyio_backend):
    """Replay through the public API must produce packet and flow counters."""
    from src.storage.repository import Repository

    monkeypatch.setattr(
        backend_module,
        "repository",
        Repository(f"sqlite:///{(tmp_path / 'api-replay.db').as_posix()}"),
    )
    backend_module.alert_manager.reset()
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        started = await client.post(
            "/replay/start", json={"pcap": "c2/c2_beacon.pcap", "speed": 1000}
        )
        assert started.status_code == 200
        for _ in range(100):
            await asyncio.sleep(0.05)
            status = await client.get("/status")
            if status.json()["replay_status"] in {"COMPLETED", "ERROR"}:
                break
        payload = status.json()
        assert payload["replay_status"] == "COMPLETED"
        assert payload["traffic"]["total_packets"] > 0
        assert payload["traffic"]["total_flows"] > 0
        if backend_module.background_alert_tasks:
            await asyncio.gather(*list(backend_module.background_alert_tasks))
        history = await client.get("/flows")
        assert history.status_code == 200
        assert any(flow["ml_status"] == "PREDICTED" for flow in history.json()["flows"])
        assert any(flow["rule_verdict"] == "THREAT" for flow in history.json()["flows"])
    if backend_module.background_alert_tasks:
        await asyncio.gather(*list(backend_module.background_alert_tasks))


@pytest.mark.anyio
async def test_alerts_clear(anyio_backend):
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/alerts/clear")
    assert resp.status_code == 200
    assert resp.json()["total"] == 0


@pytest.mark.anyio
async def test_activity_clear_removes_alert_and_flow_history(tmp_path, monkeypatch, anyio_backend):
    from src.storage.repository import Repository

    repo = Repository(f"sqlite:///{(tmp_path / 'activity-clear.db').as_posix()}")
    repo.save_flow({
        "flow_id": "FLOW-CLEAR", "first_seen": 1.0, "last_seen": 2.0,
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 12345,
        "dst_port": 443, "protocol": "TCP", "packet_count": 2,
        "byte_count": 100, "visibility": "BIDIRECTIONAL", "rule_verdict": "NORMAL",
    })
    monkeypatch.setattr(backend_module, "repository", repo)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        response = await client.post("/activity/clear")
    assert response.status_code == 200
    assert response.json()["deleted_flows"] == 1
    assert repo.get_flows() == []


@pytest.mark.anyio
async def test_live_packet_feed_is_broadcast_in_a_short_batch(monkeypatch, anyio_backend):
    messages = []

    async def capture_broadcast(payload):
        messages.append(payload)

    backend_module.packet_broadcast_buffer.clear()
    monkeypatch.setattr(backend_module, "_broadcast_message", capture_broadcast)
    event = PacketEvent(
        ts=1.0,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=12345,
        dst_port=443,
        protocol=Protocol.TCP,
        length=64,
        tcp_flags="SYN",
    )
    backend_module._handle_live_packet(event, None)
    await asyncio.sleep(backend_module.PACKET_BROADCAST_INTERVAL_SECONDS * 2)

    assert messages[0]["type"] == "PACKETS"
    assert messages[0]["packets"][0]["src_ip"] == "10.0.0.1"


@pytest.mark.anyio
async def test_upload_classic_pcap_can_be_replayed(tmp_path, monkeypatch, anyio_backend):
    source = tmp_path / "source.pcap"
    wrpcap(str(source), [IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=443)])
    import_root = tmp_path / "imports"
    monkeypatch.setattr(backend_module, "IMPORT_ROOT", import_root)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/replay/upload",
            content=source.read_bytes(),
            headers={"X-Filename": "network.pcap", "Content-Type": "application/vnd.tcpdump.pcap"},
        )

    assert resp.status_code == 200
    pcap_ref = resp.json()["pcap"]
    assert pcap_ref.startswith("imports/")
    assert backend_module._safe_replay_path(pcap_ref) is not None


@pytest.mark.anyio
async def test_upload_rejects_non_pcap(tmp_path, monkeypatch, anyio_backend):
    monkeypatch.setattr(backend_module, "IMPORT_ROOT", tmp_path / "imports")
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(
            "/replay/upload",
            content=b"not a pcap",
            headers={"X-Filename": "network.pcap"},
        )
    assert resp.status_code == 400


def test_advanced_alert_is_persisted_and_broadcast_over_websocket(tmp_path, monkeypatch):
    """An ARP spoofing alert must reach the WebSocket and SQLite storage."""
    from src.storage.repository import Repository

    repo = Repository(f"sqlite:///{(tmp_path / 'ws-alert.db').as_posix()}")
    monkeypatch.setattr(backend_module, "repository", repo)
    backend_module.alert_manager.reset()
    backend_module.ws_clients.clear()

    router_mac = "02:00:00:00:00:01"
    attacker_mac = "02:00:00:00:00:66"
    victim_mac = "02:00:00:00:00:10"

    def _arp(ts: float, mac: str) -> ARPFrame:
        return ARPFrame(
            ts=ts,
            src_ip="192.168.1.1",
            dst_ip="192.168.1.10",
            operation=ARPOperation.REPLY,
            sender_mac=mac,
            target_mac=victim_mac,
            source_mac=mac,
            destination_mac=victim_mac,
            length=42,
        )

    frames = [
        _arp(1700000000.0, router_mac),
        _arp(1700000001.0, attacker_mac),
        _arp(1700000002.0, attacker_mac),
    ]
    pipeline = backend_module.DetectionPipeline(alert_manager=backend_module.alert_manager)

    async def _process(frame: ARPFrame):
        return pipeline.process_l2_observation(frame)

    client = TestClient(app)
    try:
        with client.websocket_connect("/ws/alerts") as ws:
            assert ws.portal.call(_process, frames[0]) == []
            assert ws.portal.call(_process, frames[1]) == []
            alerts = ws.portal.call(_process, frames[2])
            assert len(alerts) == 1

            message = ws.receive_json()

        assert message["type"] == "ALERT"
        payload = message["alert"]
        assert payload["threat_class"] == "ARP_SPOOFING"
        assert payload["detector"] == "arp_spoofing_v1"
        assert payload["visibility"] == "L2_ARP"
        assert payload["evidence"]["claimed_ip"] == "192.168.1.1"
        assert payload["evidence"]["offending_mac"] == attacker_mac

        deadline = time.time() + 3
        while backend_module.background_alert_tasks and time.time() < deadline:
            time.sleep(0.01)
        stored = repo.get_alert_by_id(payload["alert_id"])
        assert stored is not None
        assert stored["threat_class"] == "ARP_SPOOFING"
        assert stored["detector"] == "arp_spoofing_v1"
        assert stored["evidence"]["offending_mac"] == attacker_mac
    finally:
        backend_module.ws_clients.clear()
        backend_module.alert_manager.reset()
