"""Persistence regression tests for alerts shown by the API after restart."""

import pytest

from src.storage.repository import Repository


def _alert(alert_id: str) -> dict:
    return {
        "alert_id": alert_id,
        "timestamp": 1700000000.0,
        "flow_id": "F-1",
        "source_ip": "10.0.0.1",
        "destination_ip": "10.0.0.2",
        "source_port": 50000,
        "destination_port": 443,
        "protocol": "TCP",
        "threat_class": "C2_BEACON",
        "severity": "HIGH",
        "confidence": 0.9,
        "detector": "test",
        "evidence": {"connections": 8},
        "incident_id": "INC-1",
        "visibility": "BIDIRECTIONAL",
        "payload_inspected": False,
    }


def test_alerts_survive_new_repository_instance(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'unishield.db').as_posix()}"
    first = Repository(database_url)
    first.save_alert(_alert("ALR-TEST"))

    restarted = Repository(database_url)
    stored = restarted.get_alert_by_id("ALR-TEST")
    assert stored is not None
    assert stored["evidence"] == {"connections": 8}
    assert restarted.count_alerts() == 1


def test_clear_alerts_removes_persisted_history(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'unishield.db').as_posix()}"
    repo = Repository(database_url)
    repo.save_alert(_alert("ALR-ONE"))
    repo.save_alert(_alert("ALR-TWO"))
    assert repo.clear_alerts() == 2
    assert repo.get_alerts() == []


def test_sqlite_repository_can_write_from_worker_thread(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    database_url = f"sqlite:///{(tmp_path / 'unishield.db').as_posix()}"
    repo = Repository(database_url)
    with ThreadPoolExecutor(max_workers=1) as worker:
        worker.submit(repo.save_alert, _alert("ALR-THREAD")).result(timeout=5)
    assert repo.get_alert_by_id("ALR-THREAD") is not None


def test_alert_stats_reflect_persisted_history(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'unishield.db').as_posix()}"
    repo = Repository(database_url)
    first = _alert("ALR-HIGH")
    second = _alert("ALR-MEDIUM")
    second.update({"severity": "MEDIUM", "threat_class": "DGA", "confidence": 0.5})
    repo.save_alert(first)
    repo.save_alert(second)
    stats = repo.alert_stats()
    assert stats["total"] == 2
    assert stats["by_severity"] == {"HIGH": 1, "MEDIUM": 1}
    assert stats["by_threat_class"] == {"C2_BEACON": 1, "DGA": 1}
    assert stats["avg_confidence"] == 0.7


@pytest.mark.parametrize(
    ("threat_class", "detector", "protocol", "visibility"),
    [
        ("HOST_DISCOVERY", "host_discovery_v1", "ICMP", "UNIDIRECTIONAL"),
        ("ARP_SPOOFING", "arp_spoofing_v1", "ARP", "L2_ARP"),
        ("IP_SPOOFING", "ip_spoofing_v1", "TCP", "L2_ETHERNET"),
        ("LATERAL_MOVEMENT", "lateral_movement_v1", "TCP", "BIDIRECTIONAL"),
    ],
)
def test_advanced_alert_classes_persist(tmp_path, threat_class, detector, protocol, visibility):
    database_url = f"sqlite:///{(tmp_path / 'unishield.db').as_posix()}"
    repo = Repository(database_url)
    alert = _alert(f"ALR-ADV-{threat_class}")
    alert.update(
        {
            "threat_class": threat_class,
            "detector": detector,
            "protocol": protocol,
            "visibility": visibility,
            "flow_id": None,
            "evidence": {"advanced": True, "threat_class": threat_class},
        }
    )
    repo.save_alert(alert)

    stored = repo.get_alert_by_id(alert["alert_id"])
    assert stored is not None
    assert stored["threat_class"] == threat_class
    assert stored["detector"] == detector
    assert stored["protocol"] == protocol
    assert stored["visibility"] == visibility
    assert stored["evidence"] == {"advanced": True, "threat_class": threat_class}


def test_flow_history_is_upserted_and_sorted(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'unishield.db').as_posix()}"
    repo = Repository(database_url)
    flow = {
        "flow_id": "F-1", "first_seen": 10.0, "last_seen": 11.0,
        "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "src_port": 12345,
        "dst_port": 443, "protocol": "TCP", "packet_count": 2,
        "byte_count": 300, "visibility": "BIDIRECTIONAL",
        "rule_verdict": "NORMAL", "rule_threat_classes": None,
        "ml_status": "PREDICTED", "ml_prediction": "BENIGN",
        "ml_confidence": 0.87, "ml_model_version": "test-model",
        "ml_error": None,
    }
    repo.save_flow(flow)
    flow.update({"last_seen": 12.0, "packet_count": 3, "byte_count": 450})
    repo.save_flow(flow)
    assert repo.count_flows() == 1
    saved = repo.get_flows()[0]
    assert saved["packet_count"] == 3
    assert saved["byte_count"] == 450
    assert saved["ml_prediction"] == "BENIGN"
    assert saved["ml_confidence"] == 0.87
    assert saved["rule_verdict"] == "NORMAL"
    assert saved["rule_threat_classes"] is None
    assert saved["recorded_at"] is not None

    # Dashboard history must use the time UniShield recorded a flow, not the
    # packet timestamp: replayed PCAPs can be older than existing live traffic.
    older_capture_saved_later = {**flow, "flow_id": "F-2", "last_seen": 1.0}
    repo.save_flow(older_capture_saved_later)
    assert repo.get_flows()[0]["flow_id"] == "F-2"
    assert repo.clear_flows() == 2
    assert repo.get_flows() == []
