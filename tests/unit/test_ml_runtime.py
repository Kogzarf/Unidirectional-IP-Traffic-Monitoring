from pathlib import Path

from scripts.prepare_dataset import process_pcap
from src.ml.runtime import classifier_status, predict_features


def test_classifier_status_has_dashboard_contract():
    status = classifier_status()
    assert status["name"] == "threat_classifier"
    assert status["runtime_mode"] == "shadow_evaluation"
    assert status["runtime_enabled"] is False
    assert status["inference_enabled"] is True
    assert status["decisioning_enabled"] is False
    assert "artifact_available" in status
    assert status["artifact_version"]
    metrics = status["metrics"]
    assert metrics["dataset_size"] == 10_000
    assert metrics["test_samples"] == 3_350
    assert metrics["feature_count"] == 97
    assert metrics["class_count"] == 10
    assert 0.85 <= metrics["accuracy"] < 0.99
    assert 0.85 <= metrics["f1_macro"] < 0.99


def test_shadow_classifier_produces_a_real_flow_prediction():
    features = process_pcap(Path("data/raw_pcaps/c2/c2_beacon.pcap"), "C2_BEACON")[0]
    prediction = predict_features(features)

    assert prediction["ml_status"] == "PREDICTED"
    assert prediction["ml_prediction"] == "C2_BEACON"
    assert 0.0 <= prediction["ml_confidence"] <= 1.0
    assert prediction["ml_model_version"]
