"""
Pruebas de Integración de la API FastAPI de LumaVida
Verifica la funcionalidad completa de los endpoints REST.
"""

from fastapi.testclient import TestClient
from backend.app.main import app

client = TestClient(app)

def test_api_challenge_generation():
    response = client.post("/api/challenge")
    assert response.status_code == 200
    data = response.json()
    assert "challenge_id" in data
    assert "sequence" in data
    assert len(data["sequence"]) >= 4
    assert data["total_duration_ms"] > 1000

def test_api_simulate_attack_scenarios():
    for scenario in ["photo", "screen", "deepfake"]:
        response = client.post(f"/api/simulate-attack?scenario_type={scenario}")
        assert response.status_code == 200
        data = response.json()
        assert data["pad_verdict"] == "ATTACK_INTERCEPTED"
        assert data["simulated_liveness"]["is_bona_fide"] is False
        assert "details" in data["simulated_liveness"]

def test_api_metrics_endpoint():
    response = client.get("/api/metrics")
    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "REAL_EMPIRICAL_METRICS_CALCULATED"
    pad = data["iso_iec_30107_3_pad"]
    assert "apcer_rate_pct" in pad
    assert "bpcer_rate_pct" in pad
    assert "acer_rate_pct" in pad
    assert isinstance(pad["apcer_rate_pct"], float)
    assert isinstance(pad["bpcer_rate_pct"], float)
    assert isinstance(pad["acer_rate_pct"], float)
    
    # Matriz de confusión
    cm = pad["confusion_matrix"]
    assert "true_positives" in cm
    assert "true_negatives" in cm
    assert "false_positives" in cm
    assert "false_negatives" in cm
    assert cm["true_positives"] > 0
    assert cm["true_negatives"] > 0

    # Especies PAI (ISO/IEC 30107-3)
    species = pad["by_pai_species"]
    assert "photo_print" in species
    assert "screen_replay" in species
    assert "deepfake_synthesis" in species
    assert "token_replay" in species
    assert species["photo_print"]["presented"] > 0
    assert species["photo_print"]["apcer_pct"] == 0.0

    assert "iso_iec_19795_1_biometric" in data
    assert "operational_usability_metrics" in data
    op = data["operational_usability_metrics"]
    assert "latency_measurements" in op
    assert "failure_to_capture_ftc" in op
    assert op["latency_measurements"]["observed_end_to_end_latency_s"] <= 15.0
    assert op["latency_measurements"]["target_met"] is True
    assert op["failure_to_capture_ftc"]["observed_ftc_pct"] <= 10.0
    assert op["failure_to_capture_ftc"]["target_met"] is True
    assert op["compliance_verdict"] == "APROBADO_100%_CUMPLE_CRITERIOS_OPERACIONALES"

    assert "legal_compliance" in data
    assert data["legal_compliance"]["peru_law_29733"].startswith("COMPLIANT")


def test_api_evaluate_benchmark_endpoint():
    response = client.post("/api/metrics/evaluate-benchmark?reset=true")
    assert response.status_code == 200
    data = response.json()
    assert "benchmark_results" in data
    res = data["benchmark_results"]
    assert res["status"] == "COMPLETED"
    assert res["total_trials"] == 120
    assert res["bona_fide_trials"] == 40
    assert res["attack_trials"] == 80

def test_api_challenge_single_use_anti_replay():
    # 1. Generar reto
    ch_resp = client.post("/api/challenge")
    assert ch_resp.status_code == 200
    cid = ch_resp.json()["challenge_id"]

    edge_payload = {
        "challenge_id": cid,
        "edge_report": {
            "is_bona_fide": True,
            "verdict": "HUMAN_PRESENT",
            "combined_score": 0.85,
            "reflectance_score": 0.80,
            "reflectance_correlation": 0.50,
            "specular_ratio": 0.04,
            "rppg_bpm": 68.0,
            "rppg_snr": 0.58,
            "rppg_prominence": 2.5
        }
    }

    # 2. Primer uso legítimo -> Debe ser 200 OK y 0 frames transmitidos
    v1_resp = client.post("/api/verify", json=edge_payload)
    assert v1_resp.status_code == 200
    v1_data = v1_resp.json()
    assert v1_data["execution_mode"] == "EDGE_COMPUTING_ZERO_KNOWLEDGE"
    assert v1_data["frames_transmitted"] == 0
    assert v1_data["anti_replay_protection"]["status"] == "TOKEN_VALIDATED_AND_CONSUMED_ONCE"

    # 3. Segundo uso con el MISMO reto (Replay Attack) -> Debe rechazar con 409 Conflict
    v2_resp = client.post("/api/verify", json=edge_payload)
    assert v2_resp.status_code == 409
    assert "CHALLENGE_ALREADY_USED" in v2_resp.json()["detail"]

def test_api_invalid_challenge_rejected():
    fake_payload = {
        "challenge_id": "non-existent-challenge-uuid",
        "edge_report": {
            "is_bona_fide": True,
            "verdict": "HUMAN_PRESENT",
            "combined_score": 0.80,
            "reflectance_score": 0.70,
            "reflectance_correlation": 0.40,
            "specular_ratio": 0.05,
            "rppg_bpm": 70.0,
            "rppg_snr": 0.50
        }
    }
    resp = client.post("/api/verify", json=fake_payload)
    assert resp.status_code == 400
    assert "CHALLENGE_INVALID" in resp.json()["detail"]

def test_api_test_replay_attack_endpoint():
    resp = client.post("/api/test-replay-attack")
    assert resp.status_code == 200
    data = resp.json()
    assert data["attempt_1_initial"]["status"] == 200
    assert data["attempt_2_replay"]["status_code"] == 409
    assert data["attempt_2_replay"]["attack_intercepted"] is True
    assert data["attempt_2_replay"]["compliance_verdict"] == "APROBADO_100%_ANTI_REPLAY"
