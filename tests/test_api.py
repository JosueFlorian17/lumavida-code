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
    assert "iso_iec_30107_3_pad" in data
    assert "iso_iec_19795_1_biometric" in data
    assert "legal_compliance" in data
    assert data["legal_compliance"]["peru_law_29733"].startswith("COMPLIANT")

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
