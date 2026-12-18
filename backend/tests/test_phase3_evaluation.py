"""Phase 3 evaluation and adversarial tests (slow evasion, XFF spoofing, replayed/revoked tokens)."""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import create_jwt_token, set_clock_override, utc_now
from app.evaluate import format_markdown_report
from app.evaluation.dataset import generate_synthetic_dataset
from app.evaluation.runner import run_http_evaluation
from app.main import app
from app.models import SecurityEvent


def test_synthetic_dataset_size_determinism_and_span():
    d1 = generate_synthetic_dataset(seed=20260308, num_days=32)
    d2 = generate_synthetic_dataset(seed=20260308, num_days=32)
    assert len(d1) >= 2000
    assert d1 == d2
    assert len({s.day for s in d1}) >= 30
    assert sum(1 for s in d1 if s.is_attack) >= 40
    assert sum(1 for s in d1 if not s.is_attack) >= 1800


def test_http_evaluation_meets_precision_and_recall_gates():
    result = run_http_evaluation(seed=20260308, num_days=32)
    new = result["new_engine"]
    legacy = result["legacy"]

    assert new["total_events"] >= 2000
    assert new["precision"] >= 0.85
    assert new["recall"] >= 0.80
    assert new["fpr"] < legacy["fpr"]
    assert new["fn"] >= 1  # Honest low-and-slow evasion cases are not artificially hidden

    md = format_markdown_report(result)
    assert "Old Rules vs. New Behavioural Weighted Engine" in md
    assert "Per-Detector Breakdown" in md


def test_adversarial_slow_brute_force_and_low_and_slow_evasion(test_env, monkeypatch):
    client, SessionFactory, _settings = test_env
    monkeypatch.setenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60")
    get_settings.cache_clear()
    base = utc_now()

    try:
        # 1. Slow brute force: 4 failures spaced 20 minutes apart never reach 5 in 15m window
        for idx in range(4):
            set_clock_override(base + timedelta(minutes=idx * 20))
            r = client.post(
                "/api/v1/auth/login",
                json={"username": "dr_meera", "password": f"SlowGuess{idx}!"},
            )
            assert r.status_code == 401

        with SessionFactory() as db:
            assert db.scalar(select(SecurityEvent).where(SecurityEvent.category == "brute_force_login")) is None

        # 2. Low-and-slow exfiltration: 4 downloads spaced 12m apart evade 10m burst threshold
        set_clock_override(base + timedelta(hours=3))
        doc_tok = client.post(
            "/api/v1/auth/login", json={"username": "dr_vikram", "password": "Doctor@Shield2026!"}
        ).json()["access_token"]
        up = client.post(
            "/api/v1/documents/upload",
            data={"patient_id": "1"},
            files={"file": ("slow_target.txt", b"Synthetic test file for low-and-slow.", "text/plain")},
            headers={"Authorization": f"Bearer {doc_tok}"},
        )
        assert up.status_code == 201
        doc_id = up.json()["id"]

        for idx in range(4):
            set_clock_override(base + timedelta(hours=3, minutes=idx * 12))
            dl = client.get(
                f"/api/v1/documents/{doc_id}/download",
                headers={"Authorization": f"Bearer {doc_tok}"},
            )
            assert dl.status_code == 200

        with SessionFactory() as db:
            assert db.scalar(select(SecurityEvent).where(SecurityEvent.category == "bulk_data_download")) is None
    finally:
        set_clock_override(None)


def test_adversarial_ip_spoofing_and_replayed_revoked_token(test_env, monkeypatch):
    client, _SessionFactory, _settings = test_env
    monkeypatch.setenv("TRUSTED_PROXIES", "127.0.0.1")
    get_settings.cache_clear()

    # Untrusted peer spoofing X-Forwarded-For cannot rotate IPs to evade per-(username, IP) lockout
    with TestClient(app, client=("198.51.100.250", 50000)) as untrusted_client:
        for idx in range(5):
            r = untrusted_client.post(
                "/api/v1/auth/login",
                json={"username": "dr_vikram", "password": "WrongPassword!"},
                headers={"X-Forwarded-For": f"203.0.113.{10 + idx}"},
            )
            assert r.status_code == 401

        # 6th attempt even with new spoofed XFF is locked because socket peer IP is unchanged
        r_locked = untrusted_client.post(
            "/api/v1/auth/login",
            json={"username": "dr_vikram", "password": "Doctor@Shield2026!"},
            headers={"X-Forwarded-For": "203.0.113.99"},
        )
        assert r_locked.status_code == 423

    # Replayed token after logout is rejected (401)
    tok = client.post(
        "/api/v1/auth/login", json={"username": "admin_ananya", "password": "Admin@Shield2026!"}
    ).json()["access_token"]
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    assert client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"}).status_code == 401

    # Expired token is rejected (401)
    expired_tok, _jti, _exp = create_jwt_token(subject="1", role="admin", expires_minutes=-10)
    assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired_tok}"}).status_code == 401
