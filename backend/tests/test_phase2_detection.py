"""Phase 2 tests: behavioural baselines, timezones/overnight shifts, weighted risk scoring, new detectors, deduplication, correlation, and break-glass."""

import json
import os
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import decrypt_text, utc_now
from app.detection.baselines import is_within_shift, to_hospital_local
from app.detection.engine import (
    emit_security_event,
    evaluate_record_access,
    inspect_uploaded_file,
    shannon_entropy,
)
from app.main import app
from app.models import (
    AccessLog,
    PatientRecord,
    SecurityEvent,
    SecurityIncident,
    User,
    UserBaseline,
)


def _login(client: TestClient, username: str, password: str, headers=None) -> str:
    res = client.post("/api/v1/auth/login", json={"username": username, "password": password}, headers=headers or {})
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_timezone_overnight_shift_and_roster_exception(test_env):
    client, SessionFactory, _settings = test_env
    # Overnight shift 20:00 -> 06:00
    assert is_within_shift(20, 6, 22) is True
    assert is_within_shift(20, 6, 3) is True
    assert is_within_shift(20, 6, 14) is False

    # Asia/Kolkata conversion (+05:30)
    utc_dt = datetime(2026, 12, 18, 16, 0, tzinfo=timezone.utc)  # 21:30 IST
    ist_dt = to_hospital_local(utc_dt)
    assert ist_dt.hour == 21 and ist_dt.minute == 30

    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!")
    with SessionFactory() as db:
        vikram = db.scalar(select(User).where(User.username == "dr_vikram"))
        assert vikram is not None
        vikram_id = vikram.id

    # Create active on-call roster exception covering off-hours UTC dt (2026-12-18 20:00 UTC = 01:30 IST)
    off_time = datetime(2026, 12, 18, 20, 0, tzinfo=timezone.utc)
    r_exc = client.post(
        "/api/v1/roster-exceptions",
        json={
            "user_id": vikram_id,
            "exception_type": "on_call",
            "reason": "Night ICU cardiology call",
            "start_at": (off_time - timedelta(hours=1)).isoformat(),
            "end_at": (off_time + timedelta(hours=2)).isoformat(),
        },
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert r_exc.status_code == 201

    with SessionFactory() as db:
        vikram = db.get(User, vikram_id)
        assert vikram is not None
        ev = evaluate_record_access(db, user=vikram, patient_id=1, department_id=1, at_time=off_time)
        assert ev is None  # suppressed by active on-call roster exception


def test_behavioral_baseline_updates_and_unusual_summary(test_env):
    client, SessionFactory, _settings = test_env
    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!")

    with SessionFactory() as db:
        vikram = db.scalar(select(User).where(User.username == "dr_vikram"))
        assert vikram is not None
        b_before = db.scalar(select(UserBaseline).where(UserBaseline.user_id == vikram.id))
        assert b_before is not None
        before_samples = b_before.sample_count

        day_time = datetime(2026, 12, 18, 5, 0, tzinfo=timezone.utc)  # 10:30 IST (inside 8..20 shift)
        evaluate_record_access(db, user=vikram, patient_id=1, department_id=1, source_ip="127.0.0.1", at_time=day_time)
        db.commit()

        b_after = db.scalar(select(UserBaseline).where(UserBaseline.user_id == vikram.id))
        assert b_after is not None and b_after.sample_count > before_samples
        assert 1 in json.loads(b_after.usual_patients_json)
        vikram_id = vikram.id

    res = client.get(f"/api/v1/users/{vikram_id}/baseline", headers={"Authorization": f"Bearer {admin_tok}"})
    assert res.status_code == 200
    assert res.json()["sample_count"] > 1


def test_weighted_scoring_and_new_detectors(test_env, monkeypatch):
    client, SessionFactory, _settings = test_env
    monkeypatch.setenv("TRUSTED_PROXIES", "127.0.0.1")
    get_settings.cache_clear()

    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!")

    # 1. Password spraying: 5 distinct usernames fail from one IP
    with TestClient(app, client=("127.0.0.1", 50000)) as proxy_client:
        for uname in ("dr_vikram", "dr_meera", "nurse_priya", "recept_rahul", "sec_karthik"):
            r = proxy_client.post(
                "/api/v1/auth/login",
                json={"username": uname, "password": "SprayPassword1!"},
                headers={"X-Forwarded-For": "198.51.100.88"},
            )
            assert r.status_code == 401

        with SessionFactory() as db:
            spray_ev = db.scalar(select(SecurityEvent).where(SecurityEvent.category == "password_spraying"))
            assert spray_ev is not None
            factors = json.loads(spray_ev.risk_factors_json)
            assert any(f["factor"] == "password_spray" for f in factors)

        # 2. Rapid IP / impossible travel: dr_vikram logs in from subnet A then subnet B within 15m
        _login(proxy_client, "dr_vikram", "Doctor@Shield2026!", headers={"X-Forwarded-For": "192.0.2.15"})
        _login(proxy_client, "dr_vikram", "Doctor@Shield2026!", headers={"X-Forwarded-For": "203.0.113.99"})
        with SessionFactory() as db:
            travel_ev = db.scalar(
                select(SecurityEvent).where(SecurityEvent.category == "rapid_ip_change_impossible_travel")
            )
            assert travel_ev is not None
            assert "impossible_travel" in travel_ev.risk_factors_json

    # 3. Repeated MFA failures (>= 3)
    import pyotp
    setup_res = client.post("/api/v1/auth/mfa/setup", headers={"Authorization": f"Bearer {admin_tok}"})
    assert setup_res.status_code == 200
    with SessionFactory() as db:
        adm = db.scalar(select(User).where(User.username == "admin_ananya"))
        assert adm is not None and adm.mfa_secret_enc is not None
        secret = decrypt_text(adm.mfa_secret_enc)
    assert (
        client.post(
            "/api/v1/auth/mfa/enable",
            json={"code": pyotp.TOTP(secret).now()},
            headers={"Authorization": f"Bearer {admin_tok}"},
        ).status_code
        == 200
    )
    mfa_login = client.post(
        "/api/v1/auth/login", json={"username": "admin_ananya", "password": "Admin@Shield2026!"}
    ).json()
    for _ in range(3):
        bad_mfa = client.post(
            "/api/v1/auth/mfa/verify",
            json={"mfa_challenge_token": mfa_login["mfa_challenge_token"], "code": "000000"},
        )
        assert bad_mfa.status_code == 401
    with SessionFactory() as db:
        assert db.scalar(select(SecurityEvent).where(SecurityEvent.category == "repeated_mfa_failures")) is not None

    # 4. Mass record viewing + VIP/sensitive record anomaly
    with SessionFactory() as db:
        vikram = db.scalar(select(User).where(User.username == "dr_vikram"))
        rec1 = db.get(PatientRecord, 1)
        assert vikram is not None and rec1 is not None
        rec1.confidentiality_level = "vip"
        day_time = datetime(2026, 12, 18, 5, 30, tzinfo=timezone.utc)
        ev_vip = evaluate_record_access(
            db,
            user=vikram,
            patient_id=1,
            department_id=1,
            confidentiality_level="vip",
            source_ip="198.51.100.77",
            at_time=day_time,
        )
        assert ev_vip is not None and ev_vip.category == "sensitive_record_anomaly"

        for _ in range(8):
            db.add(
                AccessLog(
                    user_id=vikram.id,
                    patient_id=1,
                    record_id=1,
                    action="view",
                    ip_address="127.0.0.1",
                    accessed_at=day_time,
                )
            )
        db.flush()
        ev_mass = evaluate_record_access(db, user=vikram, patient_id=1, department_id=1, at_time=day_time)
        assert ev_mass is not None and ev_mass.category == "mass_record_viewing"

    # 5. Privileged-action burst (5 policy updates in 5m)
    for val in ("5", "6", "5", "4", "5"):
        r_pol = client.patch(
            "/api/v1/policies/max_failed_logins",
            json={"value": val},
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert r_pol.status_code == 200
    with SessionFactory() as db:
        assert db.scalar(select(SecurityEvent).where(SecurityEvent.category == "privileged_action_burst")) is not None

    # 6. High-entropy synthetic payload triggers ransomware heuristic
    high_entropy_bytes = os.urandom(512)
    assert shannon_entropy(high_entropy_bytes) >= 7.2
    with SessionFactory() as db:
        vikram = db.scalar(select(User).where(User.username == "dr_vikram"))
        assert vikram is not None
        ok, reason, ev_ent = inspect_uploaded_file(
            db,
            user=vikram,
            filename="mystery_dump.txt",
            content=high_entropy_bytes,
            declared_mime="text/plain",
        )
        assert ok is False and reason is not None
        assert ev_ent is not None and ev_ent.category == "ransomware_malicious_file_indicator"


def test_deduplication_cooldown_and_kill_chain_correlation(test_env):
    _client, SessionFactory, _settings = test_env

    with SessionFactory() as db:
        meera = db.scalar(select(User).where(User.username == "dr_meera"))
        assert meera is not None
        t0 = utc_now()

        # Deduplication: emitting same (user, category) twice within cooldown updates occurrence_count
        ev1 = emit_security_event(
            db,
            category="unfamiliar_login_context",
            risk_level="Low",
            risk_score=30,
            detection_reason="First anomalous login",
            recommended_response="Verify VPN",
            user_id=meera.id,
            at_time=t0,
        )
        ev2 = emit_security_event(
            db,
            category="unfamiliar_login_context",
            risk_level="Low",
            risk_score=35,
            detection_reason="Repeated anomalous login",
            recommended_response="Verify VPN",
            user_id=meera.id,
            at_time=t0 + timedelta(minutes=2),
        )
        assert ev1.id == ev2.id
        assert ev2.occurrence_count == 2

        # Kill-chain correlation: Stage 1 + Stage 2 + Stage 3 events group into ONE SecurityIncident timeline
        emit_security_event(
            db,
            category="unauthorized_access_attempt",
            risk_level="High",
            risk_score=75,
            detection_reason="Stage 2 probe",
            recommended_response="Inspect",
            user_id=meera.id,
            at_time=t0 + timedelta(minutes=4),
        )
        emit_security_event(
            db,
            category="bulk_data_download",
            risk_level="High",
            risk_score=85,
            detection_reason="Stage 3 bulk export",
            recommended_response="Block export",
            user_id=meera.id,
            at_time=t0 + timedelta(minutes=6),
        )
        db.commit()

        incs = db.scalars(select(SecurityIncident).where(SecurityIncident.primary_user_id == meera.id)).all()
        assert len(incs) == 1
        timeline = json.loads(incs[0].timeline_json)
        assert len(timeline) >= 3
        stages = {item["stage"] for item in timeline}
        assert {1, 2, 3}.issubset(stages)


def test_break_glass_emergency_access_and_review(test_env):
    client, SessionFactory, _settings = test_env
    doc_tok = _login(client, "dr_vikram", "Doctor@Shield2026!")
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!")

    # Unassigned patient #3 denied before break-glass
    assert client.get("/api/v1/records?patient_id=3", headers={"Authorization": f"Bearer {doc_tok}"}).status_code == 403

    # Clear prior security events count for dr_vikram
    with SessionFactory() as db:
        vikram = db.scalar(select(User).where(User.username == "dr_vikram"))
        assert vikram is not None
        before_ev = db.query(SecurityEvent).filter(SecurityEvent.user_id == vikram.id).count()

    # Activate break-glass emergency override
    bg_res = client.post(
        "/api/v1/break-glass",
        json={"patient_id": 3, "justification": "Emergency ICU cardiac consult during unconscious admission", "duration_minutes": 30},
        headers={"Authorization": f"Bearer {doc_tok}"},
    )
    assert bg_res.status_code == 201
    bg_id = bg_res.json()["id"]

    # Access patient #3 and records -> 200 OK and NO false security alert emitted while active
    assert client.get("/api/v1/patients/3", headers={"Authorization": f"Bearer {doc_tok}"}).status_code == 200
    assert client.get("/api/v1/records?patient_id=3", headers={"Authorization": f"Bearer {doc_tok}"}).status_code == 200

    with SessionFactory() as db:
        after_ev = db.query(SecurityEvent).filter(SecurityEvent.user_id == vikram.id).count()
        assert after_ev == before_ev

    # Security Officer reviews & closes break-glass
    rev = client.post(
        f"/api/v1/break-glass/{bg_id}/review",
        json={"review_notes": "Confirmed emergency ICU admission with duty registrar."},
        headers={"Authorization": f"Bearer {sec_tok}"},
    )
    assert rev.status_code == 200
    assert rev.json()["reviewed_at"] is not None

    # After review/revocation, access to unassigned patient #3 is denied again
    assert client.get("/api/v1/records?patient_id=3", headers={"Authorization": f"Bearer {doc_tok}"}).status_code == 403
