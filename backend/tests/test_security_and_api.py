"""Comprehensive Phase 3 & 4 backend API, RBAC/IDOR, security, audit, backup, and simulation tests."""

from pathlib import Path

import pyotp
from sqlalchemy import select

from app.core.security import create_jwt_token, decrypt_text
from app.models import AuditLog, MedicalDocument, PatientRecord, SecurityEvent, User


def _login(client, username: str, password: str):
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )


def _auth_headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_authentication_mfa_logout_and_session_expiry(test_env):
    client, SessionFactory, _settings = test_env

    # Valid login
    res = _login(client, "admin_ananya", "Admin@Shield2026!")
    assert res.status_code == 200
    body = res.json()
    assert body["access_token"]
    assert body["user"]["role"] == "admin"
    token = body["access_token"]

    # Setup & enable MFA
    setup_res = client.post("/api/v1/auth/mfa/setup", headers=_auth_headers(token))
    assert setup_res.status_code == 200
    assert "otpauth://totp/" in setup_res.json()["provisioning_uri"]

    with SessionFactory() as db:
        user = db.scalar(select(User).where(User.username == "admin_ananya"))
        secret = decrypt_text(user.mfa_secret_enc)

    code = pyotp.TOTP(secret).now()
    enable_res = client.post("/api/v1/auth/mfa/enable", json={"code": code}, headers=_auth_headers(token))
    assert enable_res.status_code == 200
    assert enable_res.json()["mfa_enabled"] is True

    # Logout revokes session
    out_res = client.post("/api/v1/auth/logout", headers=_auth_headers(token))
    assert out_res.status_code == 200
    assert client.get("/api/v1/auth/me", headers=_auth_headers(token)).status_code == 401

    # Next login requires MFA challenge
    mfa_login = _login(client, "admin_ananya", "Admin@Shield2026!")
    assert mfa_login.status_code == 200
    assert mfa_login.json()["mfa_required"] is True
    challenge = mfa_login.json()["mfa_challenge_token"]

    verify_res = client.post(
        "/api/v1/auth/mfa/verify",
        json={"mfa_challenge_token": challenge, "code": pyotp.TOTP(secret).now()},
    )
    assert verify_res.status_code == 200
    assert verify_res.json()["access_token"]

    # Expired token fails cleanly
    expired_tok, _jti, _exp = create_jwt_token(subject="1", role="admin", expires_minutes=-5)
    assert client.get("/api/v1/auth/me", headers=_auth_headers(expired_tok)).status_code == 401


def test_failed_login_lockout_unlock_and_deactivated_account(test_env):
    client, SessionFactory, _settings = test_env

    # Deactivated account probe -> generic 401 + High alert recorded internally
    deact = _login(client, "former_rohan", "Former@Shield2026!")
    assert deact.status_code == 401
    assert deact.json()["detail"] == "Invalid username or password."

    # 5 failed attempts trigger lockout on dr_vikram
    for _ in range(5):
        bad = _login(client, "dr_vikram", "WrongPassword123!")
        assert bad.status_code == 401

    locked = _login(client, "dr_vikram", "Doctor@Shield2026!")
    assert locked.status_code == 423

    # Admin unlocks account
    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!").json()["access_token"]
    with SessionFactory() as db:
        vikram = db.scalar(select(User).where(User.username == "dr_vikram"))
        ev_count = db.query(SecurityEvent).filter(SecurityEvent.category == "brute_force_login").count()
        assert ev_count >= 1
        vikram_id = vikram.id

    unlock_res = client.post(f"/api/v1/users/{vikram_id}/unlock", headers=_auth_headers(admin_tok))
    assert unlock_res.status_code == 200

    ok_login = _login(client, "dr_vikram", "Doctor@Shield2026!")
    assert ok_login.status_code == 200


def test_rbac_idor_sqli_and_record_versioning(test_env):
    client, SessionFactory, _settings = test_env

    doc_tok = _login(client, "dr_vikram", "Doctor@Shield2026!").json()["access_token"]
    nurse_tok = _login(client, "nurse_priya", "Nurse@Shield2026!").json()["access_token"]
    rec_tok = _login(client, "recept_rahul", "Recept@Shield2026!").json()["access_token"]
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!").json()["access_token"]

    # Receptionist & Security Officer cannot read medical records -> 403
    assert client.get("/api/v1/records?patient_id=1", headers=_auth_headers(rec_tok)).status_code == 403
    assert client.get("/api/v1/records?patient_id=1", headers=_auth_headers(sec_tok)).status_code == 403

    # Doctor cannot access unassigned patient #3 (IDOR protection) -> 403
    assert client.get("/api/v1/records?patient_id=3", headers=_auth_headers(doc_tok)).status_code == 403
    assert client.get("/api/v1/patients/3", headers=_auth_headers(doc_tok)).status_code == 403

    # Doctor can read & update assigned patient #1 record -> creates version 2
    recs = client.get("/api/v1/records?patient_id=1", headers=_auth_headers(doc_tok))
    assert recs.status_code == 200
    rec_id = recs.json()[0]["id"]

    upd = client.patch(
        f"/api/v1/records/{rec_id}",
        json={"treatment_notes": "Adjusted synthetic dosage plan", "change_reason": "Follow-up review"},
        headers=_auth_headers(doc_tok),
    )
    assert upd.status_code == 200
    assert upd.json()["current_version"] == 2

    # Nurse can update treatment_notes on assigned patient, but NOT diagnosis
    nurse_deny = client.patch(
        f"/api/v1/records/{rec_id}",
        json={"diagnosis": "Unauthorized change", "change_reason": "Test"},
        headers=_auth_headers(nurse_tok),
    )
    assert nurse_deny.status_code == 403

    nurse_ok = client.patch(
        f"/api/v1/records/{rec_id}",
        json={"treatment_notes": "BP 122/80 recorded by ward nurse", "change_reason": "Morning vitals"},
        headers=_auth_headers(nurse_tok),
    )
    assert nurse_ok.status_code == 200
    assert nurse_ok.json()["current_version"] == 3

    versions = client.get(f"/api/v1/records/{rec_id}/versions", headers=_auth_headers(doc_tok))
    assert versions.status_code == 200
    assert len(versions.json()) == 3

    # SQL injection attempt in search parameter returns safely without error or bypass
    sqli = client.get("/api/v1/patients?search=' OR '1'='1'; DROP TABLE users;--", headers=_auth_headers(rec_tok))
    assert sqli.status_code == 200
    assert sqli.json() == []


def test_file_upload_encryption_ransomware_indicator_and_bulk_download(test_env):
    client, SessionFactory, settings = test_env
    doc_tok = _login(client, "dr_vikram", "Doctor@Shield2026!").json()["access_token"]
    nurse_tok = _login(client, "nurse_priya", "Nurse@Shield2026!").json()["access_token"]

    # Disallowed extension rejected
    bad_ext = client.post(
        "/api/v1/documents/upload",
        data={"patient_id": "1"},
        files={"file": ("script.exe", b"MZ-fake", "application/octet-stream")},
        headers=_auth_headers(doc_tok),
    )
    assert bad_ext.status_code == 400

    # Suspicious ransomware indicator rejected & triggers Critical alert
    ransom = client.post(
        "/api/v1/documents/upload",
        data={"patient_id": "1"},
        files={"file": ("report.pdf.locked", b"HOSPITALSHIELD_RANSOM_TEST", "application/octet-stream")},
        headers=_auth_headers(doc_tok),
    )
    assert ransom.status_code == 400

    # Valid PDF upload succeeds and is stored encrypted at rest
    pdf_bytes = b"%PDF-1.4\n%Synthetic Medical Scan Report\n%%EOF"
    up_ok = client.post(
        "/api/v1/documents/upload",
        data={"patient_id": "1"},
        files={"file": ("echo_report.pdf", pdf_bytes, "application/pdf")},
        headers=_auth_headers(doc_tok),
    )
    assert up_ok.status_code == 201
    doc_id = up_ok.json()["id"]

    with SessionFactory() as db:
        doc_row = db.get(MedicalDocument, doc_id)
        on_disk = (Path(settings.VAULT_STORAGE_DIR) / doc_row.stored_filename).read_bytes()
        assert b"Synthetic Medical Scan Report" not in on_disk

    # 4 rapid downloads trigger bulk_data_download alert
    for _ in range(4):
        dl = client.get(f"/api/v1/documents/{doc_id}/download", headers=_auth_headers(nurse_tok))
        assert dl.status_code == 200
        assert dl.content == pdf_bytes

    with SessionFactory() as db:
        assert db.query(SecurityEvent).filter(SecurityEvent.category == "bulk_data_download").count() >= 1


def test_audit_chain_verification_tamper_detection_and_backup_recovery(test_env):
    client, SessionFactory, _settings = test_env
    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!").json()["access_token"]
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!").json()["access_token"]

    # Audit chain valid initially
    verify_ok = client.post("/api/v1/audit/verify", headers=_auth_headers(sec_tok))
    assert verify_ok.status_code == 200
    assert verify_ok.json()["valid"] is True

    # Attempted DELETE on audit logs returns 403 and emits Critical event
    del_res = client.delete("/api/v1/audit/logs/1", headers=_auth_headers(sec_tok))
    assert del_res.status_code == 403

    # Run mass_file_ransomware simulation (modifies record #1)
    sim_res = client.post("/api/v1/simulations/run/mass_file_ransomware", headers=_auth_headers(sec_tok))
    assert sim_res.status_code == 200
    assert sim_res.json()["detected"] is True

    # Verify backup & restore recovers record #1 cleanly without deleting backup
    backups = client.get("/api/v1/backups", headers=_auth_headers(admin_tok)).json()
    assert len(backups) >= 1
    version_id = backups[0]["versions"][0]["id"]

    verify_bkp = client.post(f"/api/v1/backups/{version_id}/verify", headers=_auth_headers(admin_tok))
    assert verify_bkp.status_code == 200
    assert verify_bkp.json()["verification_status"] == "verified"

    restore = client.post(f"/api/v1/backups/{version_id}/restore", headers=_auth_headers(admin_tok))
    assert restore.status_code == 200
    assert restore.json()["records_restored"] >= 1
    assert restore.json()["total_available_backups"] >= 1

    with SessionFactory() as db:
        rec1 = db.get(PatientRecord, 1)
        assert "[RANSOMWARE-SIMULATED-CORRUPTION]" not in rec1.treatment_notes

        # Simulate direct DB tampering of an audit row -> verify detects exact broken sequence
        row2 = db.scalar(select(AuditLog).where(AuditLog.sequence_no == 2))
        row2.action = "tampered.action"
        db.commit()

    verify_tampered = client.post("/api/v1/audit/verify", headers=_auth_headers(sec_tok))
    assert verify_tampered.status_code == 200
    assert verify_tampered.json()["valid"] is False
    assert verify_tampered.json()["broken_at_sequence"] == 2


def test_all_simulation_scenarios_and_dashboard(test_env):
    client, _SessionFactory, _settings = test_env
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!").json()["access_token"]

    scenarios = client.get("/api/v1/simulations/scenarios", headers=_auth_headers(sec_tok)).json()
    assert len(scenarios) == 7

    for sc in scenarios:
        res = client.post(f"/api/v1/simulations/run/{sc['id']}", headers=_auth_headers(sec_tok))
        assert res.status_code == 200
        assert res.json()["detected"] is True
        assert res.json()["latency_ms"] >= 0

    dash = client.get("/api/v1/security/dashboard", headers=_auth_headers(sec_tok))
    assert dash.status_code == 200
    djson = dash.json()
    assert djson["total_patients"] >= 5
    assert djson["high_risk_alerts"] >= 5
    assert len(djson["trends"]) == 6
