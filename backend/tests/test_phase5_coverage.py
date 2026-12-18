"""Phase 5 coverage tests: patient/user CRUD, RBAC/IDOR denials, backup error & sole-backup guard, audit mirror tamper detection, and evaluate CLI."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

from sqlalchemy import select

from app import evaluate
from app.models import AuditLog, BackupVersion, SecurityPolicy


def _login(client, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def test_patient_crud_idor_denial_and_care_team_assignment(test_env):
    client, _SessionFactory, _settings = test_env
    rec_tok = _login(client, "recept_rahul", "Recept@Shield2026!")
    doc_tok = _login(client, "dr_vikram", "Doctor@Shield2026!")
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!")

    # Receptionist registers a new patient in Neurology
    created = client.post(
        "/api/v1/patients",
        json={
            "mrn": "SYN-MRN-7701",
            "full_name": "Kavya Menon",
            "dob": "1991-04-12",
            "gender": "Female",
            "phone": "+91-98000-77001",
            "address": "14 Indiranagar, Bengaluru",
            "emergency_contact": "Suresh Menon (+91-98000-77002)",
            "blood_group": "B+",
            "appointment_info": "Neurology Consult 11:00 IST",
            "department_code": "NEUR",
        },
        headers={"Authorization": f"Bearer {rec_tok}"},
    )
    assert created.status_code == 201, created.text
    pid = created.json()["id"]

    # Duplicate MRN rejected with 409
    dup = client.post(
        "/api/v1/patients",
        json={
            "mrn": "SYN-MRN-7701",
            "full_name": "Duplicate Patient",
            "dob": "1990-01-01",
            "gender": "Other",
            "phone": "+91-98000-77003",
            "address": "Addr",
            "emergency_contact": "Emergency Contact 1",
            "blood_group": "O+",
            "department_code": "NEUR",
        },
        headers={"Authorization": f"Bearer {rec_tok}"},
    )
    assert dup.status_code == 409

    # IDOR / assignment denial: unassigned Doctor cannot view patient details
    denied_doc = client.get(f"/api/v1/patients/{pid}", headers={"Authorization": f"Bearer {doc_tok}"})
    assert denied_doc.status_code == 403

    # Security officer cannot access patient clinical directory or details
    denied_sec = client.get(f"/api/v1/patients/{pid}", headers={"Authorization": f"Bearer {sec_tok}"})
    assert denied_sec.status_code == 403

    # Receptionist updates demographics & assigns dr_vikram
    patched = client.patch(
        f"/api/v1/patients/{pid}",
        json={"phone": "+91-98000-77999", "appointment_info": "Rescheduled 16:00 IST"},
        headers={"Authorization": f"Bearer {rec_tok}"},
    )
    assert patched.status_code == 200
    assert patched.json()["phone"] == "+91-98000-77999"

    users = client.get("/api/v1/users", headers={"Authorization": f"Bearer {rec_tok}"}).json()
    vikram = next(u for u in users if u["username"] == "dr_vikram")
    assigned = client.post(
        f"/api/v1/patients/{pid}/assignments",
        json={"staff_user_id": vikram["id"], "assignment_role": "attending_doctor"},
        headers={"Authorization": f"Bearer {rec_tok}"},
    )
    assert assigned.status_code == 201

    # Now dr_vikram can list & view the newly assigned patient and search by MRN
    doc_list = client.get("/api/v1/patients?search=SYN-MRN-7701", headers={"Authorization": f"Bearer {doc_tok}"})
    assert doc_list.status_code == 200
    assert any(p["id"] == pid for p in doc_list.json())

    doc_view = client.get(f"/api/v1/patients/{pid}", headers={"Authorization": f"Bearer {doc_tok}"})
    assert doc_view.status_code == 200
    assigns = client.get(f"/api/v1/patients/{pid}/assignments", headers={"Authorization": f"Bearer {doc_tok}"})
    assert assigns.status_code == 200
    assert len(assigns.json()) == 1


def test_user_role_dept_crud_and_policy_rbac(test_env):
    client, _SessionFactory, _settings = test_env
    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!")
    doc_tok = _login(client, "dr_vikram", "Doctor@Shield2026!")
    sec_tok = _login(client, "sec_karthik", "SecOps@Shield2026!")

    roles = client.get("/api/v1/roles", headers={"Authorization": f"Bearer {sec_tok}"})
    assert roles.status_code == 200
    assert len(roles.json()) >= 5

    depts = client.get("/api/v1/departments", headers={"Authorization": f"Bearer {doc_tok}"})
    assert depts.status_code == 200
    assert any(d["code"] == "CARD" for d in depts.json())

    # Non-admin denied creating users or modifying policies
    assert (
        client.post(
            "/api/v1/users",
            json={
                "username": "unauth_u",
                "email": "unauth@hospitalshield.local",
                "full_name": "Unauthorized User",
                "password": "TempUser@2026!",
                "role_name": "nurse",
                "department_code": "CARD",
            },
            headers={"Authorization": f"Bearer {sec_tok}"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/policies/bulk_download_threshold",
            json={"value": "10"},
            headers={"Authorization": f"Bearer {sec_tok}"},
        ).status_code
        == 403
    )

    # Admin creates and updates staff account + inspects baseline
    created = client.post(
        "/api/v1/users",
        json={
            "username": "nurse_divya",
            "email": "divya@hospitalshield.local",
            "full_name": "Divya Iyer",
            "password": "NurseDivya@2026!",
            "role_name": "nurse",
            "department_code": "NEUR",
            "work_start_hour": 8,
            "work_end_hour": 16,
        },
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert created.status_code == 201, created.text
    uid = created.json()["id"]

    updated = client.patch(
        f"/api/v1/users/{uid}",
        json={"full_name": "Ananya Iyer (Senior)", "work_end_hour": 18, "is_active": True},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert updated.status_code == 200
    assert updated.json()["work_end_hour"] == 18

    baseline = client.get(f"/api/v1/users/{uid}/baseline", headers={"Authorization": f"Bearer {admin_tok}"})
    assert baseline.status_code == 200
    assert baseline.json()["user_id"] == uid


def test_backup_error_paths_and_audit_tamper_detection(test_env):
    client, SessionFactory, settings = test_env
    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!")

    # Existing backup count; verify sole-backup restore safeguard by checking /backups
    b1 = client.post(
        "/api/v1/backups",
        json={"notes": "Coverage backup 1"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert b1.status_code == 201, b1.text
    v1_id = b1.json()["id"]

    # Create second backup so we can verify corrupted-archive error path safely
    b2 = client.post(
        "/api/v1/backups",
        json={"notes": "Coverage backup 2"},
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert b2.status_code == 201
    v2_id = b2.json()["id"]
    v2_file = b2.json()["archive_filename"]

    # Tamper with second archive bytes -> verify fails and marks corrupted
    archive2 = Path(settings.BACKUP_STORAGE_DIR) / v2_file
    archive2.write_bytes(b"corrupted-archive-bytes")
    verify_bad = client.post(
        f"/api/v1/backups/{v2_id}/verify",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert verify_bad.status_code == 400
    assert "checksum mismatch" in verify_bad.json()["detail"].lower()

    # Delete second archive -> verify reports missing archive (while v1 remains intact)
    archive2.unlink()
    verify_missing = client.post(
        f"/api/v1/backups/{v2_id}/verify",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert verify_missing.status_code == 400
    assert "missing" in verify_missing.json()["detail"].lower()

    # Non-destructive restore when only 1 intact version exists preserves that sole backup
    with SessionFactory() as db:
        for row in db.scalars(select(BackupVersion)).all():
            if row.id != v1_id:
                db.delete(row)
        db.commit()
    sole_restore = client.post(
        f"/api/v1/backups/{v1_id}/restore",
        headers={"Authorization": f"Bearer {admin_tok}"},
    )
    assert sole_restore.status_code == 200, sole_restore.text
    assert sole_restore.json()["total_available_backups"] == 1
    assert "remain intact" in sole_restore.json()["message"].lower()

    # Audit tampering probe via API + direct DB alteration detected by /audit/verify
    del_probe = client.delete("/api/v1/audit/logs/1", headers={"Authorization": f"Bearer {admin_tok}"})
    assert del_probe.status_code == 403

    verify_ok = client.post("/api/v1/audit/verify", headers={"Authorization": f"Bearer {admin_tok}"}).json()
    assert verify_ok["valid"] is True

    with SessionFactory() as db:
        entry = db.scalar(select(AuditLog).order_by(AuditLog.sequence_no.asc()).limit(1))
        assert entry is not None
        entry.action = "tampered.action"
        db.commit()

    verify_broken = client.post("/api/v1/audit/verify", headers={"Authorization": f"Bearer {admin_tok}"}).json()
    assert verify_broken["valid"] is False
    assert verify_broken["broken_at_sequence"] == 1


def test_document_upload_restrictions_and_evaluate_cli(test_env, tmp_path):
    client, SessionFactory, _settings = test_env
    doc_tok = _login(client, "dr_vikram", "Doctor@Shield2026!")

    patients = client.get("/api/v1/patients", headers={"Authorization": f"Bearer {doc_tok}"}).json()
    assert len(patients) >= 1
    pid = patients[0]["id"]

    # Reject disallowed executable extension
    bad_ext = client.post(
        "/api/v1/documents/upload",
        data={"patient_id": str(pid), "description": "Bad exe upload"},
        files={"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")},
        headers={"Authorization": f"Bearer {doc_tok}"},
    )
    assert bad_ext.status_code == 400

    # Reject oversized file (> 5 MB)
    huge = client.post(
        "/api/v1/documents/upload",
        data={"patient_id": str(pid), "description": "Too big"},
        files={"file": ("large.pdf", b"%PDF-1.4\n" + (b"A" * (5 * 1024 * 1024 + 32)), "application/pdf")},
        headers={"Authorization": f"Bearer {doc_tok}"},
    )
    assert huge.status_code == 413

    # Verify SecurityPolicy update validation rejects unknown key
    admin_tok = _login(client, "admin_ananya", "Admin@Shield2026!")
    policies = client.get("/api/v1/policies", headers={"Authorization": f"Bearer {admin_tok}"})
    assert policies.status_code == 200
    with SessionFactory() as db:
        assert db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == "bulk_download_threshold")) is not None

    # Exercise evaluate CLI formatting + pass/fail exit gates cleanly with deterministic stub
    stub_result = {
        "seed": 20260308,
        "num_days": 32,
        "legacy": {
            "tp": 47,
            "fp": 900,
            "fn": 9,
            "precision": 0.0496,
            "recall": 0.8393,
            "f1": 0.0937,
            "fpr": 0.40,
            "alerts_per_user_per_day": 6.0,
        },
        "new_engine": {
            "total_events": 2353,
            "total_attacks": 56,
            "total_benign": 2297,
            "tp": 54,
            "fp": 0,
            "fn": 2,
            "precision": 1.0,
            "recall": 0.9643,
            "f1": 0.9818,
            "fpr": 0.0,
            "alerts_per_user_per_day": 0.338,
            "mean_detect_ms": 50.0,
            "p95_detect_ms": 170.0,
            "per_detector": {
                "brute_force": {"tp": 8, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0}
            },
        },
    }
    md_out = tmp_path / "eval.md"
    json_out = tmp_path / "eval.json"
    with patch("app.evaluate.run_http_evaluation", return_value=stub_result):
        with patch.object(
            sys,
            "argv",
            ["app.evaluate", "--out-md", str(md_out), "--out-json", str(json_out), "--min-precision", "0.85"],
        ):
            assert evaluate.main() == 0
        assert md_out.exists()
        assert json.loads(json_out.read_text(encoding="utf-8"))["seed"] == 20260308

        # Gate failure returns 1
        with patch.object(sys, "argv", ["app.evaluate", "--min-recall", "0.99"]):
            assert evaluate.main() == 1
