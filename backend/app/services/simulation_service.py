"""Controlled local threat simulation scenarios for Module 8 (synthetic data only)."""

import time
from datetime import timedelta
from typing import Any, Dict, List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.detection.engine import (
    emit_security_event,
    evaluate_access_violation,
    evaluate_bulk_download,
    evaluate_login_security,
    inspect_uploaded_file,
)
from app.models import AccessLog, LoginAttempt, PatientRecord, SecurityEvent, User
from app.services.audit_service import write_audit_log

SCENARIOS = [
    {
        "id": "failed_logins",
        "title": "Repeated Failed Login Attempts (Brute Force)",
        "threat_category": "External — Credential Attack",
        "description": "Simulates 5 rapid failed logins against synthetic account 'dr_meera', triggering temporary lockout and brute-force detection.",
        "expected_risk": "High / Critical",
    },
    {
        "id": "receptionist_record_probe",
        "title": "Receptionist Unauthorized Medical Report Access",
        "threat_category": "Insider — Privilege Misuse",
        "description": "Simulates front-desk user 'recept_rahul' probing confidential cardiology diagnosis record #1.",
        "expected_risk": "High",
    },
    {
        "id": "bulk_download",
        "title": "Staff Account Bulk Document Download",
        "threat_category": "Insider / Exfiltration",
        "description": "Simulates 'nurse_priya' downloading 5 patient documents within seconds, exceeding the policy threshold.",
        "expected_risk": "High / Critical",
    },
    {
        "id": "mass_file_ransomware",
        "title": "Suspicious Mass File Modification & Ransomware Indicator",
        "threat_category": "External — Ransomware Simulation",
        "description": "Simulates suspicious '.locked' upload with synthetic test marker plus simulated tampering on synthetic record #1 (recoverable via Backup & Recovery).",
        "expected_risk": "Critical",
    },
    {
        "id": "unauthorized_record_mod",
        "title": "Unauthorized Record / Audit Tamper Attempt",
        "threat_category": "Insider — Tampering",
        "description": "Simulates an unauthorized user attempting to modify a diagnosis and delete audit trail sequence #1.",
        "expected_risk": "Critical",
    },
    {
        "id": "deactivated_account_access",
        "title": "Deactivated Former Employee Login Attempt",
        "threat_category": "Insider — Stale Account Probe",
        "description": "Simulates login attempt on deactivated account 'former_rohan'.",
        "expected_risk": "High",
    },
    {
        "id": "phishing_compromise",
        "title": "Simulated Phishing Credential Compromise",
        "threat_category": "External — Phishing Indicator",
        "description": "Simulates an anomalous login flagged with a synthetic phishing-compromise warning for awareness and session review.",
        "expected_risk": "High",
    },
]


def list_scenarios() -> List[Dict[str, str]]:
    return SCENARIOS


def run_simulation(
    db: Session,
    *,
    scenario_id: str,
    actor_user_id: int,
    request_id: str,
    session_id: str | None,
) -> Dict[str, Any]:
    """Execute one controlled local simulation on synthetic data and measure detection latency."""
    start = time.perf_counter()
    events: List[SecurityEvent] = []
    details: Dict[str, Any] = {}

    if scenario_id == "failed_logins":
        target = db.scalar(select(User).where(User.username == "dr_meera"))
        for _ in range(5):
            db.add(
                LoginAttempt(
                    username_attempted="dr_meera",
                    user_id=target.id if target else None,
                    ip_address="198.51.100.44",
                    user_agent="SimLab-BruteProbe/1.0",
                    success=False,
                    failure_reason="invalid_password_simulated",
                )
            )
        db.flush()
        if target:
            target.failed_login_count += 5
            target.locked_until = utc_now() + timedelta(minutes=15)
        ev = evaluate_login_security(
            db,
            user=target,
            username_attempted="dr_meera",
            ip_address="198.51.100.44",
            user_agent="SimLab-BruteProbe/1.0",
            success=False,
            failure_reason="invalid_password_simulated",
            is_simulated=True,
        )
        if ev:
            events.append(ev)
        details = {"target_account": "dr_meera", "simulated_failures": 5, "locked_minutes": 15}

    elif scenario_id == "receptionist_record_probe":
        recept = db.scalar(select(User).where(User.username == "recept_rahul"))
        if recept:
            ev = evaluate_access_violation(
                db,
                user=recept,
                resource="patient:1/medical_report",
                reason="Receptionist attempted to read confidential clinical diagnosis & lab report",
                source_ip="10.20.1.15",
                is_simulated=True,
            )
            events.append(ev)
            db.add(
                AccessLog(
                    user_id=recept.id,
                    patient_id=1,
                    record_id=1,
                    action="denied",
                    ip_address="10.20.1.15",
                    session_id=session_id,
                )
            )
        details = {"actor": "recept_rahul", "target_resource": "patient:1/medical_report", "http_enforced": 403}

    elif scenario_id == "bulk_download":
        nurse = db.scalar(select(User).where(User.username == "nurse_priya"))
        if nurse:
            for idx in range(5):
                db.add(
                    AccessLog(
                        user_id=nurse.id,
                        patient_id=1,
                        record_id=1,
                        action="download",
                        ip_address="10.20.2.33",
                        session_id=session_id,
                    )
                )
            db.flush()
            ev = evaluate_bulk_download(db, user=nurse, source_ip="10.20.2.33", is_simulated=True)
            if ev:
                events.append(ev)
        details = {"actor": "nurse_priya", "simulated_downloads": 5}

    elif scenario_id == "mass_file_ransomware":
        actor = db.get(User, actor_user_id)
        if actor:
            _ok, _reason, ev_file = inspect_uploaded_file(
                db,
                user=actor,
                filename="cardiology_batch_export.pdf.locked",
                content=b"HOSPITALSHIELD_RANSOM_TEST synthetic ransom payload",
                declared_mime="application/octet-stream",
                source_ip="10.20.9.99",
                is_simulated=True,
            )
            if ev_file:
                events.append(ev_file)
            ev_mass = emit_security_event(
                db,
                category="mass_file_modification",
                risk_level="Critical",
                risk_score=98,
                detection_reason=(
                    "Simulated mass file renaming/modification spike (12 files renamed to .locked in 4s). "
                    "Synthetic record #1 marked compromised for backup recovery demonstration."
                ),
                recommended_response="Verify isolated encrypted backups and execute Admin Backup & Recovery restore.",
                user_id=actor.id,
                source_ip="10.20.9.99",
                metadata={"renamed_count": 12, "target_record_id": 1},
                is_simulated=True,
            )
            events.append(ev_mass)
            rec = db.get(PatientRecord, 1)
            if rec and "[RANSOMWARE-SIMULATED-CORRUPTION]" not in rec.treatment_notes:
                rec.treatment_notes = "[RANSOMWARE-SIMULATED-CORRUPTION] " + rec.treatment_notes
        details = {"quarantined_file": "cardiology_batch_export.pdf.locked", "affected_record_id": 1}

    elif scenario_id == "unauthorized_record_mod":
        recept = db.scalar(select(User).where(User.username == "recept_rahul"))
        if recept:
            ev1 = evaluate_access_violation(
                db,
                user=recept,
                resource="patient_records:1 (PATCH)",
                reason="Unauthorized attempt to alter clinical diagnosis without Doctor privileges",
                source_ip="10.20.1.15",
                is_simulated=True,
            )
            ev2 = emit_security_event(
                db,
                category="audit_log_tamper_attempt",
                risk_level="Critical",
                risk_score=99,
                detection_reason="Blocked attempt to DELETE audit_logs sequence #1 (tamper-evident chain protection triggered).",
                recommended_response="Verify audit hash chain immediately and escalate to Hospital Administrator.",
                user_id=recept.id,
                source_ip="10.20.1.15",
                metadata={"attempted_endpoint": "DELETE /api/v1/audit/logs/1"},
                is_simulated=True,
            )
            events.extend([ev1, ev2])
        details = {"blocked_actions": ["PATCH /records/1", "DELETE /audit/logs/1"]}

    elif scenario_id == "deactivated_account_access":
        former = db.scalar(select(User).where(User.username == "former_rohan"))
        db.add(
            LoginAttempt(
                username_attempted="former_rohan",
                user_id=former.id if former else None,
                ip_address="203.0.113.77",
                user_agent="SimLab-Client/1.0",
                success=False,
                failure_reason="account_deactivated",
            )
        )
        ev = evaluate_login_security(
            db,
            user=former,
            username_attempted="former_rohan",
            ip_address="203.0.113.77",
            user_agent="SimLab-Client/1.0",
            success=False,
            failure_reason="account_deactivated",
            is_simulated=True,
        )
        if ev:
            events.append(ev)
        details = {"deactivated_account": "former_rohan", "source_ip": "203.0.113.77"}

    elif scenario_id == "phishing_compromise":
        target = db.scalar(select(User).where(User.username == "dr_vikram"))
        ev = evaluate_login_security(
            db,
            user=target,
            username_attempted="dr_vikram",
            ip_address="198.51.100.200",
            user_agent="Unfamiliar-Browser/9.0",
            success=True,
            failure_reason=None,
            simulated_phishing_flag=True,
            is_simulated=True,
        )
        if ev:
            events.append(ev)
        details = {"account": "dr_vikram", "indicator": "simulated_phishing_compromise"}

    else:
        raise ValueError(f"Unknown simulation scenario '{scenario_id}'.")

    write_audit_log(
        db,
        user_id=actor_user_id,
        action=f"simulation.run.{scenario_id}",
        resource_type="simulation",
        resource_id=scenario_id,
        result="success",
        session_id=session_id,
        request_id=request_id,
        details={"events_created": len(events), **details},
    )
    db.commit()

    latency_ms = round((time.perf_counter() - start) * 1000.0, 2)
    scenario_meta = next(s for s in SCENARIOS if s["id"] == scenario_id)
    return {
        "scenario_id": scenario_id,
        "title": scenario_meta["title"],
        "detected": len(events) > 0,
        "latency_ms": latency_ms,
        "events": events,
        "details": details,
    }
