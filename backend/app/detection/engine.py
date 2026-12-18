"""Explainable rule-based threat detection engine and risk scoring."""

import json
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any, Dict, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.models import (
    AccessLog,
    IncidentEvent,
    LoginAttempt,
    Notification,
    SecurityEvent,
    SecurityIncident,
    SecurityPolicy,
    User,
)

ALLOWED_EXTENSIONS = {".pdf", ".txt", ".png", ".jpg", ".jpeg", ".csv", ".json"}
SUSPICIOUS_RANSOM_EXTENSIONS = {".locked", ".enc", ".encrypted", ".crypted", ".ransom", ".locky"}
SYNTHETIC_RANSOM_MARKERS = [
    b"HOSPITALSHIELD_RANSOM_TEST",
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
]


def get_policy_map(db: Session) -> Dict[str, str]:
    rows = db.scalars(select(SecurityPolicy)).all()
    return {row.key: row.value for row in rows}


def get_int_policy(policies: Dict[str, str], key: str, default: int) -> int:
    try:
        return int(policies.get(key, default))
    except (ValueError, TypeError):
        return default


def emit_security_event(
    db: Session,
    *,
    category: str,
    risk_level: str,
    risk_score: int,
    detection_reason: str,
    recommended_response: str,
    user_id: Optional[int],
    source_ip: str = "127.0.0.1",
    metadata: Optional[Dict[str, Any]] = None,
    is_simulated: bool = False,
    auto_incident_on_critical: bool = True,
) -> SecurityEvent:
    """Persist a risk-scored SecurityEvent, notify Admin/Security Officer, and escalate Critical events."""
    ev = SecurityEvent(
        event_uid=f"evt_{uuid.uuid4().hex[:12]}",
        category=category,
        risk_level=risk_level,
        risk_score=risk_score,
        detection_reason=detection_reason,
        recommended_response=recommended_response,
        user_id=user_id,
        source_ip=source_ip,
        status="open",
        is_simulated=is_simulated,
        metadata_json=json.dumps(metadata or {}, sort_keys=True, default=str),
    )
    db.add(ev)
    db.flush()

    if risk_level in ("Medium", "High", "Critical"):
        for target_role in ("admin", "security_officer"):
            db.add(
                Notification(
                    target_role=target_role,
                    severity=risk_level,
                    title=f"[{risk_level}] {category.replace('_', ' ').title()}",
                    message=detection_reason,
                    event_id=ev.id,
                )
            )

    if auto_incident_on_critical and risk_level == "Critical":
        inc = SecurityIncident(
            incident_uid=f"inc_{uuid.uuid4().hex[:10]}",
            title=f"Critical Alert: {category.replace('_', ' ').title()}",
            severity="Critical",
            status="open",
            summary=detection_reason,
            investigation_notes="Auto-created from Critical rule detection; awaiting Security Officer triage.",
        )
        db.add(inc)
        db.flush()
        db.add(IncidentEvent(incident_id=inc.id, event_id=ev.id))

    return ev


def evaluate_login_security(
    db: Session,
    *,
    user: Optional[User],
    username_attempted: str,
    ip_address: str,
    user_agent: str,
    success: bool,
    failure_reason: Optional[str],
    simulated_phishing_flag: bool = False,
    is_simulated: bool = False,
) -> Optional[SecurityEvent]:
    """Evaluate authentication telemetry for brute force, deactivated accounts, and credential compromise."""
    policies = get_policy_map(db)
    max_failed = get_int_policy(policies, "max_failed_logins", 5)

    if user is not None and not user.is_active:
        return emit_security_event(
            db,
            category="deactivated_account_access",
            risk_level="High",
            risk_score=82,
            detection_reason=(
                f"Login attempted against deactivated former staff account '{username_attempted}' from {ip_address}."
            ),
            recommended_response="Confirm offboarding status, block source session/IP, and review recent account activity.",
            user_id=user.id,
            source_ip=ip_address,
            metadata={"username": username_attempted, "user_agent": user_agent},
            is_simulated=is_simulated,
        )

    if simulated_phishing_flag:
        return emit_security_event(
            db,
            category="phishing_credential_compromise",
            risk_level="High",
            risk_score=85,
            detection_reason=(
                f"Simulated credential-compromise / phishing indicator flagged on login for '{username_attempted}' from {ip_address}."
            ),
            recommended_response="Require password reset, revoke active sessions, verify MFA enrollment, and alert staff on phishing awareness.",
            user_id=user.id if user else None,
            source_ip=ip_address,
            metadata={"username": username_attempted, "indicator": "simulated_phishing"},
            is_simulated=True,
        )

    if not success:
        window_start = utc_now() - timedelta(minutes=15)
        recent_failures = db.scalar(
            select(func.count(LoginAttempt.id)).where(
                LoginAttempt.username_attempted == username_attempted,
                LoginAttempt.success.is_(False),
                LoginAttempt.attempted_at >= window_start,
            )
        ) or 0

        if recent_failures >= max_failed:
            return emit_security_event(
                db,
                category="brute_force_login",
                risk_level="Critical" if recent_failures >= max_failed + 2 else "High",
                risk_score=92 if recent_failures >= max_failed + 2 else 78,
                detection_reason=(
                    f"{recent_failures} failed login attempts detected for '{username_attempted}' within 15 minutes from {ip_address}."
                ),
                recommended_response="Keep temporary lockout active, inspect source IP, and notify account owner before unlocking.",
                user_id=user.id if user else None,
                source_ip=ip_address,
                metadata={"failed_count": recent_failures, "reason": failure_reason},
                is_simulated=is_simulated,
            )

    if success and user is not None and user.last_known_ip and user.last_known_ip != ip_address:
        return emit_security_event(
            db,
            category="unfamiliar_login_context",
            risk_level="Medium",
            risk_score=55,
            detection_reason=(
                f"Account '{user.username}' signed in from unfamiliar IP {ip_address} (previous: {user.last_known_ip})."
            ),
            recommended_response="Confirm whether staff member is working from an authorized workstation or VPN; enforce MFA.",
            user_id=user.id,
            source_ip=ip_address,
            metadata={"previous_ip": user.last_known_ip, "new_ip": ip_address},
            is_simulated=is_simulated,
        )

    return None


def evaluate_access_violation(
    db: Session,
    *,
    user: User,
    resource: str,
    reason: str,
    source_ip: str = "127.0.0.1",
    is_simulated: bool = False,
) -> SecurityEvent:
    """Record an insider/RBAC/IDOR unauthorized access attempt as a suspicious indicator for review."""
    return emit_security_event(
        db,
        category="unauthorized_access_attempt",
        risk_level="High",
        risk_score=76,
        detection_reason=(
            f"User '{user.username}' ({user.role.name}) attempted unauthorized access to {resource}: {reason}. "
            "Note: flagged as a suspicious indicator requiring Security Officer review."
        ),
        recommended_response="Review user role, patient assignment scope, and confirm whether access attempt was accidental or misuse.",
        user_id=user.id,
        source_ip=source_ip,
        metadata={"resource": resource, "role": user.role.name},
        is_simulated=is_simulated,
    )


def evaluate_bulk_download(
    db: Session,
    *,
    user: User,
    source_ip: str = "127.0.0.1",
    is_simulated: bool = False,
) -> Optional[SecurityEvent]:
    """Detect unusual volume of document downloads or record exports within a 10-minute window."""
    policies = get_policy_map(db)
    threshold = get_int_policy(policies, "bulk_download_threshold", 4)
    window_start = utc_now() - timedelta(minutes=10)
    recent_downloads = db.scalar(
        select(func.count(AccessLog.id)).where(
            AccessLog.user_id == user.id,
            AccessLog.action.in_(["download", "export"]),
            AccessLog.accessed_at >= window_start,
        )
    ) or 0

    if recent_downloads >= threshold:
        return emit_security_event(
            db,
            category="bulk_data_download",
            risk_level="Critical" if recent_downloads >= threshold + 3 else "High",
            risk_score=90 if recent_downloads >= threshold + 3 else 79,
            detection_reason=(
                f"Unusual download volume: '{user.username}' performed {recent_downloads} downloads/exports in 10 minutes "
                f"(policy threshold: {threshold}). Flagged for review."
            ),
            recommended_response="Temporarily suspend bulk export privileges, verify clinical justification with department head, and inspect downloaded IDs.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"download_count_10m": recent_downloads, "threshold": threshold},
            is_simulated=is_simulated,
        )
    return None


def evaluate_work_hours_access(
    db: Session,
    *,
    user: User,
    patient_id: int,
    source_ip: str = "127.0.0.1",
) -> Optional[SecurityEvent]:
    """Flag clinical access outside the user's normal work shift as a Low/Medium indicator."""
    policies = get_policy_map(db)
    if policies.get("work_hours_alert_enabled", "true").lower() != "true":
        return None
    hour = utc_now().hour
    if not (user.work_start_hour <= hour <= user.work_end_hour):
        return emit_security_event(
            db,
            category="off_hours_record_access",
            risk_level="Medium",
            risk_score=48,
            detection_reason=(
                f"Off-hours clinical access by '{user.username}' at UTC hour {hour:02d}:00 "
                f"(normal window {user.work_start_hour:02d}:00-{user.work_end_hour:02d}:00) for patient #{patient_id}. "
                "Suspicious indicator only—verify on-call schedule."
            ),
            recommended_response="Verify duty roster / emergency on-call assignment before treating as an incident.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"utc_hour": hour, "patient_id": patient_id},
        )
    return None


def inspect_uploaded_file(
    db: Session,
    *,
    user: User,
    filename: str,
    content: bytes,
    declared_mime: str,
    source_ip: str = "127.0.0.1",
    is_simulated: bool = False,
) -> tuple[bool, Optional[str], Optional[SecurityEvent]]:
    """
    Validate uploaded file against allowlist, suspicious ransomware test indicators, and magic bytes.
    Returns (is_safe, rejection_reason, security_event).
    Note: Extension/signature checks alone cannot reliably detect all real-world ransomware.
    """
    ext = Path(filename).suffix.lower()

    if ext in SUSPICIOUS_RANSOM_EXTENSIONS or any(marker in content for marker in SYNTHETIC_RANSOM_MARKERS):
        ev = emit_security_event(
            db,
            category="ransomware_malicious_file_indicator",
            risk_level="Critical",
            risk_score=96,
            detection_reason=(
                f"Suspicious ransomware/malicious test indicator detected in upload '{filename}' by '{user.username}'. "
                "File quarantined before storage."
            ),
            recommended_response="Isolate endpoint, verify encrypted backup integrity, and scan recent document versions.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"filename": filename, "extension": ext, "declared_mime": declared_mime},
            is_simulated=is_simulated,
        )
        return False, "File blocked and quarantined due to suspicious ransomware/test indicator.", ev

    if ext not in ALLOWED_EXTENSIONS:
        ev = emit_security_event(
            db,
            category="disallowed_file_upload",
            risk_level="Medium",
            risk_score=58,
            detection_reason=f"Blocked disallowed file extension '{ext or 'none'}' uploaded by '{user.username}'.",
            recommended_response="Confirm user intended to upload a supported clinical document format (PDF, image, CSV, TXT, JSON).",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"filename": filename, "extension": ext},
            is_simulated=is_simulated,
        )
        return False, f"File extension '{ext}' is not permitted.", ev

    # Basic magic-byte sanity checks for PDF and PNG/JPEG
    if ext == ".pdf" and not content.startswith(b"%PDF-"):
        return False, "File content does not match PDF header signature.", None
    if ext == ".png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, "File content does not match PNG header signature.", None
    if ext in (".jpg", ".jpeg") and not content.startswith(b"\xff\xd8\xff"):
        return False, "File content does not match JPEG header signature.", None

    return True, None, None
