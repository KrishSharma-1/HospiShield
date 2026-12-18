"""Weighted, explainable threat detection engine with deduplication, entropy checks, and kill-chain correlation."""

from __future__ import annotations

import json
import math
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import utc_now
from app.detection.baselines import (
    build_unusual_summary,
    check_ip_against_baseline,
    compute_volume_zscore,
    get_or_create_baseline,
    has_active_break_glass,
    has_active_roster_exception,
    ip_subnet,
    is_within_shift,
    to_hospital_local,
    update_baseline_from_activity,
)
from app.models import (
    AccessLog,
    AuditLog,
    IncidentEvent,
    LoginAttempt,
    Notification,
    SecurityEvent,
    SecurityIncident,
    SecurityPolicy,
    User,
    UserSession,
)
from app.services.notification_service import dispatch_external_alert

ALLOWED_EXTENSIONS = {".pdf", ".txt", ".png", ".jpg", ".jpeg", ".csv", ".json"}
SUSPICIOUS_RANSOM_EXTENSIONS = {".locked", ".enc", ".encrypted", ".crypted", ".ransom", ".locky"}
SYNTHETIC_RANSOM_MARKERS = [
    b"HOSPITALSHIELD_RANSOM_TEST",
    b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
]

DEFAULT_WEIGHTS: Dict[str, int] = {
    "weight_new_ip": 15,
    "weight_off_hours": 20,
    "weight_outside_assignment": 30,
    "weight_volume_zscore": 25,
    "weight_privileged_burst": 25,
    "weight_sensitive_record": 20,
    "weight_mfa_failure": 25,
    "weight_impossible_travel": 35,
    "weight_password_spray": 45,
    "weight_brute_force": 45,
    "weight_deactivated_account": 50,
    "weight_phishing": 50,
    "weight_ransomware_heuristic": 60,
    "weight_audit_tamper": 75,
}

KILL_CHAIN_STAGE: Dict[str, tuple[int, str]] = {
    "brute_force_login": (1, "Initial Access / Credential Attack"),
    "password_spraying": (1, "Initial Access / Password Spraying"),
    "deactivated_account_access": (1, "Initial Access / Stale Account Probe"),
    "repeated_mfa_failures": (1, "Initial Access / MFA Bypass Attempt"),
    "phishing_credential_compromise": (1, "Initial Access / Credential Compromise"),
    "unfamiliar_login_context": (1, "Initial Access / Anomalous Context"),
    "rapid_ip_change_impossible_travel": (2, "Lateral / Impossible Travel"),
    "unauthorized_access_attempt": (2, "Privilege Abuse / Unauthorized Access"),
    "off_hours_record_access": (2, "Collection / Off-Hours Access"),
    "sensitive_record_anomaly": (2, "Collection / Sensitive Record Anomaly"),
    "privileged_action_burst": (2, "Privilege Escalation / Action Burst"),
    "mass_record_viewing": (3, "Exfiltration / Mass Record Viewing"),
    "bulk_data_download": (3, "Exfiltration / Bulk Download"),
    "mass_file_modification": (3, "Impact / Mass File Modification"),
    "ransomware_malicious_file_indicator": (3, "Impact / Ransomware Heuristic"),
    "audit_log_tamper_attempt": (3, "Defense Evasion / Audit Tamper"),
}


def get_policy_map(db: Session) -> Dict[str, str]:
    rows = db.scalars(select(SecurityPolicy)).all()
    return {row.key: row.value for row in rows}


def get_int_policy(policies: Dict[str, str], key: str, default: int) -> int:
    try:
        return int(policies.get(key, default))
    except (ValueError, TypeError):
        return default


def get_float_policy(policies: Dict[str, str], key: str, default: float) -> float:
    try:
        return float(policies.get(key, default))
    except (ValueError, TypeError):
        return default


def shannon_entropy(data: bytes) -> float:
    """Calculate Shannon entropy in bits/byte (0.0 to 8.0)."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    entropy = 0.0
    for cnt in counts.values():
        p = cnt / total
        entropy -= p * math.log2(p)
    return entropy


def score_to_risk_level(score: int, policies: Dict[str, str]) -> str:
    crit = get_int_policy(policies, "risk_threshold_critical", 90)
    high = get_int_policy(policies, "risk_threshold_high", 70)
    med = get_int_policy(policies, "risk_threshold_medium", 45)
    if score >= crit:
        return "Critical"
    if score >= high:
        return "High"
    if score >= med:
        return "Medium"
    return "Low"


def compute_weighted_risk(
    factors: List[Dict[str, Any]],
    policies: Dict[str, str],
) -> tuple[int, str, List[Dict[str, Any]]]:
    """Compute clamped 0..100 risk score and severity from named weighted factors."""
    enriched: List[Dict[str, Any]] = []
    total = 0
    for item in factors:
        policy_key = f"weight_{item['factor']}"
        default_w = DEFAULT_WEIGHTS.get(policy_key, int(item.get("default_weight", 15)))
        weight = get_int_policy(policies, policy_key, default_w)
        total += weight
        enriched.append({"factor": item["factor"], "weight": weight, "detail": item["detail"]})
    clamped = max(0, min(100, total))
    return clamped, score_to_risk_level(clamped, policies), enriched


def _aware(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt


def _correlate_into_incident(db: Session, event: SecurityEvent, at_time: datetime) -> None:
    """Group related multi-stage kill-chain events (or Critical stage-3 alerts) into one incident."""
    stage_num, stage_label = KILL_CHAIN_STAGE.get(event.category, (2, event.category))
    window_start = _aware(at_time) - timedelta(minutes=30)

    # Check open/investigating incident for same user
    open_inc: Optional[SecurityIncident] = None
    if event.user_id is not None:
        candidates = db.scalars(
            select(SecurityIncident).where(
                SecurityIncident.primary_user_id == event.user_id,
                SecurityIncident.status.in_(["open", "investigating"]),
            )
        ).all()
        for cand in candidates:
            if _aware(cand.updated_at) >= window_start:
                open_inc = cand
                break

    if open_inc is not None:
        try:
            timeline = json.loads(open_inc.timeline_json)
            if not isinstance(timeline, list):
                timeline = []
        except json.JSONDecodeError:
            timeline = []

        if not any(t.get("event_uid") == event.event_uid for t in timeline):
            timeline.append(
                {
                    "timestamp": _aware(at_time).isoformat(),
                    "stage": stage_num,
                    "stage_label": stage_label,
                    "event_uid": event.event_uid,
                    "category": event.category,
                    "risk_level": event.risk_level,
                    "risk_score": event.risk_score,
                }
            )
            open_inc.timeline_json = json.dumps(timeline, sort_keys=True)
            if event.risk_level == "Critical":
                open_inc.severity = "Critical"
            elif event.risk_level == "High" and open_inc.severity in ("Low", "Medium"):
                open_inc.severity = "High"
            existing_link = db.scalar(
                select(IncidentEvent).where(
                    IncidentEvent.incident_id == open_inc.id, IncidentEvent.event_id == event.id
                )
            )
            if not existing_link:
                db.add(IncidentEvent(incident_id=open_inc.id, event_id=event.id))
            open_inc.updated_at = _aware(at_time)
        return

    # Check if user has prior distinct kill-chain stages in the 30-min window or this is Critical
    recent_user_events: List[SecurityEvent] = []
    if event.user_id is not None:
        recent_user_events = list(
            db.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.user_id == event.user_id,
                    SecurityEvent.detected_at >= window_start,
                )
            ).all()
        )
    else:
        recent_user_events = [event]

    distinct_stages = {KILL_CHAIN_STAGE.get(e.category, (2, e.category))[0] for e in recent_user_events}
    should_create = event.risk_level == "Critical" or len(distinct_stages) >= 2
    if not should_create:
        return

    timeline_entries = [
        {
            "timestamp": _aware(e.detected_at).isoformat(),
            "stage": KILL_CHAIN_STAGE.get(e.category, (2, e.category))[0],
            "stage_label": KILL_CHAIN_STAGE.get(e.category, (2, e.category))[1],
            "event_uid": e.event_uid,
            "category": e.category,
            "risk_level": e.risk_level,
            "risk_score": e.risk_score,
        }
        for e in sorted(recent_user_events, key=lambda x: _aware(x.detected_at))
    ]
    sev_order = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}
    max_sev = max((e.risk_level for e in recent_user_events), key=lambda s: sev_order.get(s, 1))
    title = (
        f"Correlated Kill-Chain Incident ({len(distinct_stages)} stages)"
        if len(distinct_stages) >= 2
        else f"Critical Alert: {event.category.replace('_', ' ').title()}"
    )
    inc = SecurityIncident(
        incident_uid=f"inc_{uuid.uuid4().hex[:10]}",
        title=title,
        severity=max_sev,
        status="open",
        primary_user_id=event.user_id,
        summary=event.detection_reason,
        investigation_notes="Correlated by HospitalShield detection engine; awaiting analyst triage.",
        timeline_json=json.dumps(timeline_entries, sort_keys=True),
    )
    db.add(inc)
    db.flush()
    for e in recent_user_events:
        db.add(IncidentEvent(incident_id=inc.id, event_id=e.id))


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
    risk_factors: Optional[List[Dict[str, Any]]] = None,
    unusual_summary: str = "",
    is_simulated: bool = False,
    auto_incident_on_critical: bool = True,
    at_time: Optional[datetime] = None,
) -> SecurityEvent:
    """
    Persist or deduplicate a weighted SecurityEvent within cooldown, notify analysts,
    and correlate multi-stage or Critical events into an incident.
    """
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    cooldown_mins = get_int_policy(policies, "dedup_cooldown_minutes", 10)
    cooldown_cutoff = now - timedelta(minutes=cooldown_mins)

    # Deduplicate same (user_id or source_ip, category) within cooldown window
    dup_stmt = select(SecurityEvent).where(
        SecurityEvent.category == category,
        SecurityEvent.status.in_(["open", "acknowledged"]),
        SecurityEvent.is_simulated.is_(is_simulated),
    )
    if user_id is not None:
        dup_stmt = dup_stmt.where(SecurityEvent.user_id == user_id)
    else:
        dup_stmt = dup_stmt.where(SecurityEvent.user_id.is_(None), SecurityEvent.source_ip == source_ip)

    existing_candidates = db.scalars(dup_stmt.order_by(SecurityEvent.last_seen_at.desc())).all()
    for cand in existing_candidates:
        if _aware(cand.last_seen_at) >= cooldown_cutoff:
            cand.occurrence_count += 1
            cand.last_seen_at = now
            if risk_score > cand.risk_score:
                cand.risk_score = risk_score
                cand.risk_level = risk_level
                cand.detection_reason = detection_reason
            if risk_factors:
                cand.risk_factors_json = json.dumps(risk_factors, sort_keys=True)
            if unusual_summary:
                cand.unusual_summary = unusual_summary
            db.flush()
            if auto_incident_on_critical:
                _correlate_into_incident(db, cand, now)
            return cand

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
        risk_factors_json=json.dumps(risk_factors or [], sort_keys=True),
        unusual_summary=unusual_summary,
        occurrence_count=1,
        detected_at=now,
        last_seen_at=now,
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

    if risk_level in ("High", "Critical"):
        dispatch_external_alert(
            title=f"[{risk_level}] {category.replace('_', ' ').title()}",
            severity=risk_level,
            message=detection_reason,
        )

    if auto_incident_on_critical:
        _correlate_into_incident(db, ev, now)

    return ev


def _contextual_factors(
    db: Session,
    *,
    user: Optional[User],
    ip_address: str,
    at_time: Optional[datetime] = None,
    patient_id: Optional[int] = None,
    department_id: Optional[int] = None,
) -> tuple[List[Dict[str, Any]], str]:
    """Compute contextual behavioural factors (new_ip, off_hours) and 'unusual?' summary."""
    factors: List[Dict[str, Any]] = []
    if user is None:
        return factors, f"Unknown account targeted from IP {ip_address}"

    baseline = get_or_create_baseline(db, user)
    now = _aware(at_time or utc_now())
    local_dt = to_hospital_local(now)
    if not check_ip_against_baseline(baseline, ip_address):
        factors.append({"factor": "new_ip", "detail": f"IP {ip_address} ({ip_subnet(ip_address)}) not in user baseline"})
    if not is_within_shift(user.work_start_hour, user.work_end_hour, local_dt.hour):
        if not has_active_roster_exception(db, user.id, now):
            factors.append(
                {
                    "factor": "off_hours",
                    "detail": f"Local hour {local_dt.strftime('%H:%M')} outside shift {user.work_start_hour:02d}-{user.work_end_hour:02d}",
                }
            )
    unusual = build_unusual_summary(
        user=user,
        baseline=baseline,
        ip_address=ip_address,
        at_time=now,
        patient_id=patient_id,
        department_id=department_id,
    )
    return factors, unusual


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
    at_time: Optional[datetime] = None,
) -> Optional[SecurityEvent]:
    """Evaluate authentication telemetry: deactivated account, brute force, password spray, impossible travel, new IP."""
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    max_failed = get_int_policy(policies, "max_failed_logins", 5)
    spray_thresh = get_int_policy(policies, "password_spray_user_threshold", 5)
    ctx_factors, unusual = _contextual_factors(db, user=user, ip_address=ip_address, at_time=now)

    if user is not None and not user.is_active:
        factors = [{"factor": "deactivated_account", "detail": f"Deactivated account '{username_attempted}'"}] + ctx_factors
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="deactivated_account_access",
            risk_level=level,
            risk_score=score,
            detection_reason=f"Login attempted against deactivated staff account '{username_attempted}' from {ip_address}.",
            recommended_response="Confirm offboarding status, block source IP, and review recent account activity.",
            user_id=user.id,
            source_ip=ip_address,
            metadata={"username": username_attempted, "user_agent": user_agent},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )

    if simulated_phishing_flag:
        factors = [{"factor": "phishing", "detail": "Simulated credential compromise indicator"}] + ctx_factors
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="phishing_credential_compromise",
            risk_level=level,
            risk_score=score,
            detection_reason=f"Simulated credential compromise indicator for '{username_attempted}' from {ip_address}.",
            recommended_response="Force password reset, revoke sessions, and verify MFA enrollment.",
            user_id=user.id if user else None,
            source_ip=ip_address,
            metadata={"username": username_attempted},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=True,
            at_time=now,
        )

    if not success:
        window_start = now - timedelta(minutes=15)
        recent_failures = db.scalar(
            select(func.count(LoginAttempt.id)).where(
                LoginAttempt.username_attempted == username_attempted,
                LoginAttempt.success.is_(False),
                LoginAttempt.attempted_at >= window_start,
            )
        ) or 0

        # Password spraying / credential stuffing: many distinct usernames from same IP
        distinct_users = db.scalar(
            select(func.count(func.distinct(LoginAttempt.username_attempted))).where(
                LoginAttempt.ip_address == ip_address,
                LoginAttempt.success.is_(False),
                LoginAttempt.attempted_at >= window_start,
            )
        ) or 0

        if distinct_users >= spray_thresh:
            factors = [
                {"factor": "password_spray", "detail": f"{distinct_users} distinct usernames targeted from {ip_address} in 15m"}
            ]
            score, level, enriched = compute_weighted_risk(factors, policies)
            return emit_security_event(
                db,
                category="password_spraying",
                risk_level=level,
                risk_score=score,
                detection_reason=(
                    f"Password spraying / credential stuffing detected from {ip_address}: "
                    f"{distinct_users} distinct accounts failed in 15 minutes."
                ),
                recommended_response="Block or rate-limit source IP at edge and check targeted accounts for compromise.",
                user_id=None,
                source_ip=ip_address,
                metadata={"distinct_usernames": distinct_users, "last_username": username_attempted},
                risk_factors=enriched,
                unusual_summary=f"IP {ip_address} sprayed {distinct_users} accounts",
                is_simulated=is_simulated,
                at_time=now,
            )

        if recent_failures >= max_failed:
            factors = [
                {"factor": "brute_force", "detail": f"{recent_failures} failures on '{username_attempted}' in 15m"}
            ] + ctx_factors
            score, level, enriched = compute_weighted_risk(factors, policies)
            return emit_security_event(
                db,
                category="brute_force_login",
                risk_level=level,
                risk_score=score,
                detection_reason=(
                    f"{recent_failures} failed login attempts for '{username_attempted}' in 15 minutes from {ip_address}."
                ),
                recommended_response="Keep per-(username, IP) lockout active and notify account owner.",
                user_id=user.id if user else None,
                source_ip=ip_address,
                metadata={"failed_count": recent_failures, "reason": failure_reason},
                risk_factors=enriched,
                unusual_summary=unusual,
                is_simulated=is_simulated,
                at_time=now,
            )
        return None

    # Successful login: check rapid IP / impossible travel & unfamiliar IP baseline
    if user is not None:
        rapid_cutoff = now - timedelta(minutes=15)
        recent_successes = db.scalars(
            select(LoginAttempt)
            .where(
                LoginAttempt.user_id == user.id,
                LoginAttempt.success.is_(True),
                LoginAttempt.attempted_at >= rapid_cutoff,
            )
            .order_by(LoginAttempt.attempted_at.desc())
        ).all()
        distinct_subnets = {ip_subnet(item.ip_address) for item in recent_successes}
        active_sessions = db.scalars(
            select(UserSession).where(
                UserSession.user_id == user.id,
                UserSession.revoked_at.is_(None),
                UserSession.expires_at > now,
            )
        ).all()
        active_subnets = {ip_subnet(s.ip_address) for s in active_sessions}
        all_subnets = distinct_subnets | active_subnets | {ip_subnet(ip_address)}
        if len(all_subnets) >= 2 and ip_subnet(ip_address) not in active_subnets:
            factors = [
                {
                    "factor": "impossible_travel",
                    "detail": f"Rapid subnet jump to {ip_address} while active/recent session exists on {sorted(distinct_subnets | active_subnets)}",
                }
            ] + ctx_factors
            score, level, enriched = compute_weighted_risk(factors, policies)
            return emit_security_event(
                db,
                category="rapid_ip_change_impossible_travel",
                risk_level=level,
                risk_score=score,
                detection_reason=(
                    f"Rapid IP/subnet change (impossible travel indicator) for '{user.username}': "
                    f"signed in from {ip_address} within 15 minutes of another subnet."
                ),
                recommended_response="Revoke suspicious sessions and verify staff member's VPN/workstation switch.",
                user_id=user.id,
                source_ip=ip_address,
                metadata={"subnets": sorted(distinct_subnets | active_subnets)},
                risk_factors=enriched,
                unusual_summary=unusual,
                is_simulated=is_simulated,
                at_time=now,
            )

        if ctx_factors:
            # Score unfamiliar context using weighted factors (only emit alert if score reaches Low threshold)
            score, level, enriched = compute_weighted_risk(ctx_factors, policies)
            low_thresh = get_int_policy(policies, "risk_threshold_low", 25)
            if score >= low_thresh:
                return emit_security_event(
                    db,
                    category="unfamiliar_login_context",
                    risk_level=level,
                    risk_score=score,
                    detection_reason=f"Anomalous login context for '{user.username}' from {ip_address}: {unusual}",
                    recommended_response="Verify authorized workstation/VPN or require MFA verification.",
                    user_id=user.id,
                    source_ip=ip_address,
                    metadata={"ip": ip_address},
                    risk_factors=enriched,
                    unusual_summary=unusual,
                    is_simulated=is_simulated,
                    at_time=now,
                )
        else:
            # Normal benign login -> incrementally reinforce baseline
            update_baseline_from_activity(db, user=user, ip_address=ip_address, at_time=now, learn_ip=True)

    return None


def evaluate_mfa_failure(
    db: Session,
    *,
    user: User,
    ip_address: str,
    at_time: Optional[datetime] = None,
) -> Optional[SecurityEvent]:
    """Detect repeated MFA failures on an account."""
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    window_start = now - timedelta(minutes=15)
    mfa_fails = db.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.user_id == user.id,
            AuditLog.action == "auth.mfa.failed",
            AuditLog.created_at >= window_start,
        )
    ) or 0
    if mfa_fails >= 3:
        ctx_factors, unusual = _contextual_factors(db, user=user, ip_address=ip_address, at_time=now)
        factors = [{"factor": "mfa_failure", "detail": f"{mfa_fails} failed MFA challenges in 15m"}] + ctx_factors
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="repeated_mfa_failures",
            risk_level=level,
            risk_score=score,
            detection_reason=f"{mfa_fails} repeated MFA verification failures for '{user.username}' from {ip_address}.",
            recommended_response="Confirm user did not lose TOTP device and investigate potential password compromise.",
            user_id=user.id,
            source_ip=ip_address,
            metadata={"mfa_failures_15m": mfa_fails},
            risk_factors=enriched,
            unusual_summary=unusual,
            at_time=now,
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
    at_time: Optional[datetime] = None,
) -> SecurityEvent:
    """Score an RBAC/IDOR unauthorized access attempt with weighted contextual factors."""
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    ctx_factors, unusual = _contextual_factors(db, user=user, ip_address=source_ip, at_time=now)
    factors = [
        {"factor": "outside_assignment", "detail": f"Unauthorized access attempt to {resource}: {reason}"},
    ] + ctx_factors
    score, level, enriched = compute_weighted_risk(factors, policies)
    # Enforce minimum High severity when an authenticated role directly probes forbidden clinical/admin data
    if score < get_int_policy(policies, "risk_threshold_high", 70):
        score = max(score, 72)
        level = score_to_risk_level(score, policies)

    return emit_security_event(
        db,
        category="unauthorized_access_attempt",
        risk_level=level,
        risk_score=score,
        detection_reason=(
            f"User '{user.username}' ({user.role.name}) attempted unauthorized access to {resource}: {reason}. "
            "Flagged as suspicious indicator for analyst review."
        ),
        recommended_response="Review user role, care-team assignment, and confirm accidental vs misuse.",
        user_id=user.id,
        source_ip=source_ip,
        metadata={"resource": resource, "role": user.role.name},
        risk_factors=enriched,
        unusual_summary=unusual,
        is_simulated=is_simulated,
        at_time=now,
    )


def evaluate_record_access(
    db: Session,
    *,
    user: User,
    patient_id: int,
    department_id: Optional[int] = None,
    confidentiality_level: str = "confidential",
    source_ip: str = "127.0.0.1",
    at_time: Optional[datetime] = None,
    is_simulated: bool = False,
) -> Optional[SecurityEvent]:
    """
    Evaluate legitimate/authorized clinical record access for:
    - Break-glass suppression (no false off-hours alert while emergency break-glass is active)
    - Mass record viewing (volume z-score / burst threshold)
    - VIP/restricted record access combined with anomalous context
    - Off-hours access in hospital timezone (accounting for overnight shifts + roster exceptions)
    """
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    baseline = get_or_create_baseline(db, user)

    # Check active break-glass emergency override: suppress false off-hours / anomaly alerts while active
    if has_active_break_glass(db, user.id, patient_id, now) is not None:
        return None

    window_10m = now - timedelta(minutes=10)
    recent_views = db.scalar(
        select(func.count(AccessLog.id)).where(
            AccessLog.user_id == user.id,
            AccessLog.action == "view",
            AccessLog.accessed_at >= window_10m,
        )
    ) or 0

    view_thresh = get_int_policy(policies, "mass_record_view_threshold", 8)
    z_views = compute_volume_zscore(
        float(recent_views), float(baseline.avg_daily_views), float(baseline.std_daily_views)
    )
    ctx_factors, unusual = _contextual_factors(
        db, user=user, ip_address=source_ip, at_time=now, patient_id=patient_id, department_id=department_id
    )

    factors: List[Dict[str, Any]] = list(ctx_factors)
    if recent_views >= view_thresh or z_views >= 3.0:
        factors.append(
            {
                "factor": "volume_zscore",
                "detail": f"{recent_views} record views in 10m (z={z_views:.2f}, baseline avg={baseline.avg_daily_views})",
            }
        )
    if confidentiality_level.lower() in ("vip", "restricted", "highly_confidential") and (ctx_factors or recent_views >= view_thresh):
        factors.append(
            {"factor": "sensitive_record", "detail": f"Confidentiality '{confidentiality_level}' accessed with anomaly"}
        )

    if recent_views >= view_thresh or z_views >= 3.0:
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="mass_record_viewing",
            risk_level=level,
            risk_score=score,
            detection_reason=(
                f"Mass record viewing by '{user.username}': {recent_views} record views in 10 minutes "
                f"(z={z_views:.2f}, threshold={view_thresh})."
            ),
            recommended_response="Confirm clinical ward rounds justification or temporarily restrict broad chart queries.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"views_10m": recent_views, "zscore": round(z_views, 2), "patient_id": patient_id},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )

    if confidentiality_level.lower() in ("vip", "restricted", "highly_confidential") and ctx_factors:
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="sensitive_record_anomaly",
            risk_level=level,
            risk_score=score,
            detection_reason=f"VIP/restricted record for patient #{patient_id} accessed by '{user.username}' under anomalous context: {unusual}",
            recommended_response="Verify care-team need-to-know with department head.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"patient_id": patient_id, "confidentiality": confidentiality_level},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )

    if (
        policies.get("work_hours_alert_enabled", "true").lower() == "true"
        and any(f["factor"] == "off_hours" for f in factors)
    ):
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="off_hours_record_access",
            risk_level=level,
            risk_score=score,
            detection_reason=(
                f"Off-hours clinical access by '{user.username}' for patient #{patient_id} ({unusual}). "
                "Suspicious indicator only—verify on-call roster."
            ),
            recommended_response="Verify duty roster / on-call exception before escalating.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"patient_id": patient_id},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )

    # Normal benign view -> reinforce baseline
    update_baseline_from_activity(
        db,
        user=user,
        ip_address=source_ip,
        patient_id=patient_id,
        department_id=department_id,
        observed_views=recent_views,
        at_time=now,
    )
    return None


def evaluate_work_hours_access(
    db: Session,
    *,
    user: User,
    patient_id: int,
    source_ip: str = "127.0.0.1",
) -> Optional[SecurityEvent]:
    """Backwards-compatible wrapper delegating to evaluate_record_access."""
    return evaluate_record_access(db, user=user, patient_id=patient_id, source_ip=source_ip)


def evaluate_bulk_download(
    db: Session,
    *,
    user: User,
    source_ip: str = "127.0.0.1",
    is_simulated: bool = False,
    at_time: Optional[datetime] = None,
) -> Optional[SecurityEvent]:
    """Detect unusual document download/export volume using threshold + baseline z-score."""
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    threshold = get_int_policy(policies, "bulk_download_threshold", 4)
    baseline = get_or_create_baseline(db, user)

    window_start = now - timedelta(minutes=10)
    recent_downloads = db.scalar(
        select(func.count(AccessLog.id)).where(
            AccessLog.user_id == user.id,
            AccessLog.action.in_(["download", "export"]),
            AccessLog.accessed_at >= window_start,
        )
    ) or 0

    z_dl = compute_volume_zscore(
        float(recent_downloads), float(baseline.avg_daily_downloads), float(baseline.std_daily_downloads)
    )
    if recent_downloads >= threshold or z_dl >= 3.0:
        ctx_factors, unusual = _contextual_factors(db, user=user, ip_address=source_ip, at_time=now)
        factors = [
            {
                "factor": "volume_zscore",
                "detail": f"{recent_downloads} downloads in 10m (z={z_dl:.2f}, threshold={threshold})",
            }
        ] + ctx_factors
        # Ensure bulk exfiltration meets at least High threshold
        score, level, enriched = compute_weighted_risk(factors, policies)
        if score < get_int_policy(policies, "risk_threshold_high", 70):
            score = max(score, 74 if recent_downloads < threshold + 3 else 90)
            level = score_to_risk_level(score, policies)

        return emit_security_event(
            db,
            category="bulk_data_download",
            risk_level=level,
            risk_score=score,
            detection_reason=(
                f"Unusual download volume: '{user.username}' performed {recent_downloads} downloads/exports "
                f"in 10 minutes (policy threshold: {threshold}, z={z_dl:.2f})."
            ),
            recommended_response="Temporarily suspend bulk export privileges and inspect downloaded document IDs.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"download_count_10m": recent_downloads, "threshold": threshold, "zscore": round(z_dl, 2)},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )

    update_baseline_from_activity(db, user=user, ip_address=source_ip, observed_downloads=recent_downloads, at_time=now)
    return None


def evaluate_privileged_action_burst(
    db: Session,
    *,
    user: User,
    action: str,
    source_ip: str = "127.0.0.1",
    at_time: Optional[datetime] = None,
) -> Optional[SecurityEvent]:
    """Detect burst of privileged administrative actions (user/policy/key/backup changes) in 5 minutes."""
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    burst_thresh = get_int_policy(policies, "privileged_burst_threshold", 5)
    window_start = now - timedelta(minutes=5)
    priv_actions = ("user.create", "user.update", "user.unlock", "policy.update", "security.keys.rotate", "backup.restore")
    cnt = db.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.user_id == user.id,
            AuditLog.action.in_(priv_actions),
            AuditLog.created_at >= window_start,
        )
    ) or 0
    if cnt >= burst_thresh:
        ctx_factors, unusual = _contextual_factors(db, user=user, ip_address=source_ip, at_time=now)
        factors = [
            {"factor": "privileged_burst", "detail": f"{cnt} privileged actions in 5m (latest: {action})"}
        ] + ctx_factors
        score, level, enriched = compute_weighted_risk(factors, policies)
        return emit_security_event(
            db,
            category="privileged_action_burst",
            risk_level=level,
            risk_score=score,
            detection_reason=f"Privileged action burst by '{user.username}': {cnt} sensitive admin changes in 5 minutes.",
            recommended_response="Confirm scheduled maintenance window and review audit trail for unauthorized changes.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"action": action, "count_5m": cnt},
            risk_factors=enriched,
            unusual_summary=unusual,
            at_time=now,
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
    at_time: Optional[datetime] = None,
) -> tuple[bool, Optional[str], Optional[SecurityEvent]]:
    """
    Validate uploaded file against allowlist, magic bytes, synthetic ransomware markers,
    Shannon entropy heuristic (>= 7.2 on non-standard payloads), and rapid upload/modification bursts.
    Note: Heuristics cannot reliably detect all real-world ransomware.
    """
    now = _aware(at_time or utc_now())
    policies = get_policy_map(db)
    ext = Path(filename).suffix.lower()
    entropy = shannon_entropy(content)
    ctx_factors, unusual = _contextual_factors(db, user=user, ip_address=source_ip, at_time=now)

    # Check rapid file upload/modification burst in last 2 minutes
    burst_window = now - timedelta(minutes=2)
    recent_file_ops = db.scalar(
        select(func.count(AuditLog.id)).where(
            AuditLog.user_id == user.id,
            AuditLog.action.in_(["document.upload", "document.upload.blocked"]),
            AuditLog.created_at >= burst_window,
        )
    ) or 0
    burst_thresh = get_int_policy(policies, "ransomware_burst_threshold", 4)

    has_marker = any(marker in content for marker in SYNTHETIC_RANSOM_MARKERS)
    has_bad_ext = ext in SUSPICIOUS_RANSOM_EXTENSIONS
    # High entropy (> 7.2 bits/byte) on unapproved/raw non-image/non-pdf formats signals encrypted/packed payload
    suspicious_entropy = len(content) >= 128 and entropy >= 7.2 and ext not in {".png", ".jpg", ".jpeg", ".pdf"}

    if has_bad_ext or has_marker or suspicious_entropy or recent_file_ops >= burst_thresh:
        reasons = []
        if has_bad_ext:
            reasons.append(f"suspicious extension '{ext}'")
        if has_marker:
            reasons.append("synthetic ransomware test marker")
        if suspicious_entropy:
            reasons.append(f"high Shannon entropy ({entropy:.2f} bits/byte)")
        if recent_file_ops >= burst_thresh:
            reasons.append(f"rapid file upload burst ({recent_file_ops} ops in 2m)")

        factors = [
            {"factor": "ransomware_heuristic", "detail": f"Ransomware heuristic: {', '.join(reasons)}"}
        ] + ctx_factors
        score, level, enriched = compute_weighted_risk(factors, policies)
        if score < get_int_policy(policies, "risk_threshold_critical", 90):
            score = max(score, 92)
            level = score_to_risk_level(score, policies)

        ev = emit_security_event(
            db,
            category="ransomware_malicious_file_indicator",
            risk_level=level,
            risk_score=score,
            detection_reason=(
                f"Ransomware/malicious file heuristic triggered on '{filename}' by '{user.username}' "
                f"({', '.join(reasons)}). File quarantined."
            ),
            recommended_response="Isolate endpoint, verify encrypted backup integrity, and restore affected versions.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={
                "filename": filename,
                "extension": ext,
                "entropy": round(entropy, 3),
                "recent_file_ops_2m": recent_file_ops,
                "declared_mime": declared_mime,
            },
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )
        return False, "File blocked and quarantined due to suspicious ransomware/entropy indicator.", ev

    if ext not in ALLOWED_EXTENSIONS:
        factors = [{"factor": "disallowed_file_ext", "default_weight": 50, "detail": f"Disallowed extension '{ext}'"}] + ctx_factors
        score, level, enriched = compute_weighted_risk(factors, policies)
        ev = emit_security_event(
            db,
            category="disallowed_file_upload",
            risk_level=level,
            risk_score=score,
            detection_reason=f"Blocked disallowed file extension '{ext or 'none'}' uploaded by '{user.username}'.",
            recommended_response="Confirm user intended to upload a supported clinical document format.",
            user_id=user.id,
            source_ip=source_ip,
            metadata={"filename": filename, "extension": ext},
            risk_factors=enriched,
            unusual_summary=unusual,
            is_simulated=is_simulated,
            at_time=now,
        )
        return False, f"File extension '{ext}' is not permitted.", ev

    if ext == ".pdf" and not content.startswith(b"%PDF-"):
        return False, "File content does not match PDF header signature.", None
    if ext == ".png" and not content.startswith(b"\x89PNG\r\n\x1a\n"):
        return False, "File content does not match PNG header signature.", None
    if ext in (".jpg", ".jpeg") and not content.startswith(b"\xff\xd8\xff"):
        return False, "File content does not match JPEG header signature.", None

    return True, None, None
