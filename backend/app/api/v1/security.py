"""Modules 3, 4 & 5: Security Dashboard, Threat Alerts, Incident Investigation, and Notifications."""

import uuid
from datetime import timedelta
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_current_session, get_request_id, require_roles
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import utc_now
from app.models import (
    AccessLog,
    BackupVersion,
    IncidentEvent,
    LoginAttempt,
    Notification,
    Patient,
    PatientRecord,
    SecurityEvent,
    SecurityIncident,
    SecurityPolicy,
    User,
    UserSession,
)
from app.schemas.security import (
    DashboardResponse,
    DashboardTrendPoint,
    IncidentCreate,
    IncidentOut,
    IncidentUpdate,
    NotificationOut,
    RiskBreakdownItem,
    RiskyUserOut,
    SecurityEventOut,
    SecurityEventUpdate,
    SystemHealthOut,
)
from app.services.audit_service import verify_audit_chain, write_audit_log
from app.services.rotation_service import rotate_encryption_keys

router = APIRouter(prefix="/security", tags=["Security Monitoring & Incidents"])


def _to_event_out(
    ev: SecurityEvent,
    username_map: dict[int, str],
    fullname_map: Optional[dict[int, str]] = None,
    tuning_applied: Optional[str] = None,
) -> SecurityEventOut:
    fmap = fullname_map or username_map
    return SecurityEventOut(
        id=ev.id,
        event_uid=ev.event_uid,
        category=ev.category,
        risk_level=ev.risk_level,
        risk_score=ev.risk_score,
        detection_reason=ev.detection_reason,
        recommended_response=ev.recommended_response,
        user_id=ev.user_id,
        username=username_map.get(ev.user_id) if ev.user_id else None,
        source_ip=ev.source_ip,
        status=ev.status,
        assigned_analyst_id=ev.assigned_analyst_id,
        assigned_analyst_name=fmap.get(ev.assigned_analyst_id) if ev.assigned_analyst_id else None,
        triage_notes=ev.triage_notes,
        tuning_applied=tuning_applied,
        is_simulated=ev.is_simulated,
        metadata_json=ev.metadata_json,
        risk_factors_json=ev.risk_factors_json,
        unusual_summary=ev.unusual_summary,
        occurrence_count=ev.occurrence_count,
        detected_at=ev.detected_at,
        last_seen_at=ev.last_seen_at,
    )


def _to_incident_out(inc: SecurityIncident, user_map: dict[int, str]) -> IncidentOut:
    return IncidentOut(
        id=inc.id,
        incident_uid=inc.incident_uid,
        title=inc.title,
        severity=inc.severity,
        status=inc.status,
        assigned_officer_id=inc.assigned_officer_id,
        assigned_officer_name=user_map.get(inc.assigned_officer_id) if inc.assigned_officer_id else None,
        primary_user_id=inc.primary_user_id,
        summary=inc.summary,
        investigation_notes=inc.investigation_notes,
        resolution_notes=inc.resolution_notes,
        timeline_json=inc.timeline_json,
        linked_event_ids=[link.event_id for link in inc.event_links],
        created_at=inc.created_at,
        updated_at=inc.updated_at,
    )


@router.get("/dashboard", response_model=DashboardResponse)
def get_security_dashboard(
    _user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    total_users = db.scalar(select(func.count(User.id))) or 0
    active_users = db.scalar(select(func.count(User.id)).where(User.is_active.is_(True))) or 0
    total_patients = db.scalar(select(func.count(Patient.id))) or 0
    total_records = db.scalar(select(func.count(PatientRecord.id)).where(PatientRecord.is_deleted.is_(False))) or 0

    successful_logins = db.scalar(select(func.count(LoginAttempt.id)).where(LoginAttempt.success.is_(True))) or 0
    failed_logins = db.scalar(select(func.count(LoginAttempt.id)).where(LoginAttempt.success.is_(False))) or 0
    suspicious_events = db.scalar(select(func.count(SecurityEvent.id))) or 0
    high_risk_alerts = (
        db.scalar(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.risk_level.in_(["High", "Critical"]))
        )
        or 0
    )
    unusual_downloads = (
        db.scalar(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.category == "bulk_data_download")
        )
        or 0
    )
    file_mod_events = (
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.category.in_(
                    ["ransomware_malicious_file_indicator", "mass_file_modification", "disallowed_file_upload"]
                )
            )
        )
        or 0
    )
    open_incidents = (
        db.scalar(select(func.count(SecurityIncident.id)).where(SecurityIncident.status != "resolved")) or 0
    )

    latest_backup = db.scalar(select(BackupVersion).order_by(BackupVersion.created_at.desc()).limit(1))
    chain_report = verify_audit_chain(db)

    # Build 6-bucket hourly trend over the last 6 hours using actual DB timestamps
    now = utc_now()
    all_logins = db.scalars(select(LoginAttempt).where(LoginAttempt.attempted_at >= now - timedelta(hours=6))).all()
    all_events = db.scalars(select(SecurityEvent).where(SecurityEvent.detected_at >= now - timedelta(hours=6))).all()
    all_downloads = db.scalars(
        select(AccessLog).where(
            AccessLog.action.in_(["download", "export"]),
            AccessLog.accessed_at >= now - timedelta(hours=6),
        )
    ).all()

    def _aware(dt):
        if dt.tzinfo is None:
            from datetime import timezone
            return dt.replace(tzinfo=timezone.utc)
        return dt

    trends: list[DashboardTrendPoint] = []
    for offset in range(5, -1, -1):
        bucket_end = now - timedelta(hours=offset)
        bucket_start = bucket_end - timedelta(hours=1)
        label = f"{bucket_end.strftime('%H:00')}"
        succ = sum(1 for item in all_logins if item.success and bucket_start <= _aware(item.attempted_at) < bucket_end)
        fail = sum(1 for item in all_logins if not item.success and bucket_start <= _aware(item.attempted_at) < bucket_end)
        ev_cnt = sum(1 for e in all_events if bucket_start <= _aware(e.detected_at) < bucket_end)
        dl_cnt = sum(1 for d in all_downloads if bucket_start <= _aware(d.accessed_at) < bucket_end)
        trends.append(
            DashboardTrendPoint(
                label=label,
                successful_logins=succ,
                failed_logins=fail,
                security_events=ev_cnt,
                downloads=dl_cnt,
            )
        )

    risk_breakdown = []
    for level in ("Low", "Medium", "High", "Critical"):
        cnt = db.scalar(select(func.count(SecurityEvent.id)).where(SecurityEvent.risk_level == level)) or 0
        risk_breakdown.append(RiskBreakdownItem(risk_level=level, count=cnt))

    users = db.scalars(select(User).options(joinedload(User.role))).all()
    uname_map = {u.id: u.username for u in users}
    fullname_map = {u.id: u.full_name for u in users}
    user_obj_map = {u.id: u for u in users}

    # Compute top risky users (excluding events marked false_positive)
    risk_agg: dict[int, tuple[int, int]] = {}
    for ev in db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.user_id.is_not(None),
            SecurityEvent.status != "false_positive",
        )
    ).all():
        if ev.user_id is None:
            continue
        cnt, tot = risk_agg.get(ev.user_id, (0, 0))
        risk_agg[ev.user_id] = (cnt + 1, tot + ev.risk_score)
    top_risky = [
        RiskyUserOut(
            user_id=uid,
            username=user_obj_map[uid].username,
            full_name=user_obj_map[uid].full_name,
            role=user_obj_map[uid].role.name,
            event_count=cnt,
            total_risk_score=tot,
        )
        for uid, (cnt, tot) in sorted(risk_agg.items(), key=lambda x: x[1][1], reverse=True)[:5]
        if uid in user_obj_map
    ]

    sys_health = SystemHealthOut(
        database="ok",
        rate_limiter="redis" if get_settings().REDIS_URL.strip() else "in_memory",
        audit_chain="valid" if chain_report["valid"] else "tampered",
        backup_status=latest_backup.verification_status if latest_backup else "none",
    )

    recent_inc_rows = db.scalars(
        select(SecurityIncident)
        .options(joinedload(SecurityIncident.event_links))
        .order_by(SecurityIncident.updated_at.desc())
        .limit(5)
    ).unique().all()
    recent_ev_rows = db.scalars(select(SecurityEvent).order_by(SecurityEvent.detected_at.desc()).limit(8)).all()

    return DashboardResponse(
        total_users=total_users,
        active_users=active_users,
        total_patients=total_patients,
        total_records=total_records,
        successful_logins=successful_logins,
        failed_logins=failed_logins,
        suspicious_events=suspicious_events,
        high_risk_alerts=high_risk_alerts,
        unusual_downloads=unusual_downloads,
        file_modification_events=file_mod_events,
        open_incidents=open_incidents,
        latest_backup_status=latest_backup.verification_status if latest_backup else "none",
        latest_backup_at=latest_backup.created_at if latest_backup else None,
        audit_chain_valid=chain_report["valid"],
        trends=trends,
        risk_breakdown=risk_breakdown,
        top_risky_users=top_risky,
        system_health=sys_health,
        recent_incidents=[_to_incident_out(i, fullname_map) for i in recent_inc_rows],
        recent_events=[_to_event_out(e, uname_map, fullname_map) for e in recent_ev_rows],
    )


@router.get("/events", response_model=List[SecurityEventOut])
def list_security_events(
    risk_level: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    category: Optional[str] = Query(default=None),
    _user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    stmt = select(SecurityEvent)
    if risk_level:
        stmt = stmt.where(SecurityEvent.risk_level == risk_level)
    if status_filter:
        stmt = stmt.where(SecurityEvent.status == status_filter)
    if category:
        stmt = stmt.where(SecurityEvent.category == category)
    rows = db.scalars(stmt.order_by(SecurityEvent.detected_at.desc()).limit(200)).all()
    users = db.scalars(select(User)).all()
    uname_map = {u.id: u.username for u in users}
    fullname_map = {u.id: u.full_name for u in users}
    return [_to_event_out(e, uname_map, fullname_map) for e in rows]


def _tune_policy_from_false_positive(
    db: Session,
    ev: SecurityEvent,
    actor_user_id: int,
    request_id: str,
    session_id: Optional[str],
) -> Optional[str]:
    """Conservatively adjust rule thresholds/weights when an alert is confirmed false positive."""
    tuning_rules = {
        "bulk_data_download": ("bulk_download_threshold", 1, 20),
        "mass_record_viewing": ("mass_record_view_threshold", 1, 30),
        "unfamiliar_login_context": ("weight_new_ip", -2, 5),
        "off_hours_record_access": ("weight_off_hours", -2, 5),
    }
    spec = tuning_rules.get(ev.category)
    if not spec:
        return None
    policy_key, delta, bound = spec
    policy = db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == policy_key))
    if not policy:
        return None
    try:
        current = int(policy.value)
    except ValueError:
        return None
    new_val = min(bound, current + delta) if delta > 0 else max(bound, current + delta)
    if new_val == current:
        return None
    policy.value = str(new_val)
    policy.updated_by = actor_user_id
    write_audit_log(
        db,
        user_id=actor_user_id,
        action="policy.auto_tune_from_false_positive",
        resource_type="security_policy",
        resource_id=policy_key,
        result="success",
        session_id=session_id,
        request_id=request_id,
        details={"event_uid": ev.event_uid, "old": current, "new": new_val},
    )
    return f"Adjusted {policy_key}: {current} -> {new_val}"


@router.patch("/events/{event_id}", response_model=SecurityEventOut)
def update_security_event(
    event_id: int,
    payload: SecurityEventUpdate,
    request: Request,
    user: User = Depends(require_roles("admin", "security_officer")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    ev = db.get(SecurityEvent, event_id)
    if not ev:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security event not found.")
    req_id = get_request_id(request)
    tuning_note: Optional[str] = None

    if payload.status is not None:
        ev.status = payload.status
        if payload.status == "false_positive":
            tuning_note = _tune_policy_from_false_positive(db, ev, user.id, req_id, session.token_jti)
    if payload.assigned_analyst_id is not None:
        ev.assigned_analyst_id = payload.assigned_analyst_id
    if payload.triage_notes is not None:
        ev.triage_notes = payload.triage_notes

    write_audit_log(
        db,
        user_id=user.id,
        action="security_event.update",
        resource_type="security_event",
        resource_id=ev.event_uid,
        result="success",
        session_id=session.token_jti,
        request_id=req_id,
        details={"status": ev.status, "assigned_analyst_id": ev.assigned_analyst_id, "tuning": tuning_note},
    )
    db.commit()
    users = db.scalars(select(User)).all()
    uname_map = {u.id: u.username for u in users}
    fullname_map = {u.id: u.full_name for u in users}
    return _to_event_out(ev, uname_map, fullname_map, tuning_applied=tuning_note)


@router.get("/incidents", response_model=List[IncidentOut])
def list_incidents(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    _user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    stmt = select(SecurityIncident).options(joinedload(SecurityIncident.event_links))
    if status_filter:
        stmt = stmt.where(SecurityIncident.status == status_filter)
    rows = db.scalars(stmt.order_by(SecurityIncident.updated_at.desc())).unique().all()
    user_map = {u.id: u.full_name for u in db.scalars(select(User)).all()}
    return [_to_incident_out(i, user_map) for i in rows]


@router.post("/incidents", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreate,
    request: Request,
    user: User = Depends(require_roles("admin", "security_officer")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    inc = SecurityIncident(
        incident_uid=f"inc_{uuid.uuid4().hex[:10]}",
        title=payload.title,
        severity=payload.severity,
        status="open",
        assigned_officer_id=payload.assigned_officer_id or user.id,
        summary=payload.summary,
    )
    db.add(inc)
    db.flush()
    for eid in payload.event_ids:
        ev = db.get(SecurityEvent, eid)
        if ev:
            ev.status = "investigating"
            db.add(IncidentEvent(incident_id=inc.id, event_id=eid))

    write_audit_log(
        db,
        user_id=user.id,
        action="incident.create",
        resource_type="security_incident",
        resource_id=inc.incident_uid,
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"severity": inc.severity, "events": payload.event_ids},
    )
    db.commit()
    created_inc = db.scalar(
        select(SecurityIncident)
        .options(joinedload(SecurityIncident.event_links))
        .where(SecurityIncident.id == inc.id)
    )
    assert created_inc is not None
    user_map = {u.id: u.full_name for u in db.scalars(select(User)).all()}
    return _to_incident_out(created_inc, user_map)


@router.patch("/incidents/{incident_id}", response_model=IncidentOut)
def update_incident(
    incident_id: int,
    payload: IncidentUpdate,
    request: Request,
    user: User = Depends(require_roles("admin", "security_officer")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    inc = db.scalar(
        select(SecurityIncident)
        .options(joinedload(SecurityIncident.event_links))
        .where(SecurityIncident.id == incident_id)
    )
    if not inc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found.")

    if payload.status is not None:
        inc.status = payload.status
        if payload.status == "resolved":
            for link in inc.event_links:
                ev = db.get(SecurityEvent, link.event_id)
                if ev:
                    ev.status = "resolved"
    if payload.assigned_officer_id is not None:
        inc.assigned_officer_id = payload.assigned_officer_id
    if payload.investigation_notes is not None:
        inc.investigation_notes = payload.investigation_notes
    if payload.resolution_notes is not None:
        inc.resolution_notes = payload.resolution_notes

    write_audit_log(
        db,
        user_id=user.id,
        action="incident.update",
        resource_type="security_incident",
        resource_id=inc.incident_uid,
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"status": inc.status},
    )
    db.commit()
    updated_inc = db.scalar(
        select(SecurityIncident)
        .options(joinedload(SecurityIncident.event_links))
        .where(SecurityIncident.id == incident_id)
    )
    assert updated_inc is not None
    user_map = {u.id: u.full_name for u in db.scalars(select(User)).all()}
    return _to_incident_out(updated_inc, user_map)


@router.get("/notifications", response_model=List[NotificationOut])
def list_notifications(
    user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    rows = db.scalars(
        select(Notification)
        .where(Notification.target_role == user.role.name)
        .order_by(Notification.created_at.desc())
        .limit(50)
    ).all()
    return [
        NotificationOut(
            id=n.id,
            target_role=n.target_role,
            severity=n.severity,
            title=n.title,
            message=n.message,
            event_id=n.event_id,
            is_read=n.is_read,
            created_at=n.created_at,
        )
        for n in rows
    ]


@router.patch("/notifications/{notification_id}/read", response_model=NotificationOut)
def mark_notification_read(
    notification_id: int,
    user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    n = db.get(Notification, notification_id)
    if not n or n.target_role != user.role.name:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found.")
    n.is_read = True
    db.commit()
    return NotificationOut(
        id=n.id,
        target_role=n.target_role,
        severity=n.severity,
        title=n.title,
        message=n.message,
        event_id=n.event_id,
        is_read=n.is_read,
        created_at=n.created_at,
    )


@router.post("/rotate-keys")
def rotate_keys_endpoint(
    request: Request,
    admin: User = Depends(require_roles("admin")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    """Re-encrypt PHI fields, MFA secrets, and vault documents to the active ENCRYPTION_KEY_VERSION."""
    counts = rotate_encryption_keys(
        db,
        actor_user_id=admin.id,
        request_id=get_request_id(request),
        session_id=session.token_jti,
    )
    return {"status": "rotated", "counts": counts}
