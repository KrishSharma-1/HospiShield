"""Module 6: Tamper-Evident Audit Log Query, Hash-Chain Verification & Immutability Guard."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_client_ip, get_current_session, get_request_id, require_roles
from app.core.database import get_db
from app.detection.engine import emit_security_event
from app.models import AuditLog, User, UserSession
from app.schemas.security import AuditLogOut, AuditVerifyResponse
from app.services.audit_service import verify_audit_chain, write_audit_log

router = APIRouter(prefix="/audit", tags=["Audit Logs"])


@router.get("/logs", response_model=List[AuditLogOut])
def list_audit_logs(
    action: Optional[str] = Query(default=None),
    result: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    _user: User = Depends(require_roles("admin", "security_officer")),
    db: Session = Depends(get_db),
):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action.strip()}%"))
    if result:
        stmt = stmt.where(AuditLog.result == result)
    rows = db.scalars(stmt.order_by(AuditLog.sequence_no.desc()).limit(limit)).all()
    uname_map = {u.id: u.username for u in db.scalars(select(User)).all()}
    return [
        AuditLogOut(
            id=a.id,
            sequence_no=a.sequence_no,
            user_id=a.user_id,
            username=uname_map.get(a.user_id) if a.user_id else None,
            action=a.action,
            resource_type=a.resource_type,
            resource_id=a.resource_id,
            result=a.result,
            session_id=a.session_id,
            request_id=a.request_id,
            details_json=a.details_json,
            prev_hash=a.prev_hash,
            entry_hash=a.entry_hash,
            created_at=a.created_at,
        )
        for a in rows
    ]


@router.post("/verify", response_model=AuditVerifyResponse)
def verify_audit_integrity(
    request: Request,
    user: User = Depends(require_roles("admin", "security_officer")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    report = verify_audit_chain(db)
    write_audit_log(
        db,
        user_id=user.id,
        action="audit.verify_chain",
        resource_type="audit_logs",
        resource_id="all",
        result="success" if report["valid"] else "error",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"valid": report["valid"], "checked": report["checked_entries"]},
    )
    db.commit()
    return AuditVerifyResponse(**report)


@router.delete("/logs/{log_id}")
def block_audit_deletion(
    log_id: int,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    """Explicitly reject any attempt to delete audit entries and trigger a Critical alert."""
    user = session.user
    ip = get_client_ip(request)
    emit_security_event(
        db,
        category="audit_log_tamper_attempt",
        risk_level="Critical",
        risk_score=99,
        detection_reason=f"User '{user.username}' ({user.role.name}) attempted to DELETE audit_logs entry #{log_id}.",
        recommended_response="Verify audit chain integrity immediately and review user session.",
        user_id=user.id,
        source_ip=ip,
        metadata={"log_id": log_id},
    )
    write_audit_log(
        db,
        user_id=user.id,
        action="audit.delete.blocked",
        resource_type="audit_logs",
        resource_id=str(log_id),
        result="denied",
        session_id=session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Audit logs are append-only and tamper-evident; deletion is forbidden.",
    )
