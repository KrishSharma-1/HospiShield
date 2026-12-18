"""Break-Glass Emergency Clinical Access APIs (justified, time-limited, audited, post-hoc reviewed)."""

from datetime import timedelta
from typing import List

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_session, get_request_id, require_roles
from app.core.database import get_db
from app.core.security import utc_now
from app.models import BreakGlassSession, Notification, Patient, User, UserSession
from app.schemas.security import BreakGlassCreate, BreakGlassOut, BreakGlassReview
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/break-glass", tags=["Break-Glass Emergency Access"])


def _to_bg_out(row: BreakGlassSession, user_map: dict[int, str], pat_map: dict[int, str]) -> BreakGlassOut:
    return BreakGlassOut(
        id=row.id,
        user_id=row.user_id,
        username=user_map.get(row.user_id, "unknown"),
        patient_id=row.patient_id,
        patient_mrn=pat_map.get(row.patient_id, f"PT-{row.patient_id}"),
        justification=row.justification,
        granted_at=row.granted_at,
        expires_at=row.expires_at,
        revoked_at=row.revoked_at,
        reviewed_by=row.reviewed_by,
        review_notes=row.review_notes,
        reviewed_at=row.reviewed_at,
    )


@router.get("", response_model=List[BreakGlassOut])
def list_break_glass_sessions(
    user: User = Depends(require_roles("admin", "security_officer", "doctor", "nurse")),
    db: Session = Depends(get_db),
):
    stmt = select(BreakGlassSession)
    if user.role.name in ("doctor", "nurse"):
        stmt = stmt.where(BreakGlassSession.user_id == user.id)
    rows = db.scalars(stmt.order_by(BreakGlassSession.granted_at.desc())).all()
    user_map = {u.id: u.username for u in db.scalars(select(User)).all()}
    pat_map = {p.id: p.mrn for p in db.scalars(select(Patient)).all()}
    return [_to_bg_out(r, user_map, pat_map) for r in rows]


@router.post("", response_model=BreakGlassOut, status_code=status.HTTP_201_CREATED)
def activate_break_glass(
    payload: BreakGlassCreate,
    request: Request,
    user: User = Depends(require_roles("doctor", "nurse")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    pat = db.get(Patient, payload.patient_id)
    if not pat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found.")

    now = utc_now()
    bg = BreakGlassSession(
        user_id=user.id,
        patient_id=pat.id,
        justification=payload.justification.strip(),
        granted_at=now,
        expires_at=now + timedelta(minutes=payload.duration_minutes),
    )
    db.add(bg)
    db.flush()

    for target_role in ("admin", "security_officer"):
        db.add(
            Notification(
                target_role=target_role,
                severity="Medium",
                title="[Break-Glass Activated] Emergency Access Granted",
                message=(
                    f"Staff '{user.username}' activated {payload.duration_minutes}m emergency access for {pat.mrn}. "
                    f"Post-hoc review required."
                ),
            )
        )

    write_audit_log(
        db,
        user_id=user.id,
        action="break_glass.activate",
        resource_type="patient",
        resource_id=str(pat.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"duration_minutes": payload.duration_minutes, "justification": payload.justification.strip()},
    )
    db.commit()
    db.refresh(bg)
    return _to_bg_out(bg, {user.id: user.username}, {pat.id: pat.mrn})


@router.post("/{bg_id}/review", response_model=BreakGlassOut)
def review_break_glass(
    bg_id: int,
    payload: BreakGlassReview,
    request: Request,
    reviewer: User = Depends(require_roles("admin", "security_officer")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    bg = db.get(BreakGlassSession, bg_id)
    if not bg:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Break-glass session not found.")
    bg.reviewed_by = reviewer.id
    bg.review_notes = payload.review_notes.strip()
    bg.reviewed_at = utc_now()
    if bg.revoked_at is None:
        bg.revoked_at = utc_now()

    write_audit_log(
        db,
        user_id=reviewer.id,
        action="break_glass.review",
        resource_type="break_glass_session",
        resource_id=str(bg.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"notes": bg.review_notes},
    )
    db.commit()
    db.refresh(bg)
    user_map = {u.id: u.username for u in db.scalars(select(User)).all()}
    pat_map = {p.id: p.mrn for p in db.scalars(select(Patient)).all()}
    return _to_bg_out(bg, user_map, pat_map)
