"""FastAPI authentication, session validation, RBAC, and ABAC/IDOR dependencies."""

import ipaddress
from datetime import timezone
from typing import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import decode_jwt_token, utc_now
from app.detection.baselines import has_active_break_glass
from app.detection.engine import evaluate_access_violation
from app.models import PatientAssignment, Role, User, UserSession
from app.services.audit_service import write_audit_log

bearer_scheme = HTTPBearer(auto_error=False)


def _is_trusted_proxy(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in get_settings().trusted_proxy_networks)


def get_client_ip(request: Request) -> str:
    """Return socket peer IP, honoring X-Forwarded-For only from configured TRUSTED_PROXIES."""
    peer_ip = request.client.host if (request.client and request.client.host) else "127.0.0.1"
    if _is_trusted_proxy(peer_ip):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            candidates = [part.strip() for part in forwarded.split(",") if part.strip()]
            # Walk right-to-left skipping trusted proxies to find the originating client IP
            for candidate in reversed(candidates):
                try:
                    ipaddress.ip_address(candidate)
                except ValueError:
                    continue
                if not _is_trusted_proxy(candidate):
                    return candidate[:64]
            if candidates:
                try:
                    ipaddress.ip_address(candidates[0])
                    return candidates[0][:64]
                except ValueError:
                    pass
    return peer_ip[:64]


def get_request_id(request: Request) -> str:
    return getattr(request.state, "request_id", "req_unknown")


def get_current_session(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db),
) -> UserSession:
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )

    try:
        payload = decode_jwt_token(credentials.credentials)
    except jwt.PyJWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token.",
        )

    if payload.get("type") != "access" or not payload.get("jti"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid session token type.",
        )

    session = db.scalar(
        select(UserSession)
        .options(
            joinedload(UserSession.user).joinedload(User.role).joinedload(Role.role_permissions),
            joinedload(UserSession.user).joinedload(User.department),
        )
        .where(UserSession.token_jti == payload["jti"])
    )
    if not session or session.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked or does not exist.",
        )

    expires_at = session.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=timezone.utc)
    if expires_at <= utc_now():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please sign in again.",
        )

    if not session.user or not session.user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive.",
        )

    request.state.session_jti = session.token_jti
    return session


def get_current_user(session: UserSession = Depends(get_current_session)) -> User:
    return session.user


def require_roles(*allowed_roles: str) -> Callable:
    """Enforce backend role authorization and log security/audit events on denial."""

    def _checker(
        request: Request,
        session: UserSession = Depends(get_current_session),
        db: Session = Depends(get_db),
    ) -> User:
        user = session.user
        role_name = user.role.name
        if role_name not in allowed_roles:
            ip = get_client_ip(request)
            req_id = get_request_id(request)
            evaluate_access_violation(
                db,
                user=user,
                resource=request.url.path,
                reason=f"Role '{role_name}' attempted restricted endpoint requiring {list(allowed_roles)}",
                source_ip=ip,
            )
            write_audit_log(
                db,
                user_id=user.id,
                action="authz.role_denied",
                resource_type="endpoint",
                resource_id=request.url.path,
                result="denied",
                session_id=session.token_jti,
                request_id=req_id,
                details={"role": role_name, "required": list(allowed_roles)},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: insufficient role privileges.",
            )
        return user

    return _checker


def assert_patient_clinical_access(
    db: Session,
    *,
    user: User,
    patient_id: int,
    action: str,
    ip_address: str,
    session_id: str,
    request_id: str,
    allow_admin_read: bool = True,
) -> None:
    """Enforce least-privilege clinical scoping (prevents IDOR & unauthorized record snooping)."""
    role = user.role.name

    if role == "admin" and allow_admin_read:
        return

    if role in ("receptionist", "security_officer") or role not in ("doctor", "nurse"):
        evaluate_access_violation(
            db,
            user=user,
            resource=f"patient:{patient_id}/clinical",
            reason=f"Role '{role}' is not permitted to {action} confidential medical records",
            source_ip=ip_address,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action=f"clinical.{action}.denied",
            resource_type="patient",
            resource_id=str(patient_id),
            result="denied",
            session_id=session_id,
            request_id=request_id,
            details={"role": role},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: role is not authorized for confidential clinical records.",
        )

    assigned = db.scalar(
        select(PatientAssignment).where(
            PatientAssignment.patient_id == patient_id,
            PatientAssignment.staff_user_id == user.id,
            PatientAssignment.active.is_(True),
        )
    )
    if not assigned:
        if has_active_break_glass(db, user.id, patient_id) is not None:
            return
        evaluate_access_violation(
            db,
            user=user,
            resource=f"patient:{patient_id}/clinical",
            reason=f"Staff '{user.username}' is not assigned to patient #{patient_id}",
            source_ip=ip_address,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action=f"clinical.{action}.denied_unassigned",
            resource_type="patient",
            resource_id=str(patient_id),
            result="denied",
            session_id=session_id,
            request_id=request_id,
            details={"role": role, "reason": "not_assigned"},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: you are not assigned to this patient's care team.",
        )
