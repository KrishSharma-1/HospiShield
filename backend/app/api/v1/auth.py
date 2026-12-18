"""Module 1: Secure Authentication, MFA, Pluggable Rate Limiting, Per-(Username, IP) Lockout & Sessions."""

from datetime import timedelta, timezone
from typing import Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, get_current_session, get_current_user, get_request_id
from app.core.database import get_db
from app.core.rate_limiter import get_rate_limiter, reset_rate_limiter_cache
from app.core.security import (
    create_jwt_token,
    decode_jwt_token,
    decrypt_text,
    encrypt_text,
    generate_totp_secret,
    get_totp_uri,
    utc_now,
    verify_password,
    verify_totp_code,
)
from app.detection.engine import evaluate_login_security, evaluate_mfa_failure, get_int_policy, get_policy_map
from app.models import LoginAttempt, LoginLockout, Role, User, UserSession
from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    MfaEnableRequest,
    MfaSetupResponse,
    MfaVerifyRequest,
    UserProfileResponse,
)
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/auth", tags=["Authentication"])

GENERIC_LOGIN_ERROR = "Invalid username or password."
MAX_BACKOFF_MINUTES = 24 * 60


def clear_rate_limit_cache() -> None:
    """Helper for automated tests to reset rate-limiter state."""
    reset_rate_limiter_cache()


def _build_user_profile(user: User) -> UserProfileResponse:
    perms = sorted({rp.permission.code for rp in user.role.role_permissions})
    return UserProfileResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role.name,
        role_description=user.role.description,
        department_id=user.department_id,
        department_code=user.department.code,
        department_name=user.department.name,
        is_active=user.is_active,
        mfa_enabled=user.mfa_enabled,
        permissions=perms,
        work_start_hour=user.work_start_hour,
        work_end_hour=user.work_end_hour,
    )


def _issue_session(
    db: Session,
    user: User,
    ip: str,
    user_agent: str,
    request_id: str,
    lockout: Optional[LoginLockout] = None,
    security_warning: Optional[str] = None,
) -> LoginResponse:
    token, jti, expires_at = create_jwt_token(
        subject=str(user.id),
        role=user.role.name,
        token_type="access",
    )
    sess = UserSession(
        user_id=user.id,
        token_jti=jti,
        ip_address=ip,
        user_agent=user_agent[:255],
        expires_at=expires_at,
    )
    db.add(sess)
    if lockout is not None:
        lockout.failed_count = 0
        lockout.lockout_level = 0
        lockout.locked_until = None
    user.last_known_ip = ip

    write_audit_log(
        db,
        user_id=user.id,
        action="auth.login.success",
        resource_type="session",
        resource_id=jti,
        result="success",
        session_id=jti,
        request_id=request_id,
        details={"ip": ip},
    )
    db.commit()
    return LoginResponse(
        access_token=token,
        expires_at=expires_at,
        mfa_required=False,
        user=_build_user_profile(user),
        security_warning=security_warning,
    )


@router.post("/login", response_model=LoginResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "unknown")[:255]
    request_id = get_request_id(request)
    username = payload.username.strip()
    policies = get_policy_map(db)

    # 1. Pluggable sliding-window rate limit per IP
    rate_limit = get_int_policy(policies, "rate_limit_login_per_minute", 15)
    allowed, _count = get_rate_limiter().check_and_increment(f"login:{ip}", limit=rate_limit, window_seconds=60)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts from this address. Please wait a minute and retry.",
        )

    # 2. Check per-(username, IP) lockout with exponential backoff
    lockout = db.scalar(
        select(LoginLockout).where(LoginLockout.username == username, LoginLockout.ip_address == ip)
    )
    if lockout is not None and lockout.locked_until is not None:
        locked_until = lockout.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > utc_now():
            db.add(
                LoginAttempt(
                    username_attempted=username,
                    user_id=None,
                    ip_address=ip,
                    user_agent=user_agent,
                    success=False,
                    failure_reason="pair_locked",
                )
            )
            write_audit_log(
                db,
                user_id=None,
                action="auth.login.locked",
                resource_type="user",
                resource_id=username,
                result="denied",
                session_id=None,
                request_id=request_id,
                details={"ip": ip, "lockout_level": lockout.lockout_level},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Too many failed login attempts from this location. Please retry later.",
            )

    user = db.scalar(
        select(User)
        .options(
            joinedload(User.role).joinedload(Role.role_permissions),
            joinedload(User.department),
        )
        .where(User.username == username)
    )

    # 3. Uniform failure handling for unknown user, deactivated account, or wrong password
    failure_reason: Optional[str] = None
    if user is None:
        failure_reason = "unknown_user"
    elif not user.is_active:
        failure_reason = "account_deactivated"
    elif not verify_password(payload.password, user.password_hash):
        failure_reason = "invalid_password"

    if failure_reason is not None:
        db.add(
            LoginAttempt(
                username_attempted=username,
                user_id=user.id if user else None,
                ip_address=ip,
                user_agent=user_agent,
                success=False,
                failure_reason=failure_reason,
            )
        )
        max_failed = get_int_policy(policies, "max_failed_logins", 5)
        base_lock_mins = get_int_policy(policies, "lockout_minutes", 15)

        if lockout is None:
            lockout = LoginLockout(username=username, ip_address=ip, failed_count=0, lockout_level=0)
            db.add(lockout)
        lockout.failed_count += 1
        if lockout.failed_count >= max_failed:
            lockout.lockout_level += 1
            backoff_mins = min(base_lock_mins * (2 ** (lockout.lockout_level - 1)), MAX_BACKOFF_MINUTES)
            lockout.locked_until = utc_now() + timedelta(minutes=backoff_mins)
            lockout.failed_count = 0
        db.flush()

        evaluate_login_security(
            db,
            user=user,
            username_attempted=username,
            ip_address=ip,
            user_agent=user_agent,
            success=False,
            failure_reason=failure_reason,
        )
        write_audit_log(
            db,
            user_id=user.id if user else None,
            action="auth.login.deactivated" if failure_reason == "account_deactivated" else "auth.login.failed",
            resource_type="user",
            resource_id=str(user.id) if user else username,
            result="denied",
            session_id=None,
            request_id=request_id,
            details={"ip": ip, "reason": failure_reason},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)

    assert user is not None
    # 4. Record successful credential verification
    unfamiliar = bool(user.last_known_ip and user.last_known_ip != ip)
    db.add(
        LoginAttempt(
            username_attempted=username,
            user_id=user.id,
            ip_address=ip,
            user_agent=user_agent,
            success=True,
            is_unfamiliar_context=unfamiliar,
        )
    )
    db.flush()
    sec_ev = evaluate_login_security(
        db,
        user=user,
        username_attempted=username,
        ip_address=ip,
        user_agent=user_agent,
        success=True,
        failure_reason=None,
    )
    warning_msg = sec_ev.detection_reason if sec_ev else None

    if user.mfa_enabled and user.mfa_secret_enc:
        challenge_token, _jti, expires_at = create_jwt_token(
            subject=str(user.id),
            role=user.role.name,
            token_type="mfa_challenge",
        )
        db.commit()
        return LoginResponse(
            mfa_required=True,
            mfa_challenge_token=challenge_token,
            expires_at=expires_at,
            security_warning=warning_msg,
        )

    return _issue_session(db, user, ip, user_agent, request_id, lockout=lockout, security_warning=warning_msg)


@router.post("/mfa/verify", response_model=LoginResponse)
def verify_mfa(
    payload: MfaVerifyRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "unknown")[:255]
    request_id = get_request_id(request)

    try:
        decoded = decode_jwt_token(payload.mfa_challenge_token)
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired MFA challenge.")

    if decoded.get("type") != "mfa_challenge":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA token type.")

    user = db.scalar(
        select(User)
        .options(joinedload(User.role).joinedload(Role.role_permissions), joinedload(User.department))
        .where(User.id == int(decoded["sub"]))
    )
    if not user or not user.is_active or not user.mfa_secret_enc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="MFA verification unavailable.")

    secret = decrypt_text(user.mfa_secret_enc)
    if not verify_totp_code(secret, payload.code):
        write_audit_log(
            db,
            user_id=user.id,
            action="auth.mfa.failed",
            resource_type="user",
            resource_id=str(user.id),
            result="denied",
            session_id=None,
            request_id=request_id,
            details={"ip": ip},
        )
        db.flush()
        evaluate_mfa_failure(db, user=user, ip_address=ip)
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA verification code.")

    lockout = db.scalar(
        select(LoginLockout).where(LoginLockout.username == user.username, LoginLockout.ip_address == ip)
    )
    return _issue_session(db, user, ip, user_agent, request_id, lockout=lockout)


@router.post("/mfa/setup", response_model=MfaSetupResponse)
def setup_mfa(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    secret = generate_totp_secret()
    current_user.mfa_secret_enc = encrypt_text(secret)
    db.commit()
    uri = get_totp_uri(secret, current_user.username)
    return MfaSetupResponse(
        provisioning_uri=uri,
        secret_preview=f"{secret[:4]}...{secret[-4:]}",
    )


@router.post("/mfa/enable", response_model=UserProfileResponse)
def enable_mfa(
    payload: MfaEnableRequest,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    if not user.mfa_secret_enc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Initialize MFA setup first.")
    secret = decrypt_text(user.mfa_secret_enc)
    if not verify_totp_code(secret, payload.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP code.")
    user.mfa_enabled = True
    write_audit_log(
        db,
        user_id=user.id,
        action="auth.mfa.enabled",
        resource_type="user",
        resource_id=str(user.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    return _build_user_profile(user)


@router.post("/logout")
def logout(
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    session.revoked_at = utc_now()
    write_audit_log(
        db,
        user_id=session.user_id,
        action="auth.logout",
        resource_type="session",
        resource_id=session.token_jti,
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    return {"message": "Signed out cleanly and session revoked."}


@router.get("/me", response_model=UserProfileResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return _build_user_profile(current_user)
