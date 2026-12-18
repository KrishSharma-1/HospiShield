"""Module 1: Secure Authentication, MFA, Pluggable Rate Limiting, Per-(Username, IP) Lockout & Sessions."""

import secrets
from datetime import timedelta, timezone
from typing import List, Optional

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, get_current_session, get_current_user, get_request_id
from app.core.config import get_settings
from app.core.database import get_db
from app.core.rate_limiter import get_rate_limiter, reset_rate_limiter_cache
from app.core.security import (
    compute_sha256,
    create_jwt_token,
    decode_jwt_token,
    decrypt_text,
    encrypt_text,
    generate_totp_secret,
    get_totp_uri,
    hash_password,
    utc_now,
    verify_password,
    verify_totp_code,
)
from app.detection.engine import evaluate_login_security, evaluate_mfa_failure, get_int_policy, get_policy_map
from app.models import LoginAttempt, LoginLockout, PasswordResetToken, Role, User, UserSession
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    MfaEnableRequest,
    MfaSetupResponse,
    MfaVerifyRequest,
    PasswordResetConfirm,
    PasswordResetRequest,
    PasswordResetRequestResponse,
    SessionOut,
    UserProfileResponse,
)
from app.services.audit_service import write_audit_log
from app.services.notification_service import dispatch_external_alert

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


@router.get("/sessions", response_model=List[SessionOut])
def list_my_sessions(
    current_session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    now = utc_now()
    rows = db.scalars(
        select(UserSession)
        .where(UserSession.user_id == current_session.user_id, UserSession.revoked_at.is_(None))
        .order_by(UserSession.created_at.desc())
    ).all()
    active_rows = []
    for s in rows:
        exp = s.expires_at.replace(tzinfo=timezone.utc) if s.expires_at.tzinfo is None else s.expires_at
        if exp > now:
            active_rows.append(
                SessionOut(
                    id=s.id,
                    ip_address=s.ip_address,
                    user_agent=s.user_agent,
                    created_at=s.created_at,
                    expires_at=s.expires_at,
                    is_current=(s.id == current_session.id),
                )
            )
    return active_rows


@router.delete("/sessions/{session_id}")
def revoke_my_session(
    session_id: int,
    request: Request,
    current_session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    target = db.get(UserSession, session_id)
    if not target or target.user_id != current_session.user_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found.")
    target.revoked_at = utc_now()
    write_audit_log(
        db,
        user_id=current_session.user_id,
        action="auth.session.revoke",
        resource_type="user_session",
        resource_id=target.token_jti,
        result="success",
        session_id=current_session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    return {"message": "Session revoked."}


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    current_session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = current_session.user
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Current password is incorrect.")
    user.password_hash = hash_password(payload.new_password)
    # Revoke all other active sessions
    for s in db.scalars(
        select(UserSession).where(
            UserSession.user_id == user.id,
            UserSession.id != current_session.id,
            UserSession.revoked_at.is_(None),
        )
    ).all():
        s.revoked_at = utc_now()
    write_audit_log(
        db,
        user_id=user.id,
        action="auth.password.change",
        resource_type="user",
        resource_id=str(user.id),
        result="success",
        session_id=current_session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    return {"message": "Password updated and other active sessions revoked."}


@router.post("/password-reset/request", response_model=PasswordResetRequestResponse)
def request_password_reset(
    payload: PasswordResetRequest,
    request: Request,
    db: Session = Depends(get_db),
):
    ident = payload.username_or_email.strip()
    ip = get_client_ip(request)
    allowed, _cnt = get_rate_limiter().check_and_increment(f"pwd_reset:{ip}", limit=10, window_seconds=60)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many reset requests.")

    user = db.scalar(select(User).where(or_(User.username == ident, User.email == ident)))
    dev_token: Optional[str] = None
    settings = get_settings()

    if user is not None and user.is_active:
        raw_token = secrets.token_urlsafe(24)
        db.add(
            PasswordResetToken(
                user_id=user.id,
                token_hash=compute_sha256(raw_token.encode("utf-8")),
                expires_at=utc_now() + timedelta(minutes=15),
            )
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="auth.password_reset.request",
            resource_type="user",
            resource_id=str(user.id),
            result="success",
            session_id=None,
            request_id=get_request_id(request),
            details={"ip": ip},
        )
        db.commit()
        dispatch_external_alert(
            title="Self-Service Password Reset Requested",
            severity="Low",
            message=f"Reset token generated for account '{user.username}'.",
        )
        if settings.APP_ENV.lower() == "development":
            dev_token = raw_token

    return PasswordResetRequestResponse(
        message="If the account exists and is active, reset instructions have been issued.",
        dev_reset_token=dev_token,
    )


@router.post("/password-reset/confirm")
def confirm_password_reset(
    payload: PasswordResetConfirm,
    request: Request,
    db: Session = Depends(get_db),
):
    token_hash = compute_sha256(payload.token.strip().encode("utf-8"))
    rec = db.scalar(select(PasswordResetToken).where(PasswordResetToken.token_hash == token_hash))
    now = utc_now()
    if not rec or rec.used_at is not None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or already used reset token.")
    exp = rec.expires_at.replace(tzinfo=timezone.utc) if rec.expires_at.tzinfo is None else rec.expires_at
    if exp <= now:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has expired.")

    user = db.get(User, rec.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Account unavailable for reset.")

    user.password_hash = hash_password(payload.new_password)
    rec.used_at = now
    for s in db.scalars(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    ).all():
        s.revoked_at = now

    write_audit_log(
        db,
        user_id=user.id,
        action="auth.password_reset.confirm",
        resource_type="user",
        resource_id=str(user.id),
        result="success",
        session_id=None,
        request_id=get_request_id(request),
    )
    db.commit()
    return {"message": "Password reset complete. Sign in with your new password."}
