"""Module 1: Secure Authentication, MFA, Rate Limiting, Lockout, and Session Management."""

from collections import defaultdict, deque
from datetime import timedelta, timezone
from time import monotonic

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, get_current_session, get_current_user, get_request_id
from app.core.database import get_db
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
from app.detection.engine import evaluate_login_security, get_int_policy, get_policy_map
from app.models import LoginAttempt, Role, User, UserSession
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

# In-memory sliding window rate limiter keyed by client IP (cleared on restart)
_login_ip_hits: dict[str, deque[float]] = defaultdict(deque)


def clear_rate_limit_cache() -> None:
    """Helper for automated tests to reset IP rate-limit buckets."""
    _login_ip_hits.clear()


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
    security_warning: str | None = None,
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
    user.failed_login_count = 0
    user.locked_until = None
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
    policies = get_policy_map(db)

    # 1. Configurable sliding-window rate limit per IP
    rate_limit = get_int_policy(policies, "rate_limit_login_per_minute", 15)
    now_mono = monotonic()
    bucket = _login_ip_hits[ip]
    while bucket and now_mono - bucket[0] > 60.0:
        bucket.popleft()
    if len(bucket) >= rate_limit:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many login attempts from this address. Please wait a minute and retry.",
        )
    bucket.append(now_mono)

    user = db.scalar(
        select(User)
        .options(
            joinedload(User.role).joinedload(Role.role_permissions),
            joinedload(User.department),
        )
        .where(User.username == payload.username.strip())
    )

    # 2. Deactivated account probe detection
    if user is not None and not user.is_active:
        db.add(
            LoginAttempt(
                username_attempted=payload.username,
                user_id=user.id,
                ip_address=ip,
                user_agent=user_agent,
                success=False,
                failure_reason="account_deactivated",
            )
        )
        evaluate_login_security(
            db,
            user=user,
            username_attempted=payload.username,
            ip_address=ip,
            user_agent=user_agent,
            success=False,
            failure_reason="account_deactivated",
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="auth.login.deactivated",
            resource_type="user",
            resource_id=str(user.id),
            result="denied",
            session_id=None,
            request_id=request_id,
            details={"ip": ip},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact the Hospital Administrator.",
        )

    # 3. Check temporary lockout
    if user is not None and user.locked_until is not None:
        locked_until = user.locked_until
        if locked_until.tzinfo is None:
            locked_until = locked_until.replace(tzinfo=timezone.utc)
        if locked_until > utc_now():
            db.add(
                LoginAttempt(
                    username_attempted=payload.username,
                    user_id=user.id,
                    ip_address=ip,
                    user_agent=user_agent,
                    success=False,
                    failure_reason="account_locked",
                )
            )
            write_audit_log(
                db,
                user_id=user.id,
                action="auth.login.locked",
                resource_type="user",
                resource_id=str(user.id),
                result="denied",
                session_id=None,
                request_id=request_id,
                details={"ip": ip},
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account is temporarily locked due to repeated failed login attempts.",
            )

    # 4. Verify credentials
    if user is None or not verify_password(payload.password, user.password_hash):
        reason = "unknown_user" if user is None else "invalid_password"
        db.add(
            LoginAttempt(
                username_attempted=payload.username,
                user_id=user.id if user else None,
                ip_address=ip,
                user_agent=user_agent,
                success=False,
                failure_reason=reason,
            )
        )
        max_failed = get_int_policy(policies, "max_failed_logins", 5)
        lock_mins = get_int_policy(policies, "lockout_minutes", 15)
        if user is not None:
            user.failed_login_count += 1
            if user.failed_login_count >= max_failed:
                user.locked_until = utc_now() + timedelta(minutes=lock_mins)
        db.flush()

        evaluate_login_security(
            db,
            user=user,
            username_attempted=payload.username,
            ip_address=ip,
            user_agent=user_agent,
            success=False,
            failure_reason=reason,
        )
        write_audit_log(
            db,
            user_id=user.id if user else None,
            action="auth.login.failed",
            resource_type="user",
            resource_id=payload.username,
            result="denied",
            session_id=None,
            request_id=request_id,
            details={"ip": ip, "reason": reason},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    # 5. Record successful credential check and detect unfamiliar/phishing indicators
    unfamiliar = bool(user.last_known_ip and user.last_known_ip != ip) or payload.simulated_phishing_flag
    db.add(
        LoginAttempt(
            username_attempted=payload.username,
            user_id=user.id,
            ip_address=ip,
            user_agent=user_agent,
            success=True,
            is_unfamiliar_context=unfamiliar,
        )
    )
    sec_ev = evaluate_login_security(
        db,
        user=user,
        username_attempted=payload.username,
        ip_address=ip,
        user_agent=user_agent,
        success=True,
        failure_reason=None,
        simulated_phishing_flag=payload.simulated_phishing_flag,
    )
    warning_msg = sec_ev.detection_reason if sec_ev else None

    # 6. MFA challenge if enabled on account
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

    return _issue_session(db, user, ip, user_agent, request_id, security_warning=warning_msg)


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
        db.commit()
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA verification code.")

    return _issue_session(db, user, ip, user_agent, request_id)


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
