"""Cryptographic utilities: Argon2id, JWT, AES-256-GCM, TOTP MFA, and audit hash chaining."""

import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

_password_hasher = PasswordHasher()


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)


def hash_password(plain_password: str) -> str:
    """Hash a password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against its Argon2id hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _derive_aes_key(secret: str) -> bytes:
    """Derive a deterministic 32-byte AES-256 key from configured secret."""
    return hashlib.sha256(secret.encode("utf-8")).digest()


def encrypt_bytes(plaintext: bytes) -> bytes:
    """Encrypt bytes using AES-256-GCM with a random 96-bit nonce."""
    settings = get_settings()
    key = _derive_aes_key(settings.FILE_ENCRYPTION_SECRET)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, None)
    return nonce + ciphertext


def decrypt_bytes(blob: bytes) -> bytes:
    """Decrypt AES-256-GCM payload produced by encrypt_bytes."""
    if len(blob) < 13:
        raise ValueError("Encrypted payload is malformed or truncated.")
    settings = get_settings()
    key = _derive_aes_key(settings.FILE_ENCRYPTION_SECRET)
    nonce, ciphertext = blob[:12], blob[12:]
    return AESGCM(key).decrypt(nonce, ciphertext, None)


def encrypt_text(plaintext: str) -> str:
    """Encrypt UTF-8 string and return hex-encoded AES-GCM blob."""
    return encrypt_bytes(plaintext.encode("utf-8")).hex()


def decrypt_text(hex_blob: str) -> str:
    """Decrypt hex-encoded AES-GCM blob back into UTF-8 string."""
    return decrypt_bytes(bytes.fromhex(hex_blob)).decode("utf-8")


def generate_totp_secret() -> str:
    """Generate a new RFC 6238 base32 TOTP secret."""
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str) -> str:
    """Return otpauth:// provisioning URI for authenticator apps."""
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="HospitalShield")


def verify_totp_code(secret: str, code: str) -> bool:
    """Verify a 6-digit TOTP code with a 1-step clock skew tolerance."""
    if not code or not code.isdigit() or len(code) != 6:
        return False
    return pyotp.TOTP(secret).verify(code, valid_window=1)


def create_jwt_token(
    subject: str,
    role: str,
    token_type: str = "access",
    expires_minutes: Optional[int] = None,
    jti: Optional[str] = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT token and return (token, jti, expires_at)."""
    settings = get_settings()
    now = utc_now()
    ttl = expires_minutes or (
        settings.MFA_CHALLENGE_EXPIRE_MINUTES
        if token_type == "mfa_challenge"
        else settings.ACCESS_TOKEN_EXPIRE_MINUTES
    )
    expires_at = now + timedelta(minutes=ttl)
    token_jti = jti or uuid.uuid4().hex
    payload: Dict[str, Any] = {
        "sub": subject,
        "role": role,
        "type": token_type,
        "jti": token_jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    encoded = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return encoded, token_jti, expires_at


def decode_jwt_token(token: str) -> Dict[str, Any]:
    """Decode and validate a JWT token."""
    settings = get_settings()
    return jwt.decode(token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM])


def compute_sha256(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def compute_audit_entry_hash(
    sequence_no: int,
    prev_hash: str,
    user_id: Optional[int],
    action: str,
    resource_type: str,
    resource_id: str,
    result: str,
    session_id: Optional[str],
    request_id: str,
    details_json: str,
    created_at_iso: str,
) -> str:
    """Compute a tamper-evident HMAC-SHA256 chain hash over canonical audit fields."""
    settings = get_settings()
    canonical = json.dumps(
        {
            "sequence_no": sequence_no,
            "prev_hash": prev_hash,
            "user_id": user_id,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "result": result,
            "session_id": session_id,
            "request_id": request_id,
            "details_json": details_json,
            "created_at": created_at_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(
        settings.AUDIT_HMAC_SECRET.encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
