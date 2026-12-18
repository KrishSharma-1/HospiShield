"""Cryptographic utilities: Argon2id, JWT, HKDF-derived versioned AES-256-GCM, TOTP MFA, and audit HMAC."""

import base64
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
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import get_settings

_password_hasher = PasswordHasher()
ENC_PREFIX = "enc:v"
_clock_override: Optional[datetime] = None


def set_clock_override(dt: Optional[datetime]) -> None:
    """Override utc_now() for deterministic multi-day simulation/evaluation runs (dev only)."""
    global _clock_override
    if dt is not None and get_settings().APP_ENV.lower() != "development":
        raise RuntimeError("Clock override is strictly prohibited outside development environment.")
    _clock_override = dt


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp (or deterministic override in evaluation)."""
    if _clock_override is not None:
        return _clock_override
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


def _derive_hkdf_key(master_secret: str, version: int) -> bytes:
    """Derive a 32-byte AES-256 key for a specific key version using HKDF-SHA256."""
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=f"hospitalshield-salt-v{version}".encode("utf-8"),
        info=f"hospitalshield-aes256-gcm-v{version}".encode("utf-8"),
    )
    return hkdf.derive(master_secret.encode("utf-8"))


def _get_secret_for_version(version: int) -> str:
    settings = get_settings()
    if version == settings.ENCRYPTION_KEY_VERSION:
        return settings.FILE_ENCRYPTION_SECRET
    prev_map = settings.previous_key_map
    if version in prev_map:
        return prev_map[version]
    raise ValueError(f"Encryption key version v{version} is not configured.")


def encrypt_bytes(plaintext: bytes, key_version: Optional[int] = None) -> bytes:
    """Encrypt bytes using versioned HKDF-derived AES-256-GCM (v1+ header or raw)."""
    settings = get_settings()
    ver = key_version if key_version is not None else settings.ENCRYPTION_KEY_VERSION
    key = _derive_hkdf_key(_get_secret_for_version(ver), ver)
    nonce = os.urandom(12)
    aad = f"v{ver}".encode("ascii")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return b"HSGCM" + bytes([ver & 0xFF]) + nonce + ciphertext


def decrypt_bytes(blob: bytes) -> bytes:
    """Decrypt AES-256-GCM payload produced by encrypt_bytes (supports legacy & versioned)."""
    if blob.startswith(b"HSGCM") and len(blob) >= 18:
        ver = blob[5]
        nonce = blob[6:18]
        ciphertext = blob[18:]
        key = _derive_hkdf_key(_get_secret_for_version(ver), ver)
        return AESGCM(key).decrypt(nonce, ciphertext, f"v{ver}".encode("ascii"))

    # Legacy fallback for blobs created prior to versioned HKDF header
    if len(blob) < 13:
        raise ValueError("Encrypted payload is malformed or truncated.")
    settings = get_settings()
    legacy_key = hashlib.sha256(settings.FILE_ENCRYPTION_SECRET.encode("utf-8")).digest()
    nonce, ciphertext = blob[:12], blob[12:]
    return AESGCM(legacy_key).decrypt(nonce, ciphertext, None)


def encrypt_field(plaintext: str, key_version: Optional[int] = None) -> str:
    """Encrypt a sensitive UTF-8 field into a versioned `enc:v{N}:{b64}` string."""
    if plaintext.startswith(ENC_PREFIX):
        return plaintext
    settings = get_settings()
    ver = key_version if key_version is not None else settings.ENCRYPTION_KEY_VERSION
    key = _derive_hkdf_key(_get_secret_for_version(ver), ver)
    nonce = os.urandom(12)
    aad = f"field:v{ver}".encode("ascii")
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    token = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
    return f"enc:v{ver}:{token}"


def decrypt_field(value: str) -> str:
    """Decrypt a versioned `enc:v{N}:{b64}` field, returning legacy plaintext unchanged if unprefixed."""
    if not value or not value.startswith(ENC_PREFIX):
        return value
    try:
        header, b64_payload = value.split(":", 2)[1:]
        ver = int(header.lstrip("v"))
        raw = base64.urlsafe_b64decode(b64_payload.encode("ascii"))
        nonce, ct = raw[:12], raw[12:]
        key = _derive_hkdf_key(_get_secret_for_version(ver), ver)
        aad = f"field:v{ver}".encode("ascii")
        return AESGCM(key).decrypt(nonce, ct, aad).decode("utf-8")
    except Exception as exc:
        raise ValueError("Unable to decrypt protected field.") from exc


def get_field_key_version(value: str) -> Optional[int]:
    """Return key version integer if value is encrypted with `enc:v{N}:...`, else None."""
    if not value or not value.startswith(ENC_PREFIX):
        return None
    try:
        header = value.split(":", 2)[1]
        return int(header.lstrip("v"))
    except (IndexError, ValueError):
        return None


def rotate_field_value(value: str, target_version: Optional[int] = None) -> tuple[str, bool]:
    """Re-encrypt an encrypted (or plaintext) field under target_version. Returns (new_value, changed)."""
    settings = get_settings()
    target = target_version if target_version is not None else settings.ENCRYPTION_KEY_VERSION
    current_ver = get_field_key_version(value)
    if current_ver == target:
        return value, False
    plaintext = decrypt_field(value)
    return encrypt_field(plaintext, key_version=target), True


def encrypt_text(plaintext: str) -> str:
    """Encrypt UTF-8 string (e.g. MFA secret) using versioned HKDF AES-256-GCM."""
    return encrypt_field(plaintext)


def decrypt_text(encoded_value: str) -> str:
    """Decrypt string encrypted via encrypt_text (supports versioned `enc:v...` and legacy hex)."""
    if encoded_value.startswith(ENC_PREFIX):
        return decrypt_field(encoded_value)
    return decrypt_bytes(bytes.fromhex(encoded_value)).decode("utf-8")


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
    ttl = (
        expires_minutes
        if expires_minutes is not None
        else (
            settings.MFA_CHALLENGE_EXPIRE_MINUTES
            if token_type == "mfa_challenge"
            else settings.ACCESS_TOKEN_EXPIRE_MINUTES
        )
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
    """Decode and validate a JWT token (honoring deterministic clock override in dev/eval)."""
    settings = get_settings()
    if _clock_override is not None:
        payload = jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
            options={"verify_exp": False, "verify_iat": False},
        )
        exp = payload.get("exp")
        if exp is None or float(exp) < utc_now().timestamp():
            raise jwt.ExpiredSignatureError("Token has expired")
        return payload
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
