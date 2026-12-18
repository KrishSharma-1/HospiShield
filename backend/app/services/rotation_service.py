"""Key rotation service for re-encrypting PHI fields, MFA secrets, and vault documents."""

from pathlib import Path
from typing import Dict, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import decrypt_bytes, decrypt_text, encrypt_bytes, encrypt_field, rotate_field_value
from app.models import MedicalDocument, Patient, PatientRecord, RecordVersion, User
from app.services.audit_service import write_audit_log


def rotate_encryption_keys(
    db: Session,
    *,
    actor_user_id: Optional[int],
    request_id: str,
    session_id: Optional[str],
    target_version: Optional[int] = None,
) -> Dict[str, int]:
    """Re-encrypt all encrypted DB columns and vault files to target_version."""
    settings = get_settings()
    target = target_version if target_version is not None else settings.ENCRYPTION_KEY_VERSION
    counts = {"patients": 0, "records": 0, "record_versions": 0, "mfa_secrets": 0, "documents": 0}

    for pat in db.scalars(select(Patient)).all():
        new_phone, c1 = rotate_field_value(pat.phone, target)
        new_addr, c2 = rotate_field_value(pat.address, target)
        if c1 or c2:
            pat.phone = new_phone
            pat.address = new_addr
            counts["patients"] += 1

    for rec in db.scalars(select(PatientRecord)).all():
        d_val, c1 = rotate_field_value(rec.diagnosis, target)
        p_val, c2 = rotate_field_value(rec.prescription, target)
        t_val, c3 = rotate_field_value(rec.treatment_notes, target)
        if c1 or c2 or c3:
            rec.diagnosis = d_val
            rec.prescription = p_val
            rec.treatment_notes = t_val
            counts["records"] += 1

    for rv in db.scalars(select(RecordVersion)).all():
        s_val, changed = rotate_field_value(rv.snapshot_json, target)
        if changed:
            rv.snapshot_json = s_val
            counts["record_versions"] += 1

    for usr in db.scalars(select(User).where(User.mfa_secret_enc.is_not(None))).all():
        if usr.mfa_secret_enc:
            plain_secret = decrypt_text(usr.mfa_secret_enc)
            new_enc = encrypt_field(plain_secret, key_version=target)
            if new_enc != usr.mfa_secret_enc:
                usr.mfa_secret_enc = new_enc
                counts["mfa_secrets"] += 1

    vault_dir = Path(settings.VAULT_STORAGE_DIR)
    for doc in db.scalars(select(MedicalDocument)).all():
        fpath = vault_dir / doc.stored_filename
        if fpath.exists():
            blob = fpath.read_bytes()
            if not (blob.startswith(b"HSGCM") and len(blob) >= 18 and blob[5] == (target & 0xFF)):
                plaintext = decrypt_bytes(blob)
                fpath.write_bytes(encrypt_bytes(plaintext, key_version=target))
                counts["documents"] += 1

    write_audit_log(
        db,
        user_id=actor_user_id,
        action="security.keys.rotate",
        resource_type="encryption_key",
        resource_id=f"v{target}",
        result="success",
        session_id=session_id,
        request_id=request_id,
        details=counts,
    )
    db.commit()
    return counts
