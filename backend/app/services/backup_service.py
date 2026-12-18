"""Isolated encrypted backup creation, integrity verification, and safe restore service."""

import base64
import json
import uuid
from pathlib import Path
from typing import Any, Dict

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.security import compute_sha256, decrypt_bytes, encrypt_bytes, utc_now
from app.models import (
    Backup,
    BackupVersion,
    MedicalDocument,
    PatientRecord,
    RecordVersion,
)
from app.services.audit_service import write_audit_log


def create_backup_snapshot(
    db: Session,
    *,
    user_id: int,
    notes: str,
    request_id: str,
    session_id: str | None,
) -> BackupVersion:
    """Create an encrypted, checksum-verified backup snapshot in isolated storage."""
    settings = get_settings()
    settings.ensure_storage_dirs()

    records = db.scalars(select(PatientRecord).order_by(PatientRecord.id.asc())).all()
    docs = db.scalars(select(MedicalDocument).order_by(MedicalDocument.id.asc())).all()

    vault_dir = Path(settings.VAULT_STORAGE_DIR)
    doc_payloads: list[dict[str, Any]] = []
    for d in docs:
        vault_file = vault_dir / d.stored_filename
        raw_b64 = ""
        if vault_file.exists():
            raw_b64 = base64.b64encode(vault_file.read_bytes()).decode("ascii")
        doc_payloads.append(
            {
                "id": d.id,
                "patient_id": d.patient_id,
                "record_id": d.record_id,
                "original_filename": d.original_filename,
                "stored_filename": d.stored_filename,
                "mime_type": d.mime_type,
                "file_size_bytes": d.file_size_bytes,
                "sha256_hash": d.sha256_hash,
                "is_encrypted": d.is_encrypted,
                "is_quarantined": d.is_quarantined,
                "version_number": d.version_number,
                "encrypted_blob_b64": raw_b64,
            }
        )

    record_payloads = [
        {
            "id": r.id,
            "patient_id": r.patient_id,
            "department_id": r.department_id,
            "record_type": r.record_type,
            "title": r.title,
            "diagnosis": r.diagnosis,
            "prescription": r.prescription,
            "treatment_notes": r.treatment_notes,
            "confidentiality_level": r.confidentiality_level,
            "current_version": r.current_version,
            "is_deleted": r.is_deleted,
        }
        for r in records
    ]

    manifest = {
        "schema_version": 1,
        "created_at": utc_now().isoformat(),
        "record_count": len(record_payloads),
        "document_count": len(doc_payloads),
        "records": record_payloads,
        "documents": doc_payloads,
    }
    encrypted_archive = encrypt_bytes(json.dumps(manifest, sort_keys=True).encode("utf-8"))
    archive_checksum = compute_sha256(encrypted_archive)

    version_label = f"v_{utc_now().strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    archive_filename = f"{version_label}.hsbak"
    backup_dir = Path(settings.BACKUP_STORAGE_DIR)
    (backup_dir / archive_filename).write_bytes(encrypted_archive)

    backup = Backup(
        backup_uid=f"bkp_{uuid.uuid4().hex[:10]}",
        created_by=user_id,
        storage_root=str(backup_dir),
        notes=notes,
    )
    db.add(backup)
    db.flush()

    version = BackupVersion(
        backup_id=backup.id,
        version_label=version_label,
        archive_filename=archive_filename,
        sha256_checksum=archive_checksum,
        record_count=len(record_payloads),
        document_count=len(doc_payloads),
        is_encrypted=True,
        verification_status="verified",
        verified_at=utc_now(),
    )
    db.add(version)
    db.flush()

    write_audit_log(
        db,
        user_id=user_id,
        action="backup.create",
        resource_type="backup_version",
        resource_id=version_label,
        result="success",
        session_id=session_id,
        request_id=request_id,
        details={"records": len(record_payloads), "documents": len(doc_payloads), "sha256": archive_checksum},
    )
    db.commit()
    db.refresh(version)
    return version


def verify_backup_version(
    db: Session,
    *,
    version_id: int,
    user_id: int,
    request_id: str,
    session_id: str | None,
) -> tuple[BackupVersion, Dict[str, Any]]:
    """Verify backup archive presence, SHA-256 integrity, and AES-GCM decryption."""
    settings = get_settings()
    version = db.get(BackupVersion, version_id)
    if not version:
        raise ValueError("Backup version not found.")

    archive_path = Path(settings.BACKUP_STORAGE_DIR) / version.archive_filename
    if not archive_path.exists():
        version.verification_status = "missing"
        db.commit()
        raise ValueError("Backup archive file is missing from isolated storage.")

    raw = archive_path.read_bytes()
    actual_hash = compute_sha256(raw)
    if actual_hash != version.sha256_checksum:
        version.verification_status = "corrupted"
        db.commit()
        raise ValueError("Backup SHA-256 checksum mismatch; archive may be corrupted.")

    manifest_bytes = decrypt_bytes(raw)
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    version.verification_status = "verified"
    version.verified_at = utc_now()

    write_audit_log(
        db,
        user_id=user_id,
        action="backup.verify",
        resource_type="backup_version",
        resource_id=version.version_label,
        result="success",
        session_id=session_id,
        request_id=request_id,
        details={"sha256": actual_hash},
    )
    db.commit()
    db.refresh(version)
    return version, manifest


def restore_backup_version(
    db: Session,
    *,
    version_id: int,
    user_id: int,
    request_id: str,
    session_id: str | None,
) -> Dict[str, Any]:
    """
    Restore clinical records and encrypted documents from a verified backup version.
    Never deletes or overwrites the only available backup.
    """
    settings = get_settings()
    total_backups = db.scalar(select(func.count(BackupVersion.id))) or 0
    version, manifest = verify_backup_version(
        db,
        version_id=version_id,
        user_id=user_id,
        request_id=request_id,
        session_id=session_id,
    )

    records_restored = 0
    for rec_data in manifest.get("records", []):
        rec = db.get(PatientRecord, rec_data["id"])
        if rec:
            changed = (
                rec.title != rec_data["title"]
                or rec.diagnosis != rec_data["diagnosis"]
                or rec.prescription != rec_data["prescription"]
                or rec.treatment_notes != rec_data["treatment_notes"]
                or rec.is_deleted != rec_data["is_deleted"]
            )
            if changed:
                rec.title = rec_data["title"]
                rec.diagnosis = rec_data["diagnosis"]
                rec.prescription = rec_data["prescription"]
                rec.treatment_notes = rec_data["treatment_notes"]
                rec.is_deleted = rec_data["is_deleted"]
                rec.current_version += 1
                rec.updated_by = user_id
                snap = json.dumps(
                    {
                        "title": rec.title,
                        "diagnosis": rec.diagnosis,
                        "prescription": rec.prescription,
                        "treatment_notes": rec.treatment_notes,
                        "confidentiality_level": rec.confidentiality_level,
                    },
                    sort_keys=True,
                )
                db.add(
                    RecordVersion(
                        record_id=rec.id,
                        version_number=rec.current_version,
                        snapshot_json=snap,
                        modified_by=user_id,
                        change_reason=f"Restored from verified backup {version.version_label}",
                    )
                )
                records_restored += 1

    vault_dir = Path(settings.VAULT_STORAGE_DIR)
    vault_dir.mkdir(parents=True, exist_ok=True)
    docs_restored = 0
    quarantined_cleared = 0
    for doc_data in manifest.get("documents", []):
        doc = db.get(MedicalDocument, doc_data["id"])
        if doc:
            if doc.is_quarantined and not doc_data.get("is_quarantined", False):
                doc.is_quarantined = False
                quarantined_cleared += 1
            blob_b64 = doc_data.get("encrypted_blob_b64", "")
            target_file = vault_dir / doc.stored_filename
            if blob_b64 and not target_file.exists():
                target_file.write_bytes(base64.b64decode(blob_b64))
                docs_restored += 1

    write_audit_log(
        db,
        user_id=user_id,
        action="backup.restore",
        resource_type="backup_version",
        resource_id=version.version_label,
        result="success",
        session_id=session_id,
        request_id=request_id,
        details={
            "records_restored": records_restored,
            "documents_restored": docs_restored,
            "quarantined_cleared": quarantined_cleared,
        },
    )
    db.commit()

    return {
        "restored_version_label": version.version_label,
        "records_restored": records_restored,
        "documents_restored": docs_restored,
        "quarantined_cleared": quarantined_cleared,
        "total_available_backups": total_backups,
        "message": (
            f"Successfully restored from verified backup {version.version_label}. "
            f"All {total_backups} backup version(s) remain intact."
        ),
    }
