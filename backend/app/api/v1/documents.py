"""Module 2 & Threat Protection: Encrypted Medical Document Vault with Validation & Bulk-Download Detection."""

import uuid
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import (
    assert_patient_clinical_access,
    get_client_ip,
    get_current_session,
    get_request_id,
)
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import compute_sha256, decrypt_bytes, encrypt_bytes
from app.detection.engine import (
    evaluate_access_violation,
    evaluate_bulk_download,
    inspect_uploaded_file,
)
from app.models import AccessLog, MedicalDocument, Patient, PatientAssignment, UserSession
from app.schemas.clinical import DocumentOut
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/documents", tags=["Medical Documents"])


def _to_doc_out(doc: MedicalDocument, pat: Patient) -> DocumentOut:
    return DocumentOut(
        id=doc.id,
        patient_id=doc.patient_id,
        patient_mrn=pat.mrn,
        record_id=doc.record_id,
        original_filename=doc.original_filename,
        mime_type=doc.mime_type,
        file_size_bytes=doc.file_size_bytes,
        sha256_hash=doc.sha256_hash,
        is_encrypted=doc.is_encrypted,
        is_quarantined=doc.is_quarantined,
        version_number=doc.version_number,
        uploaded_by=doc.uploaded_by,
        created_at=doc.created_at,
    )


@router.get("", response_model=List[DocumentOut])
def list_documents(
    request: Request,
    patient_id: Optional[int] = Query(default=None),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)
    role = user.role.name

    if role in ("receptionist", "security_officer"):
        evaluate_access_violation(
            db,
            user=user,
            resource="/api/v1/documents",
            reason=f"Role '{role}' attempted to list confidential medical documents",
            source_ip=ip,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="document.list.denied",
            resource_type="medical_document",
            resource_id=str(patient_id or "all"),
            result="denied",
            session_id=session.token_jti,
            request_id=req_id,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied for medical documents.")

    if patient_id is not None:
        assert_patient_clinical_access(
            db,
            user=user,
            patient_id=patient_id,
            action="list_documents",
            ip_address=ip,
            session_id=session.token_jti,
            request_id=req_id,
        )

    stmt = select(MedicalDocument, Patient).join(Patient, MedicalDocument.patient_id == Patient.id)
    if patient_id is not None:
        stmt = stmt.where(MedicalDocument.patient_id == patient_id)
    elif role in ("doctor", "nurse"):
        stmt = stmt.join(
            PatientAssignment,
            (PatientAssignment.patient_id == Patient.id)
            & (PatientAssignment.staff_user_id == user.id)
            & (PatientAssignment.active.is_(True)),
        )
    rows = db.execute(stmt.order_by(MedicalDocument.created_at.desc())).all()
    return [_to_doc_out(d, p) for d, p in rows]


@router.post("/upload", response_model=DocumentOut, status_code=status.HTTP_201_CREATED)
async def upload_document(
    request: Request,
    patient_id: int = Form(...),
    record_id: Optional[int] = Form(default=None),
    file: UploadFile = File(...),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    settings.ensure_storage_dirs()
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)

    if user.role.name != "doctor":
        evaluate_access_violation(
            db,
            user=user,
            resource="documents/upload",
            reason=f"Role '{user.role.name}' attempted to upload a medical document",
            source_ip=ip,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only assigned doctors may upload medical documents.")

    pat = db.get(Patient, patient_id)
    if not pat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found.")

    assert_patient_clinical_access(
        db,
        user=user,
        patient_id=patient_id,
        action="upload_document",
        ip_address=ip,
        session_id=session.token_jti,
        request_id=req_id,
        allow_admin_read=False,
    )

    content = await file.read()
    if not content:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(content) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum allowed size ({settings.MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB).",
        )

    safe_name = Path(file.filename or "document.txt").name
    declared_mime = file.content_type or "application/octet-stream"
    is_safe, reject_reason, _ev = inspect_uploaded_file(
        db,
        user=user,
        filename=safe_name,
        content=content,
        declared_mime=declared_mime,
        source_ip=ip,
    )
    if not is_safe:
        write_audit_log(
            db,
            user_id=user.id,
            action="document.upload.blocked",
            resource_type="patient",
            resource_id=str(patient_id),
            result="denied",
            session_id=session.token_jti,
            request_id=req_id,
            details={"filename": safe_name, "reason": reject_reason},
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reject_reason)

    stored_filename = f"{uuid.uuid4().hex}.enc"
    encrypted_blob = encrypt_bytes(content)
    (Path(settings.VAULT_STORAGE_DIR) / stored_filename).write_bytes(encrypted_blob)

    doc = MedicalDocument(
        patient_id=patient_id,
        record_id=record_id,
        original_filename=safe_name,
        stored_filename=stored_filename,
        mime_type=declared_mime,
        file_size_bytes=len(content),
        sha256_hash=compute_sha256(content),
        is_encrypted=True,
        is_quarantined=False,
        uploaded_by=user.id,
    )
    db.add(doc)
    db.flush()

    write_audit_log(
        db,
        user_id=user.id,
        action="document.upload",
        resource_type="medical_document",
        resource_id=str(doc.id),
        result="success",
        session_id=session.token_jti,
        request_id=req_id,
        details={"filename": safe_name, "size": len(content), "sha256": doc.sha256_hash},
    )
    db.commit()
    db.refresh(doc)
    return _to_doc_out(doc, pat)


@router.get("/{document_id}/download")
def download_document(
    document_id: int,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    settings = get_settings()
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)

    doc = db.get(MedicalDocument, document_id)
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    assert_patient_clinical_access(
        db,
        user=user,
        patient_id=doc.patient_id,
        action="download_document",
        ip_address=ip,
        session_id=session.token_jti,
        request_id=req_id,
    )

    if doc.is_quarantined:
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Document is quarantined pending security review or backup recovery.",
        )

    vault_path = Path(settings.VAULT_STORAGE_DIR) / doc.stored_filename
    if not vault_path.exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted document payload missing from vault.")

    plaintext = decrypt_bytes(vault_path.read_bytes())

    db.add(
        AccessLog(
            user_id=user.id,
            patient_id=doc.patient_id,
            record_id=doc.record_id,
            document_id=doc.id,
            action="download",
            ip_address=ip,
            session_id=session.token_jti,
        )
    )
    db.flush()
    evaluate_bulk_download(db, user=user, source_ip=ip)
    write_audit_log(
        db,
        user_id=user.id,
        action="document.download",
        resource_type="medical_document",
        resource_id=str(doc.id),
        result="success",
        session_id=session.token_jti,
        request_id=req_id,
        details={"filename": doc.original_filename},
    )
    db.commit()

    return Response(
        content=plaintext,
        media_type=doc.mime_type,
        headers={"Content-Disposition": f'attachment; filename="{doc.original_filename}"'},
    )
