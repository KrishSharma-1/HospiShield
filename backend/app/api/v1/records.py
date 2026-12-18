"""Module 2: Medical Records API with Least-Privilege Scoping & Immutable Record Versioning."""

import json
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import (
    assert_patient_clinical_access,
    get_client_ip,
    get_current_session,
    get_request_id,
)
from app.core.database import get_db
from app.detection.engine import evaluate_access_violation, evaluate_record_access
from app.models import (
    AccessLog,
    Department,
    Patient,
    PatientAssignment,
    PatientRecord,
    RecordVersion,
    User,
    UserSession,
)
from app.schemas.clinical import RecordCreate, RecordOut, RecordUpdate, RecordVersionOut
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/records", tags=["Medical Records"])


def _to_record_out(rec: PatientRecord, pat: Patient, dept: Department) -> RecordOut:
    return RecordOut(
        id=rec.id,
        patient_id=rec.patient_id,
        patient_name=pat.full_name,
        patient_mrn=pat.mrn,
        department_id=rec.department_id,
        department_code=dept.code,
        record_type=rec.record_type,
        title=rec.title,
        diagnosis=rec.diagnosis,
        prescription=rec.prescription,
        treatment_notes=rec.treatment_notes,
        confidentiality_level=rec.confidentiality_level,
        current_version=rec.current_version,
        is_deleted=rec.is_deleted,
        created_by=rec.created_by,
        updated_by=rec.updated_by,
        created_at=rec.created_at,
        updated_at=rec.updated_at,
    )


@router.get("", response_model=List[RecordOut])
def list_records(
    request: Request,
    patient_id: Optional[int] = Query(default=None),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)
    role = user.role.name

    # Receptionists and Security Officers are explicitly denied confidential medical records
    if role in ("receptionist", "security_officer"):
        evaluate_access_violation(
            db,
            user=user,
            resource=f"/api/v1/records?patient_id={patient_id or 'all'}",
            reason=f"Role '{role}' attempted to read confidential medical records",
            source_ip=ip,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="record.list.denied",
            resource_type="patient_record",
            resource_id=str(patient_id or "all"),
            result="denied",
            session_id=session.token_jti,
            request_id=req_id,
            details={"role": role},
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied: your role cannot access confidential medical records.",
        )

    if patient_id is not None:
        assert_patient_clinical_access(
            db,
            user=user,
            patient_id=patient_id,
            action="read_records",
            ip_address=ip,
            session_id=session.token_jti,
            request_id=req_id,
        )

    stmt = (
        select(PatientRecord, Patient, Department)
        .join(Patient, PatientRecord.patient_id == Patient.id)
        .join(Department, PatientRecord.department_id == Department.id)
        .where(PatientRecord.is_deleted.is_(False))
    )
    if patient_id is not None:
        stmt = stmt.where(PatientRecord.patient_id == patient_id)
    elif role in ("doctor", "nurse"):
        stmt = stmt.join(
            PatientAssignment,
            (PatientAssignment.patient_id == Patient.id)
            & (PatientAssignment.staff_user_id == user.id)
            & (PatientAssignment.active.is_(True)),
        )

    rows = db.execute(stmt.order_by(PatientRecord.updated_at.desc())).all()

    if patient_id is not None:
        db.add(
            AccessLog(
                user_id=user.id,
                patient_id=patient_id,
                action="view",
                ip_address=ip,
                session_id=session.token_jti,
            )
        )
        db.flush()
        evaluate_record_access(
            db,
            user=user,
            patient_id=patient_id,
            department_id=rows[0][0].department_id if rows else None,
            confidentiality_level=rows[0][0].confidentiality_level if rows else "confidential",
            source_ip=ip,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="record.list",
            resource_type="patient",
            resource_id=str(patient_id),
            result="success",
            session_id=session.token_jti,
            request_id=req_id,
            details={"count": len(rows)},
        )
        db.commit()

    return [_to_record_out(r, p, d) for r, p, d in rows]


@router.get("/{record_id}", response_model=RecordOut)
def get_record(
    record_id: int,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)

    row = db.execute(
        select(PatientRecord, Patient, Department)
        .join(Patient, PatientRecord.patient_id == Patient.id)
        .join(Department, PatientRecord.department_id == Department.id)
        .where(PatientRecord.id == record_id, PatientRecord.is_deleted.is_(False))
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Medical record not found.")

    rec, pat, dept = row
    assert_patient_clinical_access(
        db,
        user=user,
        patient_id=rec.patient_id,
        action="read_record",
        ip_address=ip,
        session_id=session.token_jti,
        request_id=req_id,
    )

    db.add(
        AccessLog(
            user_id=user.id,
            patient_id=rec.patient_id,
            record_id=rec.id,
            action="view",
            ip_address=ip,
            session_id=session.token_jti,
        )
    )
    db.flush()
    evaluate_record_access(
        db,
        user=user,
        patient_id=rec.patient_id,
        department_id=rec.department_id,
        confidentiality_level=rec.confidentiality_level,
        source_ip=ip,
    )
    write_audit_log(
        db,
        user_id=user.id,
        action="record.view",
        resource_type="patient_record",
        resource_id=str(rec.id),
        result="success",
        session_id=session.token_jti,
        request_id=req_id,
    )
    db.commit()
    return _to_record_out(rec, pat, dept)


@router.post("", response_model=RecordOut, status_code=status.HTTP_201_CREATED)
def create_record(
    payload: RecordCreate,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)

    if user.role.name != "doctor":
        evaluate_access_violation(
            db,
            user=user,
            resource="patient_records (POST)",
            reason=f"Role '{user.role.name}' attempted to create a diagnosis/medical record",
            source_ip=ip,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="record.create.denied",
            resource_type="patient",
            resource_id=str(payload.patient_id),
            result="denied",
            session_id=session.token_jti,
            request_id=req_id,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only assigned doctors may create medical records.")

    pat = db.get(Patient, payload.patient_id)
    if not pat:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found.")

    assert_patient_clinical_access(
        db,
        user=user,
        patient_id=pat.id,
        action="create_record",
        ip_address=ip,
        session_id=session.token_jti,
        request_id=req_id,
        allow_admin_read=False,
    )

    rec = PatientRecord(
        patient_id=pat.id,
        department_id=pat.department_id,
        record_type=payload.record_type,
        title=payload.title,
        diagnosis=payload.diagnosis,
        prescription=payload.prescription,
        treatment_notes=payload.treatment_notes,
        confidentiality_level=payload.confidentiality_level,
        current_version=1,
        created_by=user.id,
        updated_by=user.id,
    )
    db.add(rec)
    db.flush()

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
            version_number=1,
            snapshot_json=snap,
            modified_by=user.id,
            change_reason=payload.change_reason,
        )
    )
    write_audit_log(
        db,
        user_id=user.id,
        action="record.create",
        resource_type="patient_record",
        resource_id=str(rec.id),
        result="success",
        session_id=session.token_jti,
        request_id=req_id,
        details={"patient_id": pat.id, "version": 1},
    )
    db.commit()
    dept = db.get(Department, rec.department_id)
    assert dept is not None
    return _to_record_out(rec, pat, dept)


@router.patch("/{record_id}", response_model=RecordOut)
def update_record(
    record_id: int,
    payload: RecordUpdate,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    user = session.user
    ip = get_client_ip(request)
    req_id = get_request_id(request)

    rec = db.get(PatientRecord, record_id)
    if not rec or rec.is_deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Medical record not found.")

    if user.role.name not in ("doctor", "nurse"):
        evaluate_access_violation(
            db,
            user=user,
            resource=f"patient_records:{record_id} (PATCH)",
            reason=f"Role '{user.role.name}' attempted unauthorized medical record modification",
            source_ip=ip,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="record.update.denied",
            resource_type="patient_record",
            resource_id=str(record_id),
            result="denied",
            session_id=session.token_jti,
            request_id=req_id,
        )
        db.commit()
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Access denied: cannot modify medical records.")

    assert_patient_clinical_access(
        db,
        user=user,
        patient_id=rec.patient_id,
        action="update_record",
        ip_address=ip,
        session_id=session.token_jti,
        request_id=req_id,
        allow_admin_read=False,
    )

    # Nurses may update treatment_notes / observations only, not core diagnosis or prescription
    if user.role.name == "nurse" and any(
        val is not None for val in (payload.title, payload.diagnosis, payload.prescription, payload.confidentiality_level)
    ):
        evaluate_access_violation(
            db,
            user=user,
            resource=f"patient_records:{record_id} (diagnosis/prescription)",
            reason="Nurse attempted to alter diagnosis, prescription, or confidentiality classification",
            source_ip=ip,
        )
        write_audit_log(
            db,
            user_id=user.id,
            action="record.update.denied_scope",
            resource_type="patient_record",
            resource_id=str(record_id),
            result="denied",
            session_id=session.token_jti,
            request_id=req_id,
        )
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Nurses may update treatment notes and clinical observations only.",
        )

    if payload.title is not None:
        rec.title = payload.title
    if payload.diagnosis is not None:
        rec.diagnosis = payload.diagnosis
    if payload.prescription is not None:
        rec.prescription = payload.prescription
    if payload.treatment_notes is not None:
        rec.treatment_notes = payload.treatment_notes
    if payload.confidentiality_level is not None:
        rec.confidentiality_level = payload.confidentiality_level

    rec.current_version += 1
    rec.updated_by = user.id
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
            modified_by=user.id,
            change_reason=payload.change_reason,
        )
    )
    write_audit_log(
        db,
        user_id=user.id,
        action="record.update",
        resource_type="patient_record",
        resource_id=str(rec.id),
        result="success",
        session_id=session.token_jti,
        request_id=req_id,
        details={"version": rec.current_version, "reason": payload.change_reason},
    )
    db.commit()
    pat = db.get(Patient, rec.patient_id)
    dept = db.get(Department, rec.department_id)
    assert pat is not None and dept is not None
    return _to_record_out(rec, pat, dept)


@router.get("/{record_id}/versions", response_model=List[RecordVersionOut])
def get_record_versions(
    record_id: int,
    request: Request,
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    rec = db.get(PatientRecord, record_id)
    if not rec:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Medical record not found.")

    assert_patient_clinical_access(
        db,
        user=session.user,
        patient_id=rec.patient_id,
        action="view_versions",
        ip_address=get_client_ip(request),
        session_id=session.token_jti,
        request_id=get_request_id(request),
    )

    rows = db.execute(
        select(RecordVersion, User)
        .outerjoin(User, RecordVersion.modified_by == User.id)
        .where(RecordVersion.record_id == record_id)
        .order_by(RecordVersion.version_number.desc())
    ).all()
    return [
        RecordVersionOut(
            id=v.id,
            record_id=v.record_id,
            version_number=v.version_number,
            snapshot_json=v.snapshot_json,
            modified_by=v.modified_by,
            modified_by_name=u.full_name if u else "System",
            change_reason=v.change_reason,
            created_at=v.created_at,
        )
        for v, u in rows
    ]
