"""Module 2: Synthetic Patient Directory, Registration, Demographics & Care-Team Assignment."""

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session, joinedload

from app.api.deps import get_client_ip, get_current_session, get_request_id, require_roles
from app.core.database import get_db
from app.detection.baselines import has_active_break_glass
from app.detection.engine import evaluate_access_violation
from app.models import Department, Patient, PatientAssignment, Role, User, UserSession
from app.schemas.clinical import (
    AssignmentCreate,
    AssignmentOut,
    PatientCreate,
    PatientOut,
    PatientUpdate,
)
from app.services.audit_service import write_audit_log

router = APIRouter(prefix="/patients", tags=["Patients"])


def _to_patient_out(pat: Patient, dept: Department) -> PatientOut:
    return PatientOut(
        id=pat.id,
        mrn=pat.mrn,
        full_name=pat.full_name,
        dob=pat.dob,
        gender=pat.gender,
        phone=pat.phone,
        address=pat.address,
        emergency_contact=pat.emergency_contact,
        blood_group=pat.blood_group,
        appointment_info=pat.appointment_info,
        department_id=pat.department_id,
        department_code=dept.code,
        department_name=dept.name,
        created_at=pat.created_at,
        updated_at=pat.updated_at,
    )


@router.get("", response_model=List[PatientOut])
def list_patients(
    search: Optional[str] = Query(default=None, max_length=100),
    department_code: Optional[str] = Query(default=None, max_length=32),
    user: User = Depends(require_roles("admin", "doctor", "nurse", "receptionist")),
    db: Session = Depends(get_db),
):
    stmt = select(Patient, Department).join(Department, Patient.department_id == Department.id)

    # Doctors & nurses only view patients assigned to them
    if user.role.name in ("doctor", "nurse"):
        stmt = stmt.join(
            PatientAssignment,
            (PatientAssignment.patient_id == Patient.id)
            & (PatientAssignment.staff_user_id == user.id)
            & (PatientAssignment.active.is_(True)),
        )

    if department_code:
        stmt = stmt.where(Department.code == department_code)
    if search:
        like = f"%{search.strip()}%"
        stmt = stmt.where(or_(Patient.full_name.ilike(like), Patient.mrn.ilike(like)))

    rows = db.execute(stmt.order_by(Patient.id.asc())).all()
    return [_to_patient_out(p, d) for p, d in rows]


@router.post("", response_model=PatientOut, status_code=status.HTTP_201_CREATED)
def register_patient(
    payload: PatientCreate,
    request: Request,
    user: User = Depends(require_roles("admin", "receptionist")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    if db.scalar(select(Patient).where(Patient.mrn == payload.mrn)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="MRN already registered.")

    dept = db.scalar(select(Department).where(Department.code == payload.department_code))
    if not dept:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid department code.")

    patient = Patient(
        mrn=payload.mrn,
        full_name=payload.full_name,
        dob=payload.dob,
        gender=payload.gender,
        phone=payload.phone,
        address=payload.address,
        emergency_contact=payload.emergency_contact,
        blood_group=payload.blood_group,
        appointment_info=payload.appointment_info,
        department_id=dept.id,
        created_by=user.id,
    )
    db.add(patient)
    db.flush()

    write_audit_log(
        db,
        user_id=user.id,
        action="patient.register",
        resource_type="patient",
        resource_id=str(patient.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"mrn": patient.mrn, "department": dept.code},
    )
    db.commit()
    db.refresh(patient)
    return _to_patient_out(patient, dept)


@router.get("/{patient_id}", response_model=PatientOut)
def get_patient(
    patient_id: int,
    request: Request,
    user: User = Depends(require_roles("admin", "doctor", "nurse", "receptionist")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    row = db.execute(
        select(Patient, Department)
        .join(Department, Patient.department_id == Department.id)
        .where(Patient.id == patient_id)
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found.")

    patient, dept = row
    if user.role.name in ("doctor", "nurse"):
        assigned = db.scalar(
            select(PatientAssignment).where(
                PatientAssignment.patient_id == patient_id,
                PatientAssignment.staff_user_id == user.id,
                PatientAssignment.active.is_(True),
            )
        )
        if not assigned and has_active_break_glass(db, user.id, patient_id) is None:
            evaluate_access_violation(
                db,
                user=user,
                resource=f"patient:{patient_id}",
                reason=f"Staff '{user.username}' attempted to view unassigned patient #{patient_id}",
                source_ip=get_client_ip(request),
            )
            write_audit_log(
                db,
                user_id=user.id,
                action="patient.view.denied",
                resource_type="patient",
                resource_id=str(patient_id),
                result="denied",
                session_id=session.token_jti,
                request_id=get_request_id(request),
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Access denied: you are not assigned to this patient.",
            )

    return _to_patient_out(patient, dept)


@router.patch("/{patient_id}", response_model=PatientOut)
def update_patient(
    patient_id: int,
    payload: PatientUpdate,
    request: Request,
    user: User = Depends(require_roles("admin", "receptionist")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    patient = db.get(Patient, patient_id)
    if not patient:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found.")

    if payload.full_name is not None:
        patient.full_name = payload.full_name
    if payload.phone is not None:
        patient.phone = payload.phone
    if payload.address is not None:
        patient.address = payload.address
    if payload.emergency_contact is not None:
        patient.emergency_contact = payload.emergency_contact
    if payload.appointment_info is not None:
        patient.appointment_info = payload.appointment_info
    if payload.department_code is not None:
        dept = db.scalar(select(Department).where(Department.code == payload.department_code))
        if not dept:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid department code.")
        patient.department_id = dept.id

    write_audit_log(
        db,
        user_id=user.id,
        action="patient.update",
        resource_type="patient",
        resource_id=str(patient.id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
    )
    db.commit()
    dept = db.get(Department, patient.department_id)
    assert dept is not None
    return _to_patient_out(patient, dept)


@router.get("/{patient_id}/assignments", response_model=List[AssignmentOut])
def list_assignments(
    patient_id: int,
    _user: User = Depends(require_roles("admin", "doctor", "nurse", "receptionist")),
    db: Session = Depends(get_db),
):
    rows = db.execute(
        select(PatientAssignment, User, Role)
        .join(User, PatientAssignment.staff_user_id == User.id)
        .join(Role, User.role_id == Role.id)
        .where(PatientAssignment.patient_id == patient_id, PatientAssignment.active.is_(True))
    ).all()
    return [
        AssignmentOut(
            id=a.id,
            patient_id=a.patient_id,
            staff_user_id=u.id,
            staff_username=u.username,
            staff_full_name=u.full_name,
            staff_role=r.name,
            assignment_role=a.assignment_role,
            active=a.active,
            assigned_at=a.assigned_at,
        )
        for a, u, r in rows
    ]


@router.post("/{patient_id}/assignments", response_model=AssignmentOut, status_code=status.HTTP_201_CREATED)
def assign_staff(
    patient_id: int,
    payload: AssignmentCreate,
    request: Request,
    user: User = Depends(require_roles("admin", "receptionist", "doctor")),
    session: UserSession = Depends(get_current_session),
    db: Session = Depends(get_db),
):
    patient = db.get(Patient, patient_id)
    if not patient:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Patient not found.")

    staff = db.scalar(select(User).options(joinedload(User.role)).where(User.id == payload.staff_user_id))
    if not staff or not staff.is_active or staff.role.name not in ("doctor", "nurse"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target must be an active doctor or nurse.")

    assignment = db.scalar(
        select(PatientAssignment).where(
            PatientAssignment.patient_id == patient_id,
            PatientAssignment.staff_user_id == staff.id,
        )
    )
    if assignment:
        assignment.active = True
        assignment.assignment_role = payload.assignment_role
    else:
        assignment = PatientAssignment(
            patient_id=patient_id,
            staff_user_id=staff.id,
            assignment_role=payload.assignment_role,
            active=True,
        )
        db.add(assignment)
    db.flush()

    write_audit_log(
        db,
        user_id=user.id,
        action="patient.assignment.create",
        resource_type="patient",
        resource_id=str(patient_id),
        result="success",
        session_id=session.token_jti,
        request_id=get_request_id(request),
        details={"staff_user_id": staff.id, "assignment_role": payload.assignment_role},
    )
    db.commit()
    db.refresh(assignment)
    return AssignmentOut(
        id=assignment.id,
        patient_id=assignment.patient_id,
        staff_user_id=staff.id,
        staff_username=staff.username,
        staff_full_name=staff.full_name,
        staff_role=staff.role.name,
        assignment_role=assignment.assignment_role,
        active=assignment.active,
        assigned_at=assignment.assigned_at,
    )
