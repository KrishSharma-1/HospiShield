"""Idempotent synthetic dataset seeder for HospitalShield (100% synthetic data)."""

import json
import uuid
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.core.security import compute_audit_entry_hash, hash_password, utc_now
from app.models import (
    AuditLog,
    BackupVersion,
    Department,
    LoginAttempt,
    Patient,
    PatientAssignment,
    PatientRecord,
    Permission,
    RecordVersion,
    Role,
    RolePermission,
    SecurityPolicy,
    User,
)
from app.services.backup_service import create_backup_snapshot

ROLE_DEFINITIONS = {
    "admin": (
        "Hospital Administrator",
        [
            "users:manage",
            "policies:manage",
            "patients:read",
            "patients:write",
            "records:read_meta",
            "security:view",
            "incidents:manage",
            "audit:view",
            "audit:verify",
            "backups:manage",
            "simulations:run",
        ],
    ),
    "doctor": (
        "Attending Doctor",
        [
            "patients:read_assigned",
            "patients:assign",
            "records:read_assigned",
            "records:write_assigned",
            "documents:read_assigned",
            "documents:write_assigned",
        ],
    ),
    "nurse": (
        "Clinical Nurse",
        [
            "patients:read_assigned",
            "records:read_assigned",
            "records:update_treatment_assigned",
            "documents:read_assigned",
        ],
    ),
    "receptionist": (
        "Front-Desk Receptionist",
        [
            "patients:read",
            "patients:write",
            "patients:assign",
        ],
    ),
    "security_officer": (
        "Hospital Security Officer",
        [
            "users:read",
            "policies:read",
            "security:view",
            "incidents:manage",
            "audit:view",
            "audit:verify",
            "simulations:run",
        ],
    ),
}

DEFAULT_POLICIES = [
    ("max_failed_logins", "5", "Failed login threshold before temporary account lockout"),
    ("lockout_minutes", "15", "Duration in minutes for temporary account lockout"),
    ("bulk_download_threshold", "4", "Document downloads or record exports within 10 minutes triggering alert"),
    ("rate_limit_login_per_minute", "15", "Maximum login requests per minute per IP"),
    ("work_hours_alert_enabled", "true", "Flag clinical record access outside assigned staff shift hours"),
    ("require_mfa_for_privileged", "false", "Enforce TOTP MFA challenge for Admin and Security Officer logins"),
]


def _append_audit_mirror(entry: AuditLog) -> None:
    settings = get_settings()
    mirror_path = Path(settings.AUDIT_MIRROR_PATH)
    mirror_path.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "sequence_no": entry.sequence_no,
        "user_id": entry.user_id,
        "action": entry.action,
        "resource_type": entry.resource_type,
        "resource_id": entry.resource_id,
        "result": entry.result,
        "session_id": entry.session_id,
        "request_id": entry.request_id,
        "details_json": entry.details_json,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
        "created_at": entry.created_at.isoformat(),
    }
    with mirror_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")


def seed_database(db: Session) -> None:
    """Populate synthetic baseline departments, roles, users, patients, records, and genesis audit."""
    departments_data = [
        ("CARD", "Cardiology", True),
        ("NEUR", "Neurology", True),
        ("EMRG", "Emergency Care", True),
        ("ADMIN", "Administration & IT Security", False),
    ]
    dept_map: dict[str, Department] = {}
    for code, name, is_clinical in departments_data:
        dept = db.scalar(select(Department).where(Department.code == code))
        if not dept:
            dept = Department(code=code, name=name, is_clinical=is_clinical)
            db.add(dept)
            db.flush()
        dept_map[code] = dept

    all_perm_codes = sorted({p for _, perms in ROLE_DEFINITIONS.values() for p in perms})
    perm_map: dict[str, Permission] = {}
    for code in all_perm_codes:
        perm = db.scalar(select(Permission).where(Permission.code == code))
        if not perm:
            perm = Permission(code=code, description=f"Permission to {code.replace(':', ' ')}")
            db.add(perm)
            db.flush()
        perm_map[code] = perm

    role_map: dict[str, Role] = {}
    for role_name, (desc, perm_codes) in ROLE_DEFINITIONS.items():
        role = db.scalar(select(Role).where(Role.name == role_name))
        if not role:
            role = Role(name=role_name, description=desc)
            db.add(role)
            db.flush()
        role_map[role_name] = role
        for pcode in perm_codes:
            existing_rp = db.scalar(
                select(RolePermission).where(
                    RolePermission.role_id == role.id,
                    RolePermission.permission_id == perm_map[pcode].id,
                )
            )
            if not existing_rp:
                db.add(RolePermission(role_id=role.id, permission_id=perm_map[pcode].id))

    staff_seed = [
        ("admin_ananya", "ananya.admin@hospitalshield.local", "Ananya Rao", "admin", "ADMIN", "Admin@Shield2026!", True),
        ("dr_vikram", "vikram.card@hospitalshield.local", "Dr. Vikram Kulkarni", "doctor", "CARD", "Doctor@Shield2026!", True),
        ("dr_meera", "meera.neur@hospitalshield.local", "Dr. Meera Nair", "doctor", "NEUR", "Doctor@Shield2026!", True),
        ("nurse_priya", "priya.nurse@hospitalshield.local", "Priya Sharma", "nurse", "CARD", "Nurse@Shield2026!", True),
        ("recept_rahul", "rahul.desk@hospitalshield.local", "Rahul Verma", "receptionist", "EMRG", "Recept@Shield2026!", True),
        ("sec_karthik", "karthik.soc@hospitalshield.local", "Karthik Menon", "security_officer", "ADMIN", "SecOps@Shield2026!", True),
        ("former_rohan", "rohan.ex@hospitalshield.local", "Rohan Das (Deactivated)", "nurse", "NEUR", "Former@Shield2026!", False),
    ]
    user_map: dict[str, User] = {}
    for uname, email, full_name, role_name, dept_code, raw_pwd, is_active in staff_seed:
        user = db.scalar(select(User).where(User.username == uname))
        if not user:
            user = User(
                username=uname,
                email=email,
                full_name=full_name,
                password_hash=hash_password(raw_pwd),
                role_id=role_map[role_name].id,
                department_id=dept_map[dept_code].id,
                is_active=is_active,
                mfa_enabled=False,
                work_start_hour=8,
                work_end_hour=20,
                last_known_ip="127.0.0.1",
            )
            db.add(user)
            db.flush()
        user_map[uname] = user

    for key, value, desc in DEFAULT_POLICIES:
        if not db.scalar(select(SecurityPolicy).where(SecurityPolicy.key == key)):
            db.add(
                SecurityPolicy(
                    key=key,
                    value=value,
                    description=desc,
                    updated_by=user_map["admin_ananya"].id,
                )
            )

    synthetic_patients = [
        ("SYN-MRN-1001", "Aarav Deshmukh (Synthetic)", "1978-04-12", "Male", "+91-90000-00101", "Bengaluru Ward A (Synthetic)", "Kavita Deshmukh (+91-90000-00199)", "B+", "2026-12-19 10:00 Cardiology Follow-up", "CARD"),
        ("SYN-MRN-1002", "Lakshmi Iyer (Synthetic)", "1965-09-23", "Female", "+91-90000-00102", "Mysuru Block B (Synthetic)", "Suresh Iyer (+91-90000-00198)", "O+", "2026-12-19 11:30 Cardiac Echo Review", "CARD"),
        ("SYN-MRN-1003", "Siddharth Gowda (Synthetic)", "1990-01-17", "Male", "+91-90000-00103", "Hubballi Sector 4 (Synthetic)", "Nandini Gowda (+91-90000-00197)", "A+", "2026-12-20 09:30 Neurology Consult", "NEUR"),
        ("SYN-MRN-1004", "Fatima Begum (Synthetic)", "1983-07-05", "Female", "+91-90000-00104", "Mangaluru East (Synthetic)", "Imran Khan (+91-90000-00196)", "AB+", "2026-12-20 14:00 Migraine Therapy", "NEUR"),
        ("SYN-MRN-1005", "Raghavendra Joshi (Synthetic)", "1958-11-30", "Male", "+91-90000-00105", "Belagavi Lane 2 (Synthetic)", "Pooja Joshi (+91-90000-00195)", "O-", "2026-12-18 18:00 Emergency Triage", "EMRG"),
    ]
    patient_map: dict[str, Patient] = {}
    for mrn, name, dob, gender, phone, addr, emerg, bg, appt, dept_code in synthetic_patients:
        pat = db.scalar(select(Patient).where(Patient.mrn == mrn))
        if not pat:
            pat = Patient(
                mrn=mrn,
                full_name=name,
                dob=dob,
                gender=gender,
                phone=phone,
                address=addr,
                emergency_contact=emerg,
                blood_group=bg,
                appointment_info=appt,
                department_id=dept_map[dept_code].id,
                created_by=user_map["recept_rahul"].id,
            )
            db.add(pat)
            db.flush()
        patient_map[mrn] = pat

    assignments = [
        ("SYN-MRN-1001", "dr_vikram", "attending_doctor"),
        ("SYN-MRN-1001", "nurse_priya", "ward_nurse"),
        ("SYN-MRN-1002", "dr_vikram", "attending_doctor"),
        ("SYN-MRN-1002", "nurse_priya", "ward_nurse"),
        ("SYN-MRN-1003", "dr_meera", "attending_doctor"),
        ("SYN-MRN-1004", "dr_meera", "attending_doctor"),
        ("SYN-MRN-1005", "dr_vikram", "consulting_doctor"),
    ]
    for mrn, uname, a_role in assignments:
        pat = patient_map[mrn]
        usr = user_map[uname]
        exists = db.scalar(
            select(PatientAssignment).where(
                PatientAssignment.patient_id == pat.id,
                PatientAssignment.staff_user_id == usr.id,
            )
        )
        if not exists:
            db.add(PatientAssignment(patient_id=pat.id, staff_user_id=usr.id, assignment_role=a_role, active=True))

    sample_records = [
        ("SYN-MRN-1001", "CARD", "diagnosis", "Synthetic Hypertension & ECG Review", "Stage 1 Hypertension (synthetic case)", "Tab. Amlodipine 5mg OD (synthetic)", "Monitor morning BP daily; low-sodium diet.", "dr_vikram"),
        ("SYN-MRN-1002", "CARD", "lab_report", "Synthetic Lipid Panel & Echo Summary", "Mild dyslipidemia (synthetic case)", "Atorvastatin 10mg HS (synthetic)", "Repeat lipid panel in 6 weeks.", "dr_vikram"),
        ("SYN-MRN-1003", "NEUR", "diagnosis", "Synthetic Migraine Assessment", "Episodic migraine without aura (synthetic case)", "Sumatriptan 50mg PRN (synthetic)", "Hydration & trigger diary.", "dr_meera"),
        ("SYN-MRN-1004", "NEUR", "treatment_plan", "Synthetic Cervical Radiculopathy Plan", "C5-C6 mild nerve compression (synthetic case)", "Physiotherapy + Methylcobalamin (synthetic)", "Ergonomic posture guidance.", "dr_meera"),
    ]
    for mrn, dept_code, rtype, title, diag, rx, notes, doc_uname in sample_records:
        pat = patient_map[mrn]
        rec = db.scalar(select(PatientRecord).where(PatientRecord.patient_id == pat.id, PatientRecord.title == title))
        if not rec:
            doc_user = user_map[doc_uname]
            rec = PatientRecord(
                patient_id=pat.id,
                department_id=dept_map[dept_code].id,
                record_type=rtype,
                title=title,
                diagnosis=diag,
                prescription=rx,
                treatment_notes=notes,
                confidentiality_level="confidential",
                current_version=1,
                created_by=doc_user.id,
                updated_by=doc_user.id,
            )
            db.add(rec)
            db.flush()
            snap = json.dumps(
                {
                    "title": title,
                    "diagnosis": diag,
                    "prescription": rx,
                    "treatment_notes": notes,
                    "confidentiality_level": "confidential",
                },
                sort_keys=True,
            )
            db.add(
                RecordVersion(
                    record_id=rec.id,
                    version_number=1,
                    snapshot_json=snap,
                    modified_by=doc_user.id,
                    change_reason="Initial synthetic record creation",
                )
            )

    if not db.scalar(select(AuditLog).where(AuditLog.sequence_no == 1)):
        now = utc_now()
        genesis_prev = "0" * 64
        details = json.dumps({"note": "HospitalShield synthetic seed genesis audit block"}, sort_keys=True)
        req_id = f"req_{uuid.uuid4().hex[:12]}"
        entry_hash = compute_audit_entry_hash(
            sequence_no=1,
            prev_hash=genesis_prev,
            user_id=user_map["admin_ananya"].id,
            action="system.seed.initialize",
            resource_type="system",
            resource_id="genesis",
            result="success",
            session_id=None,
            request_id=req_id,
            details_json=details,
            created_at_iso=now.isoformat(),
        )
        genesis = AuditLog(
            sequence_no=1,
            user_id=user_map["admin_ananya"].id,
            action="system.seed.initialize",
            resource_type="system",
            resource_id="genesis",
            result="success",
            session_id=None,
            request_id=req_id,
            details_json=details,
            prev_hash=genesis_prev,
            entry_hash=entry_hash,
            created_at=now,
        )
        db.add(genesis)
        db.flush()
        _append_audit_mirror(genesis)

    if db.query(LoginAttempt).count() == 0:
        for uname in ("admin_ananya", "dr_vikram", "nurse_priya"):
            usr = user_map[uname]
            db.add(
                LoginAttempt(
                    username_attempted=uname,
                    user_id=usr.id,
                    ip_address="127.0.0.1",
                    user_agent="HospitalShield-Seed/1.0",
                    success=True,
                )
            )

    db.commit()

    if db.query(BackupVersion).count() == 0:
        create_backup_snapshot(
            db,
            user_id=user_map["admin_ananya"].id,
            notes="Initial verified baseline synthetic backup",
            request_id=f"req_{uuid.uuid4().hex[:12]}",
            session_id=None,
        )


if __name__ == "__main__":
    settings = get_settings()
    settings.ensure_storage_dirs()
    with SessionLocal() as session:
        seed_database(session)
    print("HospitalShield synthetic dataset seeded successfully.")
