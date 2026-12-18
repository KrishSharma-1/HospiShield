"""Synthetic patient, assignment, medical record, version, and document schemas."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class PatientCreate(BaseModel):
    mrn: str = Field(..., min_length=4, max_length=32, pattern=r"^[A-Z0-9-]+$")
    full_name: str = Field(..., min_length=2, max_length=120)
    dob: str = Field(..., min_length=8, max_length=20)
    gender: str = Field(..., min_length=1, max_length=24)
    phone: str = Field(..., min_length=5, max_length=32)
    address: str = Field(..., min_length=3, max_length=255)
    emergency_contact: str = Field(..., min_length=3, max_length=120)
    blood_group: str = Field(default="O+", max_length=8)
    appointment_info: Optional[str] = Field(default=None, max_length=255)
    department_code: str


class PatientUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    phone: Optional[str] = Field(default=None, min_length=5, max_length=32)
    address: Optional[str] = Field(default=None, min_length=3, max_length=255)
    emergency_contact: Optional[str] = Field(default=None, min_length=3, max_length=120)
    appointment_info: Optional[str] = Field(default=None, max_length=255)
    department_code: Optional[str] = None


class PatientOut(BaseModel):
    id: int
    mrn: str
    full_name: str
    dob: str
    gender: str
    phone: str
    address: str
    emergency_contact: str
    blood_group: str
    appointment_info: Optional[str]
    department_id: int
    department_code: str
    department_name: str
    created_at: datetime
    updated_at: datetime


class AssignmentCreate(BaseModel):
    staff_user_id: int
    assignment_role: str = Field(default="attending_doctor", max_length=32)


class AssignmentOut(BaseModel):
    id: int
    patient_id: int
    staff_user_id: int
    staff_username: str
    staff_full_name: str
    staff_role: str
    assignment_role: str
    active: bool
    assigned_at: datetime


class RecordCreate(BaseModel):
    patient_id: int
    record_type: str = Field(..., min_length=2, max_length=48)
    title: str = Field(..., min_length=3, max_length=160)
    diagnosis: str = Field(..., min_length=2, max_length=4000)
    prescription: str = Field(..., min_length=1, max_length=4000)
    treatment_notes: str = Field(..., min_length=1, max_length=4000)
    confidentiality_level: str = Field(default="confidential", max_length=32)
    change_reason: str = Field(default="Initial clinical entry", max_length=255)


class RecordUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=160)
    diagnosis: Optional[str] = Field(default=None, min_length=2, max_length=4000)
    prescription: Optional[str] = Field(default=None, min_length=1, max_length=4000)
    treatment_notes: Optional[str] = Field(default=None, min_length=1, max_length=4000)
    confidentiality_level: Optional[str] = Field(default=None, max_length=32)
    change_reason: str = Field(..., min_length=3, max_length=255)


class RecordOut(BaseModel):
    id: int
    patient_id: int
    patient_name: str
    patient_mrn: str
    department_id: int
    department_code: str
    record_type: str
    title: str
    diagnosis: str
    prescription: str
    treatment_notes: str
    confidentiality_level: str
    current_version: int
    is_deleted: bool
    created_by: Optional[int]
    updated_by: Optional[int]
    created_at: datetime
    updated_at: datetime


class RecordVersionOut(BaseModel):
    id: int
    record_id: int
    version_number: int
    snapshot_json: str
    modified_by: Optional[int]
    modified_by_name: Optional[str]
    change_reason: str
    created_at: datetime


class DocumentOut(BaseModel):
    id: int
    patient_id: int
    patient_mrn: str
    record_id: Optional[int]
    original_filename: str
    mime_type: str
    file_size_bytes: int
    sha256_hash: str
    is_encrypted: bool
    is_quarantined: bool
    version_number: int
    uploaded_by: Optional[int]
    created_at: datetime
