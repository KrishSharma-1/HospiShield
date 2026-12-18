"""User, role, department, and security policy Pydantic schemas."""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class RoleOut(BaseModel):
    id: int
    name: str
    description: str


class DepartmentOut(BaseModel):
    id: int
    code: str
    name: str
    is_clinical: bool


class UserCreate(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9_.-]+$")
    email: str = Field(..., min_length=5, max_length=160)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=128)
    role_name: str
    department_code: str
    work_start_hour: int = Field(default=8, ge=0, le=23)
    work_end_hour: int = Field(default=20, ge=0, le=23)


class UserUpdate(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    role_name: Optional[str] = None
    department_code: Optional[str] = None
    is_active: Optional[bool] = None
    work_start_hour: Optional[int] = Field(default=None, ge=0, le=23)
    work_end_hour: Optional[int] = Field(default=None, ge=0, le=23)


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    department_code: str
    department_name: str
    is_active: bool
    mfa_enabled: bool
    failed_login_count: int
    locked_until: Optional[datetime]
    work_start_hour: int
    work_end_hour: int
    created_at: datetime


class PolicyOut(BaseModel):
    id: int
    key: str
    value: str
    description: str
    updated_at: datetime


class PolicyUpdate(BaseModel):
    value: str = Field(..., min_length=1, max_length=120)
