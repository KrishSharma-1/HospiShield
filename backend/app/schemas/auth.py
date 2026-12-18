"""Authentication and MFA Pydantic schemas."""

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class UserProfileResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    role_description: str
    department_id: int
    department_code: str
    department_name: str
    is_active: bool
    mfa_enabled: bool
    permissions: List[str]
    work_start_hour: int
    work_end_hour: int


class LoginResponse(BaseModel):
    access_token: Optional[str] = None
    token_type: str = "bearer"
    mfa_required: bool = False
    mfa_challenge_token: Optional[str] = None
    expires_at: Optional[datetime] = None
    user: Optional[UserProfileResponse] = None
    security_warning: Optional[str] = None


class MfaVerifyRequest(BaseModel):
    mfa_challenge_token: str = Field(..., min_length=10)
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")


class MfaSetupResponse(BaseModel):
    provisioning_uri: str
    secret_preview: str


class MfaEnableRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=6, pattern=r"^\d{6}$")
