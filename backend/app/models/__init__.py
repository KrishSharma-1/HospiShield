"""Export all ORM models for SQLAlchemy metadata discovery and Alembic migrations."""

from app.models.backups import Backup, BackupVersion
from app.models.clinical import (
    MedicalDocument,
    Patient,
    PatientAssignment,
    PatientRecord,
    RecordVersion,
)
from app.models.rbac import (
    Department,
    LoginAttempt,
    LoginLockout,
    PasswordResetToken,
    Permission,
    Role,
    RolePermission,
    User,
    UserSession,
)
from app.models.security import (
    AccessLog,
    AuditLog,
    BreakGlassSession,
    IncidentEvent,
    Notification,
    RosterException,
    SecurityEvent,
    SecurityIncident,
    SecurityPolicy,
    UserBaseline,
)

__all__ = [
    "Department",
    "Role",
    "Permission",
    "RolePermission",
    "User",
    "UserSession",
    "LoginAttempt",
    "LoginLockout",
    "PasswordResetToken",
    "Patient",
    "PatientAssignment",
    "PatientRecord",
    "RecordVersion",
    "MedicalDocument",
    "AccessLog",
    "AuditLog",
    "BreakGlassSession",
    "SecurityEvent",
    "SecurityIncident",
    "IncidentEvent",
    "Notification",
    "RosterException",
    "SecurityPolicy",
    "UserBaseline",
    "Backup",
    "BackupVersion",
]
