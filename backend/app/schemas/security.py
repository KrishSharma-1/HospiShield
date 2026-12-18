"""Security monitoring, detection, audit, backup, and simulation Pydantic schemas."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class SecurityEventOut(BaseModel):
    id: int
    event_uid: str
    category: str
    risk_level: str
    risk_score: int
    detection_reason: str
    recommended_response: str
    user_id: Optional[int]
    username: Optional[str]
    source_ip: str
    status: str
    is_simulated: bool
    metadata_json: str
    detected_at: datetime


class SecurityEventUpdate(BaseModel):
    status: str = Field(..., pattern=r"^(open|acknowledged|investigating|resolved|false_positive)$")


class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=4, max_length=200)
    severity: str = Field(..., pattern=r"^(Low|Medium|High|Critical)$")
    summary: str = Field(..., min_length=4, max_length=2000)
    event_ids: List[int] = Field(default_factory=list)
    assigned_officer_id: Optional[int] = None


class IncidentUpdate(BaseModel):
    status: Optional[str] = Field(default=None, pattern=r"^(open|investigating|resolved)$")
    assigned_officer_id: Optional[int] = None
    investigation_notes: Optional[str] = Field(default=None, max_length=4000)
    resolution_notes: Optional[str] = Field(default=None, max_length=4000)


class IncidentOut(BaseModel):
    id: int
    incident_uid: str
    title: str
    severity: str
    status: str
    assigned_officer_id: Optional[int]
    assigned_officer_name: Optional[str]
    summary: str
    investigation_notes: str
    resolution_notes: str
    linked_event_ids: List[int]
    created_at: datetime
    updated_at: datetime


class NotificationOut(BaseModel):
    id: int
    target_role: str
    severity: str
    title: str
    message: str
    event_id: Optional[int]
    is_read: bool
    created_at: datetime


class AuditLogOut(BaseModel):
    id: int
    sequence_no: int
    user_id: Optional[int]
    username: Optional[str]
    action: str
    resource_type: str
    resource_id: str
    result: str
    session_id: Optional[str]
    request_id: str
    details_json: str
    prev_hash: str
    entry_hash: str
    created_at: datetime


class AuditVerifyResponse(BaseModel):
    valid: bool
    checked_entries: int
    mirror_entries: int
    mirror_in_sync: bool
    broken_at_sequence: Optional[int]
    message: str


class DashboardTrendPoint(BaseModel):
    label: str
    successful_logins: int
    failed_logins: int
    security_events: int
    downloads: int


class RiskBreakdownItem(BaseModel):
    risk_level: str
    count: int


class DashboardResponse(BaseModel):
    total_users: int
    active_users: int
    total_patients: int
    total_records: int
    successful_logins: int
    failed_logins: int
    suspicious_events: int
    high_risk_alerts: int
    unusual_downloads: int
    file_modification_events: int
    open_incidents: int
    latest_backup_status: str
    latest_backup_at: Optional[datetime]
    audit_chain_valid: bool
    trends: List[DashboardTrendPoint]
    risk_breakdown: List[RiskBreakdownItem]
    recent_incidents: List[IncidentOut]
    recent_events: List[SecurityEventOut]


class BackupCreateRequest(BaseModel):
    notes: str = Field(default="Scheduled encrypted backup snapshot", max_length=500)


class BackupVersionOut(BaseModel):
    id: int
    backup_id: int
    version_label: str
    archive_filename: str
    sha256_checksum: str
    record_count: int
    document_count: int
    is_encrypted: bool
    verification_status: str
    verified_at: Optional[datetime]
    created_at: datetime


class BackupOut(BaseModel):
    id: int
    backup_uid: str
    storage_root: str
    notes: str
    created_at: datetime
    versions: List[BackupVersionOut]


class RestoreResponse(BaseModel):
    restored_version_label: str
    records_restored: int
    documents_restored: int
    quarantined_cleared: int
    total_available_backups: int
    message: str


class SimulationScenarioOut(BaseModel):
    id: str
    title: str
    threat_category: str
    description: str
    expected_risk: str


class SimulationRunResponse(BaseModel):
    scenario_id: str
    title: str
    detected: bool
    latency_ms: float
    events_generated: List[SecurityEventOut]
    details: Dict[str, Any]
