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
    assigned_analyst_id: Optional[int] = None
    assigned_analyst_name: Optional[str] = None
    triage_notes: str = ""
    tuning_applied: Optional[str] = None
    is_simulated: bool
    metadata_json: str
    risk_factors_json: str = "[]"
    unusual_summary: str = ""
    occurrence_count: int = 1
    detected_at: datetime
    last_seen_at: Optional[datetime] = None


class SecurityEventUpdate(BaseModel):
    status: Optional[str] = Field(
        default=None, pattern=r"^(open|acknowledged|investigating|resolved|false_positive)$"
    )
    assigned_analyst_id: Optional[int] = None
    triage_notes: Optional[str] = Field(default=None, max_length=2000)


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
    primary_user_id: Optional[int] = None
    summary: str
    investigation_notes: str
    resolution_notes: str
    timeline_json: str = "[]"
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


class RiskyUserOut(BaseModel):
    user_id: int
    username: str
    full_name: str
    role: str
    event_count: int
    total_risk_score: int


class SystemHealthOut(BaseModel):
    database: str
    rate_limiter: str
    audit_chain: str
    backup_status: str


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
    top_risky_users: List[RiskyUserOut] = Field(default_factory=list)
    system_health: Optional[SystemHealthOut] = None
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


class BreakGlassCreate(BaseModel):
    patient_id: int
    justification: str = Field(..., min_length=10, max_length=1000)
    duration_minutes: int = Field(default=60, ge=5, le=240)


class BreakGlassReview(BaseModel):
    review_notes: str = Field(..., min_length=3, max_length=2000)


class BreakGlassOut(BaseModel):
    id: int
    user_id: int
    username: str
    patient_id: int
    patient_mrn: str
    justification: str
    granted_at: datetime
    expires_at: datetime
    revoked_at: Optional[datetime]
    reviewed_by: Optional[int]
    review_notes: str
    reviewed_at: Optional[datetime]


class RosterExceptionCreate(BaseModel):
    user_id: int
    exception_type: str = Field(default="on_call", pattern=r"^(on_call|shift_swap|overtime)$")
    reason: str = Field(..., min_length=3, max_length=255)
    start_at: datetime
    end_at: datetime


class RosterExceptionOut(BaseModel):
    id: int
    user_id: int
    username: str
    exception_type: str
    reason: str
    start_at: datetime
    end_at: datetime
    created_at: datetime


class UserBaselineOut(BaseModel):
    user_id: int
    usual_hours_json: str
    usual_ips_json: str
    usual_subnets_json: str
    usual_patients_json: str
    usual_departments_json: str
    avg_daily_views: str
    std_daily_views: str
    avg_daily_downloads: str
    std_daily_downloads: str
    sample_count: int
    updated_at: datetime
