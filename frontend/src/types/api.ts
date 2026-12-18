export type UserRole = 'admin' | 'doctor' | 'nurse' | 'receptionist' | 'security_officer';

export interface UserProfile {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: UserRole;
  role_description: string;
  department_id: number;
  department_code: string;
  department_name: string;
  is_active: boolean;
  mfa_enabled: boolean;
  permissions: string[];
  work_start_hour: number;
  work_end_hour: number;
}

export interface LoginResponse {
  access_token?: string | null;
  token_type: string;
  mfa_required: boolean;
  mfa_challenge_token?: string | null;
  expires_at?: string | null;
  user?: UserProfile | null;
  security_warning?: string | null;
}

export interface UserOut {
  id: number;
  username: string;
  email: string;
  full_name: string;
  role: UserRole;
  department_code: string;
  department_name: string;
  is_active: boolean;
  mfa_enabled: boolean;
  failed_login_count: number;
  locked_until: string | null;
  work_start_hour: number;
  work_end_hour: number;
  created_at: string;
}

export interface DepartmentOut {
  id: number;
  code: string;
  name: string;
  is_clinical: boolean;
}

export interface RoleOut {
  id: number;
  name: string;
  description: string;
}

export interface PolicyOut {
  id: number;
  key: string;
  value: string;
  description: string;
  updated_at: string;
}

export interface PatientOut {
  id: number;
  mrn: string;
  full_name: string;
  dob: string;
  gender: string;
  phone: string;
  address: string;
  emergency_contact: string;
  blood_group: string;
  appointment_info: string | null;
  department_id: number;
  department_code: string;
  department_name: string;
  created_at: string;
  updated_at: string;
}

export interface AssignmentOut {
  id: number;
  patient_id: number;
  staff_user_id: number;
  staff_username: string;
  staff_full_name: string;
  staff_role: string;
  assignment_role: string;
  active: boolean;
  assigned_at: string;
}

export interface RecordOut {
  id: number;
  patient_id: number;
  patient_name: string;
  patient_mrn: string;
  department_id: number;
  department_code: string;
  record_type: string;
  title: string;
  diagnosis: string;
  prescription: string;
  treatment_notes: string;
  confidentiality_level: string;
  current_version: number;
  is_deleted: boolean;
  created_by: number | null;
  updated_by: number | null;
  created_at: string;
  updated_at: string;
}

export interface RecordVersionOut {
  id: number;
  record_id: number;
  version_number: number;
  snapshot_json: string;
  modified_by: number | null;
  modified_by_name: string | null;
  change_reason: string;
  created_at: string;
}

export interface DocumentOut {
  id: number;
  patient_id: number;
  patient_mrn: string;
  record_id: number | null;
  original_filename: string;
  mime_type: string;
  file_size_bytes: number;
  sha256_hash: string;
  is_encrypted: boolean;
  is_quarantined: boolean;
  version_number: number;
  uploaded_by: number | null;
  created_at: string;
}

export interface SecurityEventOut {
  id: number;
  event_uid: string;
  category: string;
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical';
  risk_score: number;
  detection_reason: string;
  recommended_response: string;
  user_id: number | null;
  username: string | null;
  source_ip: string;
  status: string;
  assigned_analyst_id?: number | null;
  assigned_analyst_name?: string | null;
  triage_notes?: string;
  tuning_applied?: string | null;
  is_simulated: boolean;
  metadata_json: string;
  risk_factors_json?: string;
  unusual_summary?: string;
  occurrence_count?: number;
  detected_at: string;
  last_seen_at?: string;
}

export interface IncidentOut {
  id: number;
  incident_uid: string;
  title: string;
  severity: 'Low' | 'Medium' | 'High' | 'Critical';
  status: 'open' | 'investigating' | 'resolved';
  assigned_officer_id: number | null;
  assigned_officer_name: string | null;
  primary_user_id?: number | null;
  summary: string;
  investigation_notes: string;
  resolution_notes: string;
  timeline_json?: string;
  linked_event_ids: number[];
  created_at: string;
  updated_at: string;
}

export interface NotificationOut {
  id: number;
  target_role: string;
  severity: string;
  title: string;
  message: string;
  event_id: number | null;
  is_read: boolean;
  created_at: string;
}

export interface AuditLogOut {
  id: number;
  sequence_no: number;
  user_id: number | null;
  username: string | null;
  action: string;
  resource_type: string;
  resource_id: string;
  result: string;
  session_id: string | null;
  request_id: string;
  details_json: string;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
}

export interface AuditVerifyResponse {
  valid: boolean;
  checked_entries: number;
  mirror_entries: number;
  mirror_in_sync: boolean;
  broken_at_sequence: number | null;
  message: string;
}

export interface DashboardTrendPoint {
  label: string;
  successful_logins: number;
  failed_logins: number;
  security_events: number;
  downloads: number;
}

export interface RiskBreakdownItem {
  risk_level: string;
  count: number;
}

export interface RiskyUserOut {
  user_id: number;
  username: string;
  full_name: string;
  role: string;
  event_count: number;
  total_risk_score: number;
}

export interface SystemHealthOut {
  database: string;
  rate_limiter: string;
  audit_chain: string;
  backup_status: string;
}

export interface DashboardResponse {
  total_users: number;
  active_users: number;
  total_patients: number;
  total_records: number;
  successful_logins: number;
  failed_logins: number;
  suspicious_events: number;
  high_risk_alerts: number;
  unusual_downloads: number;
  file_modification_events: number;
  open_incidents: number;
  latest_backup_status: string;
  latest_backup_at: string | null;
  audit_chain_valid: boolean;
  trends: DashboardTrendPoint[];
  risk_breakdown: RiskBreakdownItem[];
  top_risky_users?: RiskyUserOut[];
  system_health?: SystemHealthOut | null;
  recent_incidents: IncidentOut[];
  recent_events: SecurityEventOut[];
}

export interface SessionOut {
  id: number;
  ip_address: string;
  user_agent: string;
  created_at: string;
  expires_at: string;
  is_current: boolean;
}

export interface BreakGlassOut {
  id: number;
  user_id: number;
  username: string;
  patient_id: number;
  patient_mrn: string;
  justification: string;
  granted_at: string;
  expires_at: string;
  revoked_at: string | null;
  reviewed_by: number | null;
  review_notes: string;
  reviewed_at: string | null;
}

export interface BackupVersionOut {
  id: number;
  backup_id: number;
  version_label: string;
  archive_filename: string;
  sha256_checksum: string;
  record_count: number;
  document_count: number;
  is_encrypted: boolean;
  verification_status: string;
  verified_at: string | null;
  created_at: string;
}

export interface BackupOut {
  id: number;
  backup_uid: string;
  storage_root: string;
  notes: string;
  created_at: string;
  versions: BackupVersionOut[];
}

export interface RestoreResponse {
  restored_version_label: string;
  records_restored: number;
  documents_restored: number;
  quarantined_cleared: number;
  total_available_backups: number;
  message: string;
}

export interface SimulationScenarioOut {
  id: string;
  title: string;
  threat_category: string;
  description: string;
  expected_risk: string;
}

export interface SimulationRunResponse {
  scenario_id: string;
  title: string;
  detected: boolean;
  latency_ms: number;
  events_generated: SecurityEventOut[];
  details: Record<string, unknown>;
}
