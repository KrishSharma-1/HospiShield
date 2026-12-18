# HospitalShield — REST API Contract (`/api/v1`)

## 1. Conventions
- **Base URL:** `/api/v1`
- **Authentication:** `Authorization: Bearer <access_token>` (short-lived JWT tied to an active row in `user_sessions`).
- **Error Format (Sanitized — never exposes SQL, stack traces, passwords, or OTPs):**
```json
{
  "detail": "Access denied: insufficient permissions for medical records.",
  "error_code": "FORBIDDEN",
  "request_id": "req_8f3a21c9"
}
```

---

## 2. Role Permission Matrix

| Capability | Admin | Doctor | Nurse | Receptionist | Security Officer |
|---|---|---|---|---|---|
| Manage Users / Roles / Policies | Full | No | No | No | Read-only |
| Register Patients / Edit Demographics | Full | Read assigned | Read assigned | Full | No clinical PII |
| View / Edit Diagnoses & Prescriptions | Read (audit) | Assigned/Dept Full | Assigned Read + Obs/Treatment | **403 Denied** | **403 Denied** |
| Upload / Download Medical Documents | Read/Quarantine | Assigned Full | Assigned Read | **403 Denied** | **403 Denied** |
| View Security Dashboard, Alerts, Incidents | Full | No | No | No | Full |
| View & Verify Audit Logs | Full | No | No | No | Full |
| Create / Verify / Restore Backups | Full | No | No | No | No |
| Run Security Simulation Lab | Full | No | No | No | Full |

---

## 3. Endpoint Specifications

### Module 1 — Authentication (`/api/v1/auth`)
- `POST /auth/login` — Validates credentials (`Argon2id`), checks `is_active`, rate limits & lockout policy; returns token or `mfa_required: true` challenge token.
- `POST /auth/mfa/verify` — Verifies 6-digit TOTP against encrypted secret; issues session JWT.
- `POST /auth/mfa/setup` — Generates TOTP provisioning secret/URI for authenticated user (never logged).
- `POST /auth/mfa/enable` — Confirms TOTP code and activates MFA on account.
- `POST /auth/logout` — Revokes active `user_sessions` row and writes audit entry.
- `GET /auth/me` — Returns current user profile, role, department, and permissions.

### Users & Policies (`/api/v1/users`, `/api/v1/policies`)
- `GET /users` — List staff accounts (Admin, Security Officer).
- `POST /users` — Create staff account with role & department (Admin).
- `PATCH /users/{user_id}` — Update role, department, active status, shift hours (Admin).
- `POST /users/{user_id}/unlock` — Unlock temporarily locked account (Admin).
- `GET /roles` & `GET /departments` — Reference lists for RBAC & ABAC assignment.
- `GET /policies` & `PATCH /policies` — Read/update configurable thresholds (`max_failed_logins`, `lockout_minutes`, `bulk_download_threshold`, `work_hours_alert_enabled`, `require_mfa_for_privileged`).

### Module 2 — Patients, Records & Documents (`/api/v1/patients`, `/api/v1/records`, `/api/v1/documents`)
- `GET /patients` — Paginated, searchable directory scoped by role (Admin/Receptionist see directory; Doctor/Nurse see assigned/department patients).
- `POST /patients` — Register synthetic patient (Admin, Receptionist).
- `GET /patients/{patient_id}` — Patient profile (backend assignment check for clinical roles; `403` otherwise).
- `PATCH /patients/{patient_id}` — Update demographic fields (Admin, Receptionist).
- `POST /patients/{patient_id}/assignments` — Assign Doctor/Nurse to patient (Admin, Receptionist, Doctor).
- `GET /records?patient_id=...` — List records (denied for Receptionist & Security Officer; triggers security event if unauthorized).
- `POST /records` — Create medical record (`version_number=1`) + snapshot in `record_versions` (Doctor).
- `PATCH /records/{record_id}` — Update record, increment version, append immutable `record_versions` snapshot (Doctor full; Nurse treatment/observations only).
- `GET /records/{record_id}/versions` — Inspect full modification history.
- `GET /documents?patient_id=...` — List non-quarantined documents.
- `POST /documents/upload` — Validate extension allowlist, size limit (`<= 5 MB`), magic bytes, and ransomware/test-marker rules; encrypt via AES-GCM; store metadata.
- `GET /documents/{document_id}/download` — Decrypt & stream file to authorized user; log in `access_logs` and evaluate bulk-download rule.

### Modules 3, 4 & 5 — Security Monitoring, Alerts & Incidents (`/api/v1/security`)
- `GET /security/dashboard` — Aggregated counts (users, patients, login success/fail, suspicious events, high/critical alerts, unusual downloads, file events, backup status) + time-series trends for Recharts.
- `GET /security/events` — Filterable security events (`risk_level`, `category`, `status`, `is_simulated`).
- `PATCH /security/events/{event_id}` — Acknowledge / mark `false_positive` / link to incident.
- `GET /security/incidents` & `POST /security/incidents` — List or escalate security events into formal incidents.
- `PATCH /security/incidents/{incident_id}` — Update `status` (`open`, `investigating`, `resolved`), `assigned_officer_id`, `investigation_notes`, `resolution_notes`.
- `GET /security/notifications` & `PATCH /security/notifications/{id}/read` — Real-time alert inbox.

### Module 6 — Tamper-Evident Audit Logging (`/api/v1/audit`)
- `GET /audit/logs` — Searchable/filterable audit trail (Admin, Security Officer).
- `POST /audit/verify` — Recomputes entire SHA-256 hash chain from `sequence_no = 1` and compares against external append-only mirror; returns `{ valid: bool, checked_entries: int, broken_at_sequence: int | null }`.
- `DELETE /audit/logs/{id}` — Intentionally present to enforce **403 Forbidden** and emit a **Critical** audit-tampering security event if probed.

### Module 7 — Backup & Recovery (`/api/v1/backups`)
- `GET /backups` — List backup sets and versions with integrity metadata (Admin).
- `POST /backups` — Create encrypted, SHA-256-verified backup snapshot in isolated directory (Admin).
- `POST /backups/{version_id}/verify` — Re-hash archive and verify decryption/manifest integrity (Admin).
- `POST /backups/{version_id}/restore` — Non-destructive restore workflow (refuses to overwrite sole backup; restores missing/corrupted/quarantined records & documents) (Admin).

### Module 8 — Security Simulation Lab (`/api/v1/simulations`)
- `GET /simulations/scenarios` — Lists all controlled scenarios with expected detections.
- `POST /simulations/run/{scenario_id}` — Executes safe local simulation on synthetic records/accounts (`failed_logins`, `receptionist_record_probe`, `bulk_download`, `mass_file_ransomware`, `unauthorized_record_mod`, `deactivated_account_access`, `phishing_compromise`).
