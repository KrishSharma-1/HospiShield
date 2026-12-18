# HospitalShield — REST API Contract (`/api/v1`)

> A machine-readable OpenAPI schema (`frontend/openapi.json`) and generated TypeScript contract (`frontend/src/api/openapi-schema.d.ts`) are maintained via `scripts/export_openapi.py` and `npm run gen:api`.

## 1. Conventions
- **Base URL:** `/api/v1`
- **Authentication:** `Authorization: Bearer <access_token>` (short-lived JWT tied to an active, unrevoked row in `user_sessions`).
- **Client IP Extraction:** Honors `X-Forwarded-For` right-to-left **only** when the direct socket peer belongs to configured `TRUSTED_PROXIES`.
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
| Manage Users, Roles, Roster Exceptions & Policies | Full | No | No | No | Read-only |
| Rotate PHI Encryption Keys (`rotate-keys`) | Full | No | No | No | No |
| Register Patients / Edit Demographics | Full | Read assigned | Read assigned | Full | No clinical PII |
| Break-Glass Emergency Patient Access | Review | Activate (justified) | Activate (justified) | No | Review |
| View / Edit Diagnoses & Prescriptions | Read (audit) | Assigned Full | Assigned Read + Treatment/Obs | **403 Denied** | **403 Denied** |
| Upload / Download Medical Documents | Read/Quarantine | Assigned Full | Assigned Read | **403 Denied** | **403 Denied** |
| Security Dashboard, Triage, Incidents & Alerts | Full | No | No | No | Full |
| View & Verify Audit Logs | Full | No | No | No | Full |
| Create / Verify / Restore Backups | Full | No | No | No | No |
| Run Controlled HTTP Threat Simulations | Full | No | No | No | Full |

---

## 3. Endpoint Specifications

### Module 1 — Authentication & Self-Service Account Security (`/api/v1/auth`)
- `POST /auth/login` — Validates credentials (`Argon2id`) with `extra="forbid"`. Enforces pluggable rate limiting (`RedisRateLimiter` / `InMemoryRateLimiter`) and per-`(username, ip_address)` exponential-backoff lockouts. Returns uniform HTTP `401` `"Invalid username or password."` for unknown usernames, bad passwords, and deactivated accounts while logging specific internal reasons (`user_not_found`, `wrong_password`, `account_deactivated`). Issues access JWT or `mfa_required: true` challenge token.
- `POST /auth/mfa/verify` — Verifies 6-digit TOTP against encrypted secret; tracks repeated MFA failures (`mfa_failure_burst`).
- `POST /auth/mfa/setup` — Generates TOTP provisioning secret + `otpauth://` URI (rendered as a QR code in UI; never logged).
- `POST /auth/mfa/enable` — Confirms TOTP code and activates MFA on account.
- `POST /auth/logout` — Revokes current `user_sessions` row and writes audit entry.
- `GET /auth/me` — Returns authenticated user profile, role, department, and permissions.
- `GET /auth/sessions` — Lists active (non-revoked, non-expired) sessions for current user.
- `DELETE /auth/sessions/{session_id}` — Revokes a specific session owned by the current user.
- `POST /auth/change-password` — Verifies current password, re-hashes new password, and revokes other active sessions.
- `POST /auth/password-reset/request` & `POST /auth/password-reset/confirm` — Issues hashed 15-minute single-use token (generic response; `dev_reset_token` surfaced only when `APP_ENV=development`) and resets password + revokes active sessions.

### Users, Baselines, Roster Exceptions & Policies (`/api/v1`)
- `GET /users`, `POST /users`, `PATCH /users/{user_id}`, `POST /users/{user_id}/unlock` — Staff lifecycle governance (Admin clears `LoginLockout` via `/unlock`).
- `GET /users/{user_id}/baseline` — Inspect learned per-user behavioural baseline (`usual_hours_json`, `known_ips_json`, `avg_daily_views`, `avg_daily_downloads`).
- `GET /roles` & `GET /departments` — Reference lists for RBAC & ABAC assignment.
- `GET /policies` & `PATCH /policies/{policy_key}` — Read/update configurable thresholds and risk-factor weights (`weight_new_ip`, `weight_off_hours`, `weight_outside_assignment`, `weight_volume_zscore`, `weight_vip_access`, `dedup_cooldown_minutes`, etc.).
- `GET /roster-exceptions`, `POST /roster-exceptions`, `DELETE /roster-exceptions/{exception_id}` — Manage temporary on-call / shift overrides so scheduled night coverage avoids false off-hours alerts.

### Module 2 — Patients, Break-Glass, Records & Documents (`/api/v1`)
- `GET /patients`, `POST /patients`, `GET /patients/{patient_id}`, `PATCH /patients/{patient_id}`, `POST /patients/{patient_id}/assignments` — Scoped directory & HKDF AES-256-GCM encrypted demographics (`phone`, `address`).
- `GET /break-glass`, `POST /break-glass`, `POST /break-glass/{session_id}/review` — Time-limited emergency patient access requiring clinical justification; suppresses false-positive alerts while active and requires post-hoc Admin/Security Officer review.
- `GET /records?patient_id=...`, `POST /records`, `PATCH /records/{record_id}`, `GET /records/{record_id}/versions` — Encrypted clinical fields (`diagnosis`, `prescription`, `treatment_notes`) + immutable versioned snapshots.
- `GET /documents?patient_id=...`, `POST /documents/upload`, `GET /documents/{document_id}/download` — Upload validation (allowlist, `<= 5 MB`, magic bytes, extension + Shannon entropy ransomware heuristic, burst tracking), AES-GCM vault storage, and tracked downloads.

### Modules 3, 4 & 5 — Security Monitoring, Triage & Correlation (`/api/v1/security`)
- `GET /security/dashboard` — Counts, trends, `top_risky_users`, `system_health`, `audit_chain_valid`, `recent_incidents`, and `recent_events`.
- `GET /security/events` & `PATCH /security/events/{event_id}` — Filterable alerts with explainable `risk_score`, `risk_factors_json`, `unusual_summary`, `occurrence_count`, plus triage (`assigned_analyst_id`, `triage_notes`, `status`: `open`/`acknowledged`/`investigating`/`resolved`/`false_positive`). Marking `false_positive` feeds back into policy threshold tuning (`>= 2` FPs nudge relevant threshold safely).
- `GET /security/incidents`, `POST /security/incidents`, `PATCH /security/incidents/{incident_id}` — Kill-chain correlated incidents (`timeline_json`) and analyst workflow.
- `GET /security/notifications` & `PATCH /security/notifications/{notification_id}/read` — In-app alerts paired with optional external SMTP email and Slack/Teams webhooks (`notification_service.py`).
- `POST /security/rotate-keys` — Admin-only live re-encryption of encrypted patient/record fields to the latest `AES_KEY_VERSION`.

### Module 6 — Tamper-Evident Audit Logging (`/api/v1/audit`)
- `GET /audit/logs` — Filterable audit trail.
- `POST /audit/verify` — Verifies entire SHA-256 hash chain from `sequence_no = 1` and checks sync against commit-coupled JSONL mirror.
- `DELETE /audit/logs/{id}` — Intentionally returns **403 Forbidden** and logs a **Critical** audit-tampering alert if probed.

### Module 7 — Backup & Recovery (`/api/v1/backups`)
- `GET /backups`, `POST /backups`, `POST /backups/{version_id}/verify`, `POST /backups/{version_id}/restore` — Encrypted, SHA-256-verified backups in isolated storage; non-destructive restore preserving all existing backup versions.

### Module 8 — Controlled Threat Simulation Lab (`/api/v1/simulations`)
- `GET /simulations/scenarios` & `POST /simulations/run/{scenario_id}` — Executes safe local simulations against synthetic targets (Admin & Security Officer only).
