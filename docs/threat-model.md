# HospitalShield — Threat Model & Security Architecture

## 1. Protected Assets
1. **Synthetic Patient PII & Clinical Records** (`patients`, `patient_records`, `record_versions`).
2. **Medical Documents** (`medical_documents` & encrypted files on disk).
3. **Authentication Credentials & Active Sessions** (`users.password_hash`, `users.mfa_secret_enc`, `user_sessions`).
4. **Tamper-Evident Audit Trails** (`audit_logs`, `access_logs`, external append-only log mirror).
5. **Backup Archives** (`backups`, `backup_versions`).

---

## 2. STRIDE Threat Analysis & Mitigations

| Category | Threat Example (Hospital Context) | Implemented Defensive Control | Residual Risk / Prototype Limitation |
|---|---|---|---|
| **S — Spoofing** | Brute-force password guessing; login via deactivated former-employee account; phished credentials from unfamiliar client | Argon2id hashing; configurable rate limit & temporary account lockout; `is_active` check raising high-severity alert; optional TOTP MFA; unfamiliar-context detection | No hardware FIDO2/WebAuthn keys; simulated IP/UA context in local tests |
| **T — Tampering** | Unauthorized edits to diagnosis/prescription; deleting/altering audit logs; ransomware encrypting/renaming files | Backend RBAC + patient assignment check; immutable `record_versions` snapshots; `DELETE/PATCH` on audit logs blocked (`403`) + critical alert; SHA-256 hash chain + external log mirror; isolated encrypted backups | A privileged OS/DB root compromise on a single host can still alter both local DB and local files; real production requires WORM/remote SIEM log shipping |
| **R — Repudiation** | Staff denies viewing or exporting a VIP patient's medical report | Mandatory `access_logs` + hash-chained `audit_logs` capturing `user_id`, `action`, `resource_id`, `result`, `session_id`, `request_id`, UTC timestamp | Clock accuracy depends on host NTP in single-node deployments |
| **I — Information Disclosure** | Receptionist querying `GET /api/v1/records/{id}`; IDOR by changing patient ID in URL; SQL injection; bulk download data theft; stack traces leaking DB info | Backend dependency verifies role + department + `patient_assignments` (returns `403`, never just UI hiding); SQLAlchemy parameterized queries; bulk-download sliding-window alert; sanitized error messages; AES-GCM encryption at rest | Local SQLite/dev mode relies on local `.env` key protection; production requires KMS/HSM |
| **D — Denial of Service** | Ransomware mass-modifying/renaming/deleting clinical documents; login flood | Mass file-operation & suspicious extension/test-marker detector; isolated non-destructive backup & restore workflow; sliding-window login rate limits | Extension checks alone **cannot** reliably detect novel or obfuscated ransomware; prototype monitors application-layer events only |
| **E — Elevation of Privilege** | Nurse attempting Admin policy change or backup restore; Doctor modifying user roles | Explicit permission matrix checked per endpoint; Security Officer intentionally blocked from clinical record writes; Admin-only backup restore | Requires periodic permission-matrix review as new endpoints are added |

---

## 3. Important Architectural Clarifications & Honest Limitations

1. **Suspicious Indicator != Malicious Verdict:** An employee accessing records outside normal shift hours or encountering a permission denial triggers an `open` security event for human review by a Security Officer or Administrator—never an automatic disciplinary verdict.
2. **Ransomware Detection Limits:** Checking suspicious extensions (`.locked`, `.enc`, `.crypted`) or known synthetic test markers is only a heuristic demonstration. Real ransomware often uses legitimate extensions, encrypted channels, or OS-level processes outside the web app. Hence HospitalShield pairs detection with **immutable record versioning** and **logically isolated, verified backups**.
3. **Audit Hash Chain Limits:** SHA-256 hash chaining detects row deletion, insertion, or modification within `audit_logs`. However, if an attacker gains full write access to the database *and* recalculates every subsequent hash, a pure DB hash chain alone cannot stop them. Therefore HospitalShield also enforces:
   - No `UPDATE`/`DELETE` API endpoints on audit records (explicit `403` + critical alert).
   - A separate append-only JSONL audit mirror file outside the database.
   - Inclusion of audit checksums in backup verification.
   - Architectural recommendation for write-once remote syslog/SIEM forwarding in real hospitals.
