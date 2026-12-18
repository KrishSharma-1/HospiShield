# HospitalShield — Threat Model & Security Architecture

## 1. Protected Assets
1. **Synthetic Patient PII & Clinical Records** (`patients.phone`, `patients.address`, `patient_records.diagnosis`, `prescription`, `treatment_notes`, `record_versions.snapshot_json` — encrypted at rest with versioned AES-256-GCM derived via HKDF-SHA256).
2. **Medical Documents** (`medical_documents` metadata + encrypted files in isolated vault storage).
3. **Authentication Credentials & Active Sessions** (`users.password_hash` via Argon2id, encrypted `mfa_secret_enc`, active `user_sessions`, hashed single-use `password_reset_tokens`, per-`(username, ip)` `login_lockouts`).
4. **Tamper-Evident Audit Trails** (`audit_logs` SHA-256 chain, `access_logs`, post-commit JSONL mirror).
5. **Backup Archives** (`backups`, `backup_versions` AES-GCM encrypted archives + SHA-256 manifests).
6. **Behavioural Profiles & Emergency Overrides** (`user_baselines`, `roster_exceptions`, `break_glass_sessions`).

---

## 2. STRIDE Threat Analysis & Mitigations

| Category | Threat Example (Hospital Context) | Implemented Defensive Control | Residual Risk / Prototype Limitation |
|---|---|---|---|
| **S — Spoofing** | Brute-force & password spraying; IP spoofing via `X-Forwarded-For`; login via deactivated former-employee account; account enumeration on `/login`; replayed/revoked JWT | Argon2id password hashing; fail-fast non-default secret check outside `development`; trusted-proxy-only `X-Forwarded-For` extraction; identical HTTP `401` `"Invalid username or password."` for bad user/wrong password/deactivated user (detailed reason audited internally); per-`(username, IP)` exponential-backoff lockouts; optional QR TOTP MFA; single-use self-service password reset tokens; session revocation checks | No hardware FIDO2/WebAuthn keys; public reset tokens still require SMTP in non-development deployments |
| **T — Tampering** | Concurrent audit chain forks; deleting/altering audit logs; ransomware mass file renames/high-entropy uploads; unauthorized clinical edits | Serialized audit append lock + unique `sequence_no` retry + post-commit-only JSONL mirror write; `DELETE`/`PATCH` audit endpoints return `403` + critical alert; SHA-256 chain + mirror sync verification; immutable `record_versions` snapshots; isolated encrypted backups | Single-host audit chain still trusts host OS/DB root; multi-host production requires external append-only SIEM/WORM storage |
| **R — Repudiation** | Staff denies accessing an unassigned patient or activating emergency override; analyst denies changing alert status | `access_logs`, `audit_logs` hash chain with `session_id` and `request_id`, mandatory justification + post-hoc Security Officer review on `break_glass_sessions`, audited incident/event triage changes | Clock integrity depends on host NTP in single-node deployments (dev clock override must never run in production) |
| **I — Information Disclosure** | Receptionist probing `/records`; horizontal IDOR across patients; DB file/snapshot leak revealing PHI; low-and-slow or bulk exfiltration; SQL injection; verbose stack errors | Strict backend RBAC + department + `patient_assignments` + `break_glass_sessions` checks (`403` before data return); versioned AES-256-GCM field encryption via HKDF with live key rotation; parameterized SQLAlchemy ORM queries; behavioural baseline mass-view + bulk-download risk factors; sanitized JSON error payloads | Prototype lacks HSM/KMS integration (keys loaded from env); low-and-slow exfiltration deliberately under the rolling window stays below alert threshold (measured honestly as 2 FN in our 32-day eval) |
| **D — Denial of Service** | Attacker intentionally locking out doctors via bad logins; login flooding; ransomware corrupting records | Lockouts scoped to `(username, ip_address)` so an attacker cannot lock out legitimate clinicians at other IPs; pluggable rate limiter (Redis + in-memory fallback); isolated verified backups with non-destructive restore preserving sole backups | Single-process in-memory rate-limiter fallback does not share counters across workers without Redis |
| **E — Elevation of Privilege** | Client forcing `simulated_phishing_flag` on `/login`; Nurse changing policies or restoring backups; Security Officer editing patient charts | `extra="forbid"` rejects spoofed login fields; `SecurityPolicy` & key rotation restricted to Admin; Security Officer explicitly denied patient PHI & clinical mutations; privileged action burst detector | Permission matrix must be reviewed alongside any newly added router |

---

## 3. Important Architectural Clarifications & Honest Limitations

1. **Suspicious Indicator != Malicious Verdict:** Off-hours access (respecting `HOSPITAL_TIMEZONE`, overnight shifts `start > end`, and `RosterException` overrides), unfamiliar subnets, or elevated viewing volume contribute named points to an explainable `risk_score` and open an event for human review by a Security Officer or Administrator. Analysts can mark `false_positive`, which gently feeds back to tune thresholds without muting critical protections.
2. **Low-and-Slow Evasion Trade-Off:** Very slow attackers who stay well below both rate limits and rolling volume thresholds inside normal shift hours from trusted IPs can evade anomaly thresholds without generating high false positives on busy clinicians. Our 32-day evaluation reports those measured false negatives rather than hiding them.
3. **Ransomware Heuristic Scope:** Combining mass-modification/rename bursts with Shannon entropy and suspicious extension checks is strictly a synthetic demonstration. Real kernel/endpoint ransomware operating outside the web API is invisible to an application-layer detector; immutable `record_versions` and isolated verified backups provide the recovery layer.
4. **Single-Host Audit Hash Chain:** Cryptographic chaining detects tampering in DB rows if not recomputed cleanly, and the external JSONL mirror raises the bar, yet full root compromise on the same host could rewrite both. Production hospitals need off-host WORM storage or remote syslog/SIEM forwarding.
5. **Legal & Regulatory Status:** HospitalShield contains synthetic data only and is **an educational prototype**. It is **not** certified or compliant with India's Digital Personal Data Protection Act, 2023 (DPDP) or clinical medical-device standards.
