# HospitalShield — System Architecture & Diagrams

## 1. High-Level System Architecture

HospitalShield uses a modular three-tier architecture with defense-in-depth enforcement across the proxy/API boundary, service layer, database layer, and logically isolated file/backup storage.

```mermaid
flowchart LR
    subgraph Client["Frontend (React + TypeScript + Vite + Tailwind + Recharts)"]
        UI["Role-Scoped Dashboards, Patient Records, Triage, Simulation Lab, Guided Demo"]
        APIClient["OpenAPI-Typed Fetch Client (openapi-typescript)"]
    end

    subgraph API["Backend (FastAPI + Pydantic v2 + SQLAlchemy 2.0)"]
        Proxy["Trusted-Proxy IP Guard & Pluggable Rate Limiter (Redis / In-Memory)"]
        Auth["Auth & Session Guard (Argon2id, JWT, QR TOTP MFA, Self-Service Reset)"]
        RBAC["RBAC + Department + Assignment + Break-Glass Guard"]
        Core["Patient, Record Versioning, Field AES-256-GCM (HKDF) & Vault Services"]
        Detect["Behavioural Baseline & Weighted Threat Detection Engine + Correlation"]
        Audit["Race-Safe Tamper-Evident Audit Logger (SHA-256 Hash Chain)"]
        Notify["In-App + Optional SMTP & Slack/Teams Webhook Dispatcher"]
        Backup["Isolated Backup, Verification & Non-Destructive Restore Service"]
    end

    subgraph Storage["Data & Isolated Storage"]
        DB[("PostgreSQL 16 / Local SQLite Dev DB")]
        Vault["Encrypted Medical Document Vault"]
        AuditMirror["Commit-Coupled Append-Only JSONL Audit Mirror"]
        BackupStore["Logically Isolated Encrypted Backup Store"]
    end

    APIClient -->|"HTTPS / JSON + Bearer JWT"| Proxy
    UI --> APIClient
    Proxy --> Auth
    Auth --> RBAC
    RBAC --> Core
    RBAC --> Detect
    Core --> Detect
    Core --> Audit
    Detect --> Notify
    Detect --> Audit
    Core --> DB
    Detect --> DB
    Audit --> DB
    Audit -.->|"After Successful Commit"| AuditMirror
    Core --> Vault
    Backup --> DB
    Backup --> Vault
    Backup --> BackupStore
```

---

## 2. Use-Case Diagram

```mermaid
flowchart TB
    Admin(["Hospital Administrator"])
    Doctor(["Doctor"])
    Nurse(["Nurse"])
    Receptionist(["Receptionist"])
    SecOfficer(["Security Officer"])

    subgraph HospitalShield["HospitalShield Platform"]
        UC1["Authenticate (Password + Optional QR TOTP MFA + Session Revocation + Self-Service Reset)"]
        UC2["Manage Staff, Roles, Roster Exceptions, Key Rotation & Security Policies"]
        UC3["Register Patients & Update Encrypted Demographics"]
        UC4["View Assigned Patients, Clinical Records, Prescriptions & Break-Glass Access"]
        UC5["View Assigned Patients & Update Permitted Treatment Notes"]
        UC6["Upload & Download Encrypted Medical Documents (Entropy + Burst Checked)"]
        UC7["Monitor Security Dashboard, Top Risky Users, Trends & System Health"]
        UC8["Triage Events (Assign, Notes, FP Auto-Tuning) & Resolve Correlated Incidents"]
        UC9["Inspect & Verify SHA-256 Audit Chain + Review Break-Glass Sessions"]
        UC10["Create, Verify & Safely Restore Isolated Backups"]
        UC11["Run Controlled HTTP Threat Simulations"]
    end

    Admin --> UC1
    Admin --> UC2
    Admin --> UC7
    Admin --> UC8
    Admin --> UC9
    Admin --> UC10
    Admin --> UC11

    Doctor --> UC1
    Doctor --> UC4
    Doctor --> UC6

    Nurse --> UC1
    Nurse --> UC5

    Receptionist --> UC1
    Receptionist --> UC3

    SecOfficer --> UC1
    SecOfficer --> UC7
    SecOfficer --> UC8
    SecOfficer --> UC9
    SecOfficer --> UC11
```

---

## 3. Entity-Relationship (ER) Diagram

```mermaid
erDiagram
    DEPARTMENTS ||--o{ USERS : employs
    ROLES ||--o{ USERS : assigned_to
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : included_in
    USERS ||--o{ USER_SESSIONS : opens
    USERS ||--o{ PASSWORD_RESET_TOKENS : requests
    USERS ||--o| USER_BASELINES : profiled_by
    USERS ||--o{ ROSTER_EXCEPTIONS : scheduled_for
    USERS ||--o{ BREAK_GLASS_SESSIONS : activates
    USERS ||--o{ LOGIN_ATTEMPTS : attempts
    USERS ||--o{ PATIENT_ASSIGNMENTS : assigned_staff
    PATIENTS ||--o{ PATIENT_ASSIGNMENTS : has_staff
    PATIENTS ||--o{ BREAK_GLASS_SESSIONS : accessed_under
    DEPARTMENTS ||--o{ PATIENTS : belongs_to
    PATIENTS ||--o{ PATIENT_RECORDS : owns
    PATIENT_RECORDS ||--o{ RECORD_VERSIONS : tracks
    PATIENT_RECORDS ||--o{ MEDICAL_DOCUMENTS : attaches
    PATIENTS ||--o{ MEDICAL_DOCUMENTS : owns
    USERS ||--o{ ACCESS_LOGS : generates
    PATIENTS ||--o{ ACCESS_LOGS : subject_of
    USERS ||--o{ AUDIT_LOGS : performs
    USERS ||--o{ SECURITY_EVENTS : triggers
    SECURITY_INCIDENTS ||--o{ INCIDENT_EVENTS : links
    SECURITY_EVENTS ||--o{ INCIDENT_EVENTS : included_in
    SECURITY_EVENTS ||--o{ NOTIFICATIONS : emits
    BACKUPS ||--o{ BACKUP_VERSIONS : contains
    USERS ||--o{ SECURITY_POLICIES : configures
```

*(Plus `login_lockouts` keyed by `(username, ip_address)` for exponential-backoff brute-force isolation without blocking legitimate staff on other hosts.)*

---

## 4. Data-Flow Diagram (Level 1)

```mermaid
flowchart TD
    Staff["Authenticated Staff / HTTP Client"] -->|"1. Request + JWT"| Gateway["Trusted-Proxy & Rate-Limit + FastAPI Auth Guard"]
    Gateway -->|"2. Check/Record Lockout & Login Outcome"| LoginTbl[("login_attempts / login_lockouts / user_sessions")]
    Gateway -->|"3. Enforce Role + Dept + Assignment / Break-Glass"| Service["Domain Services (Patients / Records / Docs / Backups)"]
    Service -->|"4. Parameterized Read/Write + HKDF AES-GCM Fields"| CoreDB[("patients / patient_records / record_versions")]
    Service -->|"5. Encrypt / Decrypt AES-GCM"| DocVault[("Encrypted Document Vault")]
    Service -->|"6. Update Baselines & Score Risk Factors"| Detector["Weighted Behavioural & Correlation Engine"]
    Gateway -->|"6b. Emit Auth / Lockout / Violation Telemetry"| Detector
    Detector -->|"7. Deduplicate, Correlate & Dispatch Alerts"| SecDB[("security_events / security_incidents / notifications")]
    Service -->|"8. Acquire Sequence Lock & Append Hash Entry"| AuditSvc["Race-Safe Audit Chain Service"]
    Gateway -->|"8b. Append Auth/Denied Entry"| AuditSvc
    AuditSvc -->|"9. DB Commit + Post-Commit Mirror Flush"| AuditDB[("audit_logs + JSONL mirror")]
    AdminSO["Admin / Security Officer"] -->|"10. Triage, Tune Policies, Verify Chain, Restore Backup"| Service
```
