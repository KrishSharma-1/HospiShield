# HospitalShield — System Architecture & Diagrams

## 1. High-Level System Architecture

HospitalShield uses a modular three-tier architecture with defense-in-depth enforcement at the API boundary, service layer, database layer, and isolated file/backup storage.

```mermaid
flowchart LR
    subgraph Client["Frontend (React + TypeScript + Vite + Tailwind + Recharts)"]
        UI["16 Role-Scoped Pages & Simulation Lab"]
    end

    subgraph API["Backend (FastAPI + Pydantic v2)"]
        Auth["Auth & Session Guard (Argon2id, JWT, TOTP MFA, Rate Limiter)"]
        RBAC["RBAC + Department + Patient Assignment Guard"]
        Core["Patient, Record Versioning & Encrypted Vault Services"]
        Detect["Explainable Threat Detection & Risk Scoring Engine"]
        Audit["Tamper-Evident Audit Logger (SHA-256 Hash Chain)"]
        Backup["Isolated Backup & Safe Restore Service"]
    end

    subgraph Storage["Data & Isolated Storage"]
        DB[("PostgreSQL 16 / Local SQLite Dev DB")]
        Vault["Encrypted Medical Document Vault"]
        AuditMirror["Append-Only External Audit Log Mirror"]
        BackupStore["Logically Isolated Backup Store"]
    end

    UI -->|"HTTPS / JSON + Bearer JWT"| Auth
    Auth --> RBAC
    RBAC --> Core
    RBAC --> Detect
    Core --> Detect
    Core --> Audit
    Detect --> Audit
    Core --> DB
    Detect --> DB
    Audit --> DB
    Audit --> AuditMirror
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
        UC1["Authenticate with Password + Optional MFA"]
        UC2["Manage Staff, Roles, Departments & Security Policies"]
        UC3["Register Patients & Update Demographics"]
        UC4["View Assigned Patients & Update Clinical Records / Prescriptions"]
        UC5["View Assigned Patients & Record Treatment Observations"]
        UC6["Upload & Download Encrypted Medical Documents"]
        UC7["Monitor Security Dashboard, Alerts & Threat Trends"]
        UC8["Investigate & Resolve Security Incidents"]
        UC9["Inspect & Verify Tamper-Evident Audit Chain"]
        UC10["Create, Verify & Restore Isolated Backups"]
        UC11["Run Controlled Threat Simulations"]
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
    USERS ||--o{ LOGIN_ATTEMPTS : attempts
    USERS ||--o{ PATIENT_ASSIGNMENTS : assigned_staff
    PATIENTS ||--o{ PATIENT_ASSIGNMENTS : has_staff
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

---

## 4. Data-Flow Diagram (Level 1)

```mermaid
flowchart TD
    Staff["Authenticated Staff / Attacker Simulation"] -->|"1. Request + JWT"| Gateway["FastAPI Auth & Policy Middleware"]
    Gateway -->|"2. Record Login / Auth Outcome"| LoginTbl[("login_attempts / user_sessions")]
    Gateway -->|"3. Enforce Role + Dept + Assignment"| Service["Domain Services (Records / Docs / Backups)"]
    Service -->|"4. Parameterized Read/Write"| CoreDB[("patients / patient_records / record_versions")]
    Service -->|"5. Encrypt / Decrypt AES-GCM"| DocVault[("Encrypted Document Vault")]
    Service -->|"6. Emit Telemetry Event"| Detector["Rule-Based Threat Detection Engine"]
    Gateway -->|"6b. Emit Denied / Auth Failure Event"| Detector
    Detector -->|"7. Store Risk-Scored Event"| SecDB[("security_events / notifications")]
    Service -->|"8. Append Hash-Chained Record"| AuditSvc["Audit Chain Service"]
    Gateway -->|"8b. Append Auth/Denied Record"| AuditSvc
    AuditSvc -->|"9. Write Chained Entry"| AuditDB[("audit_logs + append-only mirror")]
    AdminSO["Admin / Security Officer"] -->|"10. Triage, Verify Chain, Restore Backup"| Service
```
