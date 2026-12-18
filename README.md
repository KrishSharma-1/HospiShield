# HospitalShield

**Intelligent Hospital Records Protection, Cybersecurity & Threat Detection Platform**  
*VTU `1BCP308` Community / Societal Engineering Project Prototype*

> **Notice:** HospitalShield is an educational defensive cybersecurity prototype built exclusively with **synthetic data**. It is **not** certified for clinical production use and does not provide automated legal compliance with India's Digital Personal Data Protection (DPDP) Act, 2023 or healthcare regulations.

---

## Project Vision

Hospitals handle sensitive personal, clinical, diagnostic, and billing data. External cyberattacks (credential stuffing, ransomware, SQL injection, phishing) and internal misuse (curiosity snooping, privilege abuse, bulk data exfiltration, audit tampering) threaten both patient privacy and continuity of care.

**HospitalShield** demonstrates a centralized, defense-in-depth hospital record vault and Security Operations Center (SOC) prototype featuring:
1. **Least-Privilege Access Control:** Backend-enforced RBAC + department + patient-assignment scoping across 5 roles (`admin`, `doctor`, `nurse`, `receptionist`, `security_officer`).
2. **Secure Authentication:** Argon2id password hashing, JWT + revocable server-side sessions, optional TOTP MFA, rate limiting, and temporary account lockouts.
3. **Protected Records & Document Vault:** Immutable `record_versions` history and AES-256-GCM encrypted document storage with file-type/size/magic-byte validation.
4. **Explainable Threat Detection Engine:** Rule-based detection for brute force, deactivated-account probes, insider privilege violations, bulk downloads, unauthorized edits, and simulated ransomware activity.
5. **Tamper-Evident Audit Logging:** Cryptographically hash-chained `audit_logs` plus an append-only external log mirror and live chain-integrity verification.
6. **Isolated Backup & Non-Destructive Recovery:** Versioned, checksum-verified, encrypted backup bundles supporting safe recovery drills.
7. **Controlled Security Simulation Lab:** Safe, local, synthetic attack simulations for demonstration and quantitative evaluation.

---

## Documentation Index

- [Architecture, Use-Case, ER & Data-Flow Diagrams](docs/architecture.md)
- [Threat Model & Security Limitations](docs/threat-model.md)
- [REST API Contract & Permission Matrix](docs/api-contract.md)
- [Societal Research, Survey Questions & DPDP Act 2023 Notes](docs/research-and-dpdp.md)
- [GitHub Team Contribution Guidelines](docs/CONTRIBUTING.md)
- [Testing & Evaluation Report](docs/test-plan-and-report.md)
- [Installation & Live Demonstration Guide](docs/demo-guide.md)

---

## Quickstart (Cross-Platform)

### Option 1: One-Command Docker Compose (PostgreSQL 16 + FastAPI + Vite)
```bash
cp .env.example .env
docker compose up --build
```

### Option 2: Local Setup (Linux / macOS / Windows, No Docker Required)
From the repository root:
```bash
# 1. Install backend & frontend dependencies, migrate DB, and seed synthetic data
python scripts/manage.py setup   # or: make setup

# 2. Start backend (http://127.0.0.1:8000/docs) and frontend (http://127.0.0.1:5173)
python scripts/manage.py dev     # or: make dev

# 3. Run all linters, type checks, tests, and production build
python scripts/manage.py test    # or: make test

# 4. Run the synthetic threat simulation benchmark
python scripts/manage.py demo    # or: make demo
```

See [docs/demo-guide.md](docs/demo-guide.md) for manual commands, synthetic demo credentials, and the live demonstration script.

---

## Four-Member Team Structure

| Member | Ownership |
|---|---|
| **Member 1** | Frontend & UI/UX (React, TypeScript, Vite, Tailwind, Recharts, 16 pages) |
| **Member 2** | Backend & Database (FastAPI, SQLAlchemy 2.0, Alembic, Auth, Records, Backups) |
| **Member 3** | Cybersecurity & Threat Detection (Detection engine, Risk scoring, Audit hash chain, Encryption, Simulation Lab) |
| **Member 4** | Testing, Research & Documentation (Stakeholder research, Threat model, Pytest/security suite, Diagrams, VTU report) |
