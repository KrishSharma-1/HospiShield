# HospitalShield — Testing & Evaluation Report

> **Important Scope Note:** All metrics below were measured in a controlled local laboratory environment against **synthetic test cases** (`SQLite` + `FastAPI TestClient` / local `Uvicorn`). They demonstrate prototype correctness on defined scenarios and **do not** represent real-world clinical or enterprise SOC effectiveness.

---

## 1. Automated Test Suite Summary

| Suite | Command | Scope Covered | Observed Result |
|---|---|---|---|
| **Backend Foundation & Security (`pytest`)** | `.\.venv\Scripts\python.exe -m pytest -v` | 21-table schema, FK enforcement, idempotent seed, Argon2id/AES-GCM/TOTP, MFA + session revocation + expiry, brute-force lockout + unlock, deactivated account probe, RBAC + IDOR (`403`), SQLi safety, `record_versions`, file upload validation + ransomware marker quarantine, bulk download detection, audit hash-chain tamper detection, backup integrity + safe restore, all 7 simulation scenarios, dashboard | **9 passed, 0 failed** (36.22s) |
| **Frontend Type Checking** | `npm run typecheck` (`tsc --noEmit`) | All TypeScript types across 16 pages, API client, and AuthContext | **0 errors** |
| **Frontend Component Tests (`vitest`)** | `npx vitest run --pool=forks` | `LoginPage` synthetic demo rendering & `RiskBadge` states | **2 passed, 0 failed** (1 test file) |
| **Frontend Production Build** | `npm run build` (`tsc -b && vite build`) | Production bundle compilation | **Succeeded** (`2191` modules transformed) |
| **Live Uvicorn HTTP Smoke Check** | `uvicorn app.main:app` + `Invoke-RestMethod` | Live `/health`, `/auth/login`, `/security/dashboard`, `/audit/verify` | `HEALTH=ok`, `ROLE=admin`, `PATIENTS=5`, `AUDIT_VALID=True` |

---

## 2. Synthetic Threat Detection Benchmark (`scripts/run_simulations.py`)

Measured on an isolated temporary database seeded with synthetic hospital staff, patients, and baseline records:

| Metric | Observed Result (Run 1 — Idle) | Observed Result (Run 2 — Post-Fix Clean Exit) |
|---|---|---|
| **Synthetic Threat Scenarios Tested** | `7` | `7` |
| **Scenarios Detected** | `7 / 7 (100.0%)` | `7 / 7 (100.0%)` |
| **Benign Baseline Actions Evaluated** | `4` | `4` |
| **False Positives on Benign Baseline** | `0 (0.0%)` | `0 (0.0%)` |
| **Mean Detection Latency (Rule Engine)** | `50.80 ms` | `166.72 ms` |
| **Mean Sample API Response Time** | `356.77 ms` *(includes Argon2id logins)* | `1894.17 ms` *(under concurrent Vitest load)* |
| **Unauthorized Access Probes Blocked (`403`)** | `3 / 3` | `3 / 3` |
| **Backup Recovery After Ransomware Sim** | `True` | `True` |

---

## 3. Known Limitations & Honest Engineering Assessment

1. **PostgreSQL vs. SQLite Local Execution:** Docker and PostgreSQL CLI (`psql`) were not installed on the development machine, so automated runs executed against SQLite (`PRAGMA foreign_keys=ON`). PostgreSQL 16 compatibility is wired through SQLAlchemy 2.0, `psycopg[binary]`, Alembic migrations, and `docker-compose.yml`, and should be verified in a Docker/PostgreSQL environment prior to team viva if deploying multi-container.
2. **Ransomware Detection Scope:** Simple extension (`.locked`) and synthetic marker checks demonstrate quarantine and alert workflows; they cannot reliably detect real-world novel or obfuscated ransomware. Versioning and logically isolated backups provide the primary resilience layer.
3. **Single-Host Audit Hash Chain Limits:** If an attacker compromises OS root or DB admin privileges on a single host and rewrites both `audit_logs` and the local JSONL mirror, local hash chaining alone cannot guarantee immutability. Remote write-once (WORM) log shipping is required in production.
4. **In-Memory Rate Limiter:** The per-IP login rate limiter uses an in-memory sliding window suitable for single-process prototypes; multi-worker production deployments require Redis or an API gateway.
5. **Legal & Regulatory Status:** This prototype uses synthetic data only and is **not** certified or compliant with India's DPDP Act, 2023 or clinical healthcare regulations.
