# HospitalShield — Testing & Evaluation Report

> **Important Scope Note:** All metrics below were measured in a controlled local laboratory environment against **synthetic datasets and synthetic staff accounts** (`SQLite` + `FastAPI TestClient` + headless Microsoft Edge via Playwright). They demonstrate prototype correctness and detection behaviour on defined synthetic test cases and **do not** certify real-world clinical or enterprise SOC effectiveness.

---

## 1. Automated Verification Summary

| Suite | Command | Scope Covered | Observed Result |
|---|---|---|---|
| **Backend Lint (`ruff`)** | `ruff check app tests` | All Python backend source and test files | **All checks passed** |
| **Backend Type Check (`mypy`)** | `mypy app` | All `45` Python source files in `app/` | **0 issues** |
| **Backend Security & API Suite (`pytest-cov`)** | `pytest -v --cov=app --cov-report=term-missing --cov-fail-under=80` | Phase 0 fail-fast secrets; Phase 1 hardening (`X-Forwarded-For`, uniform auth errors, per-`(username, IP)` lockout, HKDF AES-GCM + key rotation, concurrent audit mirror, rate limiter); Phase 2 baselines, TZ/overnight shifts, weighted factors, dedup/correlation, break-glass; Phase 3 HTTP evaluation + adversarial evasion; Phase 4 triage/FP tuning, webhooks/SMTP, sessions/resets; Phase 5 IDOR/RBAC, backup corruption/missing/sole-backup preservation, audit tamper detection, evaluate CLI | **34 passed, 0 failed** (`345.11s`) — **89.65% backend coverage** (`3,241 / 3,615` statements; `engine.py` 94%, `auth.py` 94%, `audit_service.py` 89%, `backup_service.py` 85%) |
| **Frontend Type Checking (`tsc`)** | `npm run typecheck` | All TypeScript pages, components, OpenAPI schema types, and tests | **0 errors** |
| **Frontend Lint (`eslint`)** | `npm run lint` | Entire React/TypeScript frontend codebase | **0 errors** (`2` React Fast Refresh warnings in `AuthContext.tsx`) |
| **Frontend Component Tests (`vitest`)** | `npx vitest run --pool=forks` | `LoginPage` synthetic account UI, theme toggle rendering, `RiskBadge` states | **2 passed, 0 failed** (`1` test file) |
| **Frontend Production Build (`vite`)** | `npm run build` | Production compilation & bundling (`tsc -b && vite build`) | **Succeeded** (`2,196` modules transformed) |
| **End-to-End Browser Flow (`Playwright`)** | `python scripts/run_playwright_e2e.py` | Isolated live Uvicorn + Vite + headless Microsoft Edge covering login, synthetic patient registration (`SYN-MRN-9001`), Threat Simulation Lab (`mass_file_ransomware`), Threat Alerts inspection (`Unusual for this user?`), and Incident Investigation resolve triage | **1 passed, 0 failed** (`9.5s` Playwright execution) |

---

## 2. 32-Day HTTP Accuracy Benchmark (`python -m app.evaluate`)

Every event in the benchmark is replayed end-to-end through FastAPI's HTTP layer (`TestClient`, real auth middleware, real SQLAlchemy transactions, real rate limiting, and real database persistence) across **32 simulated days** (`seed=20260308`, **`2,353` HTTP events**: `56` ground-truth injected attacks + `2,297` realistic benign clinical operations including shift handovers, busy morning clinics, temporary coverage, VPN IP shifts, and emergency break-glass requests).

### Legacy Fixed-Rule Baseline vs. New Behavioural Weighted Engine

| Metric | Legacy Fixed-Rule Baseline | New Behavioural Weighted Engine |
|---|---:|---:|
| **True Positives (TP)** | `47` | `54` |
| **False Positives (FP)** | `920` | `0` |
| **False Negatives (FN)** | `9` | `2` |
| **Precision** | `0.0486` | `1.0000` |
| **Recall** | `0.8393` | `0.9643` |
| **F1 Score** | `0.0919` | `0.9818` |
| **False Positive Rate (FPR)** | `0.4005` | `0.0000` |
| **Alerts / User / Day** | `6.044` | `0.338` |
| **Mean HTTP + Detection Latency** | — | `65.00 ms` *(p95: `206.51 ms`)* |

### Per-Detector Breakdown (New Engine, `32`-Day Synthetic Holdout)

| Detector Category | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| `audit_log_tamper_attempt` | `2` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `brute_force_login` | `4` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `bulk_data_download` | `4` | `0` | `2` | `1.0000` | `0.6667` | `0.8000` |
| `deactivated_account_access` | `5` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `mass_record_viewing` | `3` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `password_spraying` | `3` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `ransomware_malicious_file_indicator` | `3` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `rapid_ip_change_impossible_travel` | `3` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |
| `unauthorized_access_attempt` | `27` | `0` | `0` | `1.0000` | `1.0000` | `1.0000` |

> **Why `bulk_data_download` reports `FN = 2` (`Recall = 0.6667`):** Two injected adversarial low-and-slow exfiltration runs deliberately spaced document downloads below the sliding-window volume threshold within shift hours. Rather than cranking sensitivity up to trigger alert fatigue on busy morning clinics, we retain this threshold trade-off and report `96.43%` overall recall honestly.

---

## 3. Adversarial & Security Regression Scenarios Verified (`pytest`)

- **Trusted Proxy Spoofing (`X-Forwarded-For`):** Untrusted peers sending spoofed `X-Forwarded-For` headers are ignored; socket peer IP is used for audit, rate limiting, and lockout tracking.
- **Anti-Enumeration & Anti-DoS Lockouts:** Unknown accounts, wrong passwords, and deactivated accounts return identical `401` responses while recording exact causes in `audit_logs`; brute-force lockouts isolate `(username, ip_address)` with exponential backoff so an attacker cannot lock out legitimate clinicians elsewhere.
- **Replayed / Revoked / Expired JWTs:** Rejected cleanly with `401` on protected endpoints; password changes and resets invalidate prior sessions.
- **Low-and-Slow & Slow Brute Force Evasion Tests:** Explicitly documented and covered in `tests/test_phase3_evaluation.py`.

---

## 4. Known Limitations & Honest Engineering Assessment

1. **PostgreSQL vs. SQLite Local Execution:** Docker Engine and `psql` were not installed on the local workstation; automated tests and benchmarks ran against SQLite (`PRAGMA foreign_keys=ON`, explicit transaction boundaries). PostgreSQL 16 compatibility is configured in SQLAlchemy 2.0, `psycopg[binary]`, Alembic migrations, and `docker-compose.yml`, and remains pending live verification in a container host.
2. **Single-Host Audit Hash Chain:** SHA-256 chaining plus a post-commit external JSONL audit mirror detects DB row tampering or DB-vs-mirror drift. However, if a root attacker compromises the single host operating system and rewrites both storage targets simultaneously, local hash chaining cannot guarantee immutability; off-host write-once (WORM) / SIEM shipping is required in production.
3. **Synthetic Ransomware Heuristic Limits:** Extension checking, entropy scoring, and upload/rename burst rules demonstrate application-layer quarantine and recovery workflows only. Real OS/kernel ransomware acting outside web APIs will not be seen by an application detector; immutable `record_versions` and isolated verified backups provide resilience.
4. **In-Memory Rate-Limiter Fallback:** When Redis (`REDIS_URL`) is not configured, rate limiting falls back to an in-memory sliding window scoped to one worker process.
5. **Legal & Regulatory Status:** HospitalShield handles **synthetic data only** and is an **academic cybersecurity prototype**—it is **not** certified or compliant with India's Digital Personal Data Protection Act, 2023 (DPDP) or clinical medical-device standards.
