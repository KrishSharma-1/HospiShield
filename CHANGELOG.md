# Changelog — HospitalShield Security & Engineering Upgrade

All notable engineering upgrades from the initial prototype (baseline) through Phases 0–5:

## Summary: Before vs. After

| Area | Before (Initial Prototype) | After (Phases 0–5 Complete) |
|---|---|---|
| **Repo & Setup** | Hardcoded Windows dev paths; runtime artifacts mixed into folder; minimal checks | Clean Git repo + strict `.gitignore`; cross-platform `README.md`, `Makefile`, `scripts/manage.py`, Docker Compose path, pinned `requirements.txt` / `requirements-dev.txt`, pre-commit hooks, GitHub Actions CI (`ruff`, `mypy`, `pytest --cov-fail-under=80`, `app.evaluate` accuracy gate, `tsc`, `eslint`, `vitest`, `vite build`), fail-fast startup block if `APP_ENV != "development"` uses dev/weak secrets |
| **Network & Auth Hardening** | Blind `X-Forwarded-For` trust; `simulated_phishing_flag` accepted on public `/login`; username-only lockout vulnerable to staff DoS | Trusted-proxy-only `X-Forwarded-For` (`TRUSTED_PROXIES`); `simulated_phishing_flag` forbidden (`extra="forbid"`) on `/login`; uniform `401` across wrong/unknown/deactivated accounts; per-`(username, IP)` exponential-backoff lockouts (`LoginLockout`); pluggable Redis / in-memory rate limiter |
| **PHI Encryption & Audit Reliability** | Document blobs encrypted, plaintext patient/clinical fields in SQLite/DB; concurrent audit race risk & immediate mirror write | HKDF-SHA256 versioned AES-256-GCM field encryption (`patient.phone`, `address`, `diagnosis`, `prescription`, `treatment_notes`, `snapshot_json`) + Admin `rotate-keys` endpoint + Alembic migration; serialized race-safe audit append lock & commit-coupled JSONL mirror |
| **Threat Detection & Correlation** | Fixed global thresholds; single-event noise (`6.044` alerts/user/day, `0.0486` precision on realistic 32-day workload) | Per-user incremental `UserBaseline`; `Asia/Kolkata` timezone + overnight shifts + `RosterException`; weighted configurable `SecurityPolicy` risk factors with `"Unusual for this user?"` explanations; new detectors (password spray, impossible travel, mass viewing, VIP anomaly, MFA failures, privileged bursts, entropy + burst ransomware heuristic); deduplication cooldown + kill-chain `SecurityIncident` correlation; `BreakGlassSession` workflow |
| **Evaluation Precision / Recall** | Ad-hoc direct detector scripts (`7` unit scenarios) | Deterministic `2,353`-event, `32`-day HTTP `TestClient` evaluation (`python -m app.evaluate`) achieving **`Precision = 1.0000`, `Recall = 0.9643`, `F1 = 0.9818`, `FPR = 0.0000`, `0.338` alerts/user/day** (`65.00 ms` mean HTTP latency), plus explicit low-and-slow & adversarial evasion tests |
| **SOC Analyst & Self-Service UX** | Basic alerts table; manual TOTP text secret only | Analyst assignment, triage notes, false-positive feedback threshold tuning; dashboard `Top Risky Users` & `System Health`; search/filter/sort/pagination & CSV/PDF export; optional SMTP + Slack/Teams webhooks; QR TOTP enrollment, active session viewer/revocation, self-service password change & reset; dark/light mode, guided demo drawer, OpenAPI typed schema, Playwright E2E test (`msedge`), **`89.65%`** backend coverage (`34` backend tests + `2` Vitest + `1` Playwright E2E) |

---

## Phase Breakdown

- **Phase 0 (`7a481b5`):** Repository hygiene, cross-platform quickstart, `Makefile` & `scripts/manage.py`, pinned dependencies, GitHub Actions CI, pre-commit config, production secret validation.
- **Phase 1 (`b1d7ba8`):** Trusted proxy IP extraction, hardened `/login` & per-`(username, IP)` exponential lockouts, HKDF AES-256-GCM clinical/PII field encryption & live key rotation, serialized commit-coupled audit logging, pluggable Redis/in-memory rate limiter.
- **Phase 2 (`09f5ae4`):** `UserBaseline` profiling, timezone/overnight shift & `RosterException` support, weighted explainable risk factors, new multi-vector detectors, deduplication cooldown, kill-chain incident correlation, and audited `BreakGlassSession` emergency override.
- **Phase 3 (`42dec8a`):** Full HTTP `TestClient` evaluation across `2,353` labeled 32-day events, adversarial evasion tests, and CI precision/recall gates (`app.evaluate`).
- **Phase 4 (`02a422d`):** Event triage & false-positive policy tuning, dashboard top risky users & system health, CSV/PDF export, SMTP/Slack/Teams alerts, QR MFA, active session management, password reset/change, theme toggle, guided demo drawer, OpenAPI TypeScript schema, and Playwright E2E suite.
- **Phase 5 (this commit):** `89.65%` backend test coverage with CI `--cov-fail-under=80` enforcement, updated architecture/threat-model/API-contract/test-report docs with exact measured figures and honest limitations, and `CHANGELOG.md`.
