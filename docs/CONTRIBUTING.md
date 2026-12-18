# Contributing to HospitalShield (4-Member Student Team Workflow)

## 1. Branching Strategy
- `main` — Stable, tested integration branch. Direct pushes disabled in team workflow.
- Feature branches by member/module:
  - `feat/frontend-ui` (Member 1)
  - `feat/backend-core` (Member 2)
  - `feat/threat-detection` (Member 3)
  - `docs-tests/qa-report` (Member 4)

## 2. Pull Request & Review Rules
1. Confirm any API schema change in `docs/api-contract.md` before merging.
2. Never commit `.env`, SQLite `.db` files, encryption keys, or real patient data.
3. Run backend tests (`pytest`) and frontend checks (`npm run typecheck && npm run build && npm test`) before opening a PR.
4. At least one peer team member must review security-sensitive changes (auth, permissions, audit logging, file upload, backup restore).

## 3. Code Hygiene Rules
- Keep all patient records **100% synthetic**.
- Enforce every permission check in FastAPI dependencies on the backend—never rely solely on hiding buttons in React.
- Never log plaintext passwords, TOTP secrets, OTP codes, or JWT tokens.
