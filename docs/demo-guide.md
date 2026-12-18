# HospitalShield — Installation & Live Demonstration Guide

## 1. Local Installation & Startup (Windows / Linux / macOS)

### Option A: Local Development (SQLite — No Docker Required)
Run from the repository root using the cross-platform runner (or `make setup && make dev`):
```bash
python scripts/manage.py setup
python scripts/manage.py dev
```
Or start each service manually in separate terminals:
1. **Backend Setup** (from `backend/`):
   - Linux/macOS:
     ```bash
     .venv/bin/python -m alembic upgrade head
     .venv/bin/python -m app.seed
     .venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
     ```
   - Windows PowerShell:
     ```powershell
     .\.venv\Scripts\python.exe -m alembic upgrade head
     .\.venv\Scripts\python.exe -m app.seed
     .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
     ```
   API documentation is available at `http://127.0.0.1:8000/docs`.

2. **Frontend Setup** (from `frontend/`):
   ```bash
   npm run dev
   ```
   Open `http://127.0.0.1:5173`.

### Option B: Docker Compose (PostgreSQL 16 + FastAPI + Vite)
```bash
cp .env.example .env
docker compose up --build
```

---

## 2. Synthetic Prototype Demo Accounts

| Role | Username | Password |
|---|---|---|
| Hospital Administrator | `admin_ananya` | `Admin@Shield2026!` |
| Doctor (Cardiology) | `dr_vikram` | `Doctor@Shield2026!` |
| Doctor (Neurology) | `dr_meera` | `Doctor@Shield2026!` |
| Nurse (Cardiology) | `nurse_priya` | `Nurse@Shield2026!` |
| Receptionist | `recept_rahul` | `Recept@Shield2026!` |
| Security Officer | `sec_karthik` | `SecOps@Shield2026!` |
| Deactivated Former Staff | `former_rohan` | `Former@Shield2026!` |

---

## 3. Step-by-Step VTU `1BCP308` Live Demonstration Script

1. **Least-Privilege & Role Separation:**
   - Sign in as `recept_rahul` (Receptionist). Show **Patient Directory** and demographic updates.
   - Sign in as `dr_vikram` (Doctor). Open **Medical Records**, edit a treatment note, and open **History** to show immutable `record_versions`. Upload a valid `.pdf` to show AES-256-GCM encryption.
2. **External & Internal Threat Simulation:**
   - Sign in as `sec_karthik` (Security Officer) and open **Simulation Lab**.
   - Run **Repeated Failed Login Attempts**, **Receptionist Unauthorized Medical Report Access**, **Bulk Document Download**, **Deactivated Account Login**, **Phishing Compromise**, and **Suspicious Mass File Modification (Ransomware)**.
3. **Monitoring, Alerts & Incident Triage:**
   - Open **Security Monitoring** to view Recharts login/threat trends and risk breakdown.
   - Open **Threat Alerts**, filter by `Critical`/`High`, and escalate an alert to **Incident Investigation**, updating notes from `open` -> `investigating` -> `resolved`.
4. **Tamper-Evident Audit Chain Verification:**
   - Open **Audit Logs**, click **Verify Hash Chain** (`Chain Intact`), then click **Test Delete Guard** to demonstrate `403 Forbidden` + automatic Critical tamper alert.
5. **Ransomware Recovery Drill:**
   - Sign in as `admin_ananya` (Hospital Administrator), open **Backup & Recovery**, click **Verify Integrity**, and run **Safe Restore** on the baseline verified backup to restore the synthetic clinical record corrupted during the ransomware simulation.
