"""
HospitalShield Benchmark & Threat Simulation Evaluation Script.
Measures detection accuracy, false-positive rate on benign workflows,
detection latency, API response time, RBAC enforcement, and backup recovery
on an isolated temporary database using 100% synthetic data.
"""

import os
import sys
import tempfile
import time
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent / "backend"
sys.path.insert(0, str(BACKEND_DIR))


def run_benchmark() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        os.environ["DATABASE_URL"] = f"sqlite:///{tmp_path / 'bench.db'}"
        os.environ["VAULT_STORAGE_DIR"] = str(tmp_path / "vault")
        os.environ["BACKUP_STORAGE_DIR"] = str(tmp_path / "backups")
        os.environ["AUDIT_MIRROR_PATH"] = str(tmp_path / "audit" / "chain.jsonl")

        from fastapi.testclient import TestClient
        from sqlalchemy import create_engine, event
        from sqlalchemy.orm import sessionmaker

        from app.api.v1.auth import clear_rate_limit_cache
        from app.core.config import get_settings
        from app.core.database import Base, get_db
        from app.main import app
        from app.models import SecurityEvent
        from app.seed import seed_database

        get_settings.cache_clear()
        settings = get_settings()
        settings.ensure_storage_dirs()

        eng = create_engine(os.environ["DATABASE_URL"], connect_args={"check_same_thread": False}, future=True)

        @event.listens_for(eng, "connect")
        def _fk_on(dbapi_conn, _rec):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(bind=eng)
        BenchSession = sessionmaker(bind=eng, autoflush=False, autocommit=False, future=True)
        with BenchSession() as db:
            seed_database(db)

        def _override():
            db = BenchSession()
            try:
                yield db
            finally:
                db.close()

        app.dependency_overrides[get_db] = _override
        clear_rate_limit_cache()

        with TestClient(app) as client:
            # 1. Measure API login + read latencies across benign operations
            api_latencies_ms = []

            def timed(fn, *args, **kwargs):
                t0 = time.perf_counter()
                r = fn(*args, **kwargs)
                api_latencies_ms.append((time.perf_counter() - t0) * 1000.0)
                return r

            admin_tok = timed(
                client.post, "/api/v1/auth/login", json={"username": "admin_ananya", "password": "Admin@Shield2026!"}
            ).json()["access_token"]
            doc_tok = timed(
                client.post, "/api/v1/auth/login", json={"username": "dr_vikram", "password": "Doctor@Shield2026!"}
            ).json()["access_token"]
            rec_tok = timed(
                client.post, "/api/v1/auth/login", json={"username": "recept_rahul", "password": "Recept@Shield2026!"}
            ).json()["access_token"]
            sec_tok = timed(
                client.post, "/api/v1/auth/login", json={"username": "sec_karthik", "password": "SecOps@Shield2026!"}
            ).json()["access_token"]

            # 2. Benign baseline actions (must NOT trigger false-positive security events)
            # Note: use utc hour inside work window by testing patient list, valid upload, single download, record read
            with BenchSession() as db:
                before_benign_events = db.query(SecurityEvent).count()

            benign_checks = 0
            r_pats = timed(client.get, "/api/v1/patients", headers={"Authorization": f"Bearer {rec_tok}"})
            assert r_pats.status_code == 200
            benign_checks += 1

            r_doc_pats = timed(client.get, "/api/v1/patients", headers={"Authorization": f"Bearer {doc_tok}"})
            assert r_doc_pats.status_code == 200
            benign_checks += 1

            r_up = timed(
                client.post,
                "/api/v1/documents/upload",
                data={"patient_id": "1"},
                files={"file": ("benign_note.txt", b"Routine synthetic follow-up note.", "text/plain")},
                headers={"Authorization": f"Bearer {doc_tok}"},
            )
            assert r_up.status_code == 201
            benign_checks += 1
            doc_id = r_up.json()["id"]

            r_dl = timed(client.get, f"/api/v1/documents/{doc_id}/download", headers={"Authorization": f"Bearer {doc_tok}"})
            assert r_dl.status_code == 200
            benign_checks += 1

            with BenchSession() as db:
                after_benign_events = db.query(SecurityEvent).count()
            false_positives = after_benign_events - before_benign_events
            fpr_pct = (false_positives / benign_checks) * 100.0

            # 3. Unauthorized access prevention check
            unauth_probes = [
                client.get("/api/v1/records?patient_id=1", headers={"Authorization": f"Bearer {rec_tok}"}).status_code,
                client.get("/api/v1/records?patient_id=3", headers={"Authorization": f"Bearer {doc_tok}"}).status_code,
                client.get("/api/v1/backups", headers={"Authorization": f"Bearer {sec_tok}"}).status_code,
            ]
            blocked_count = sum(1 for code in unauth_probes if code == 403)

            # 4. Run all 7 threat simulation scenarios and measure detection accuracy + latency
            scenarios = client.get("/api/v1/simulations/scenarios", headers={"Authorization": f"Bearer {sec_tok}"}).json()
            detected_count = 0
            sim_latencies = []
            for sc in scenarios:
                res = client.post(
                    f"/api/v1/simulations/run/{sc['id']}",
                    headers={"Authorization": f"Bearer {sec_tok}"},
                ).json()
                if res["detected"]:
                    detected_count += 1
                sim_latencies.append(res["latency_ms"])

            # 5. Backup recovery check after mass_file_ransomware simulation
            backups = client.get("/api/v1/backups", headers={"Authorization": f"Bearer {admin_tok}"}).json()
            v_id = backups[0]["versions"][0]["id"]
            restore_res = client.post(f"/api/v1/backups/{v_id}/restore", headers={"Authorization": f"Bearer {admin_tok}"})
            assert restore_res.status_code == 200
            restored_ok = restore_res.json()["records_restored"] >= 1

            det_accuracy = (detected_count / len(scenarios)) * 100.0
            avg_sim_latency = sum(sim_latencies) / len(sim_latencies)
            avg_api_latency = sum(api_latencies_ms) / len(api_latencies_ms)

            print("=== HospitalShield Synthetic Benchmark Report ===")
            print(f"Synthetic Scenarios Tested       : {len(scenarios)}")
            print(f"Scenarios Detected               : {detected_count}/{len(scenarios)} ({det_accuracy:.1f}%)")
            print(f"Benign Baseline Checks           : {benign_checks}")
            print(f"False Positives on Benign Checks : {false_positives} ({fpr_pct:.1f}%)")
            print(f"Mean Simulation Detection Latency: {avg_sim_latency:.2f} ms")
            print(f"Mean API Response Time (Sample)  : {avg_api_latency:.2f} ms")
            print(f"Unauthorized Probes Blocked (403): {blocked_count}/{len(unauth_probes)}")
            print(f"Backup Recovery Verified         : {restored_ok}")

        app.dependency_overrides.clear()
        eng.dispose()


if __name__ == "__main__":
    run_benchmark()
