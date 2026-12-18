"""
HospitalShield HTTP-Driven Threat Simulation & Smoke Benchmark.
Exercises every scenario through the real FastAPI HTTP middleware/auth/detector stack
using TestClient on an isolated synthetic database.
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
        os.environ["TRUSTED_PROXIES"] = "127.0.0.1"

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
            dbapi_conn.isolation_level = None
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=5000")
            cur.close()

        @event.listens_for(eng, "begin")
        def _begin(conn):
            conn.exec_driver_sql("BEGIN")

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

        with TestClient(app, client=("127.0.0.1", 50000)) as client:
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
            nurse_tok = timed(
                client.post, "/api/v1/auth/login", json={"username": "nurse_priya", "password": "Nurse@Shield2026!"}
            ).json()["access_token"]
            rec_tok = timed(
                client.post, "/api/v1/auth/login", json={"username": "recept_rahul", "password": "Recept@Shield2026!"}
            ).json()["access_token"]

            with BenchSession() as db:
                before_benign = db.query(SecurityEvent).count()

            # Benign operations
            assert timed(client.get, "/api/v1/patients", headers={"Authorization": f"Bearer {rec_tok}"}).status_code == 200
            assert timed(client.get, "/api/v1/patients", headers={"Authorization": f"Bearer {doc_tok}"}).status_code == 200
            up_ok = timed(
                client.post,
                "/api/v1/documents/upload",
                data={"patient_id": "1"},
                files={"file": ("benign_note.txt", b"Routine synthetic follow-up note.", "text/plain")},
                headers={"Authorization": f"Bearer {doc_tok}"},
            )
            assert up_ok.status_code == 201
            doc_id = up_ok.json()["id"]
            assert timed(client.get, f"/api/v1/documents/{doc_id}/download", headers={"Authorization": f"Bearer {doc_tok}"}).status_code == 200

            with BenchSession() as db:
                false_positives = db.query(SecurityEvent).count() - before_benign

            # HTTP-driven attack scenarios (full middleware/auth/detector stack)
            scenarios_hit = []

            # 1. Brute force (5 failures on dr_meera)
            for _ in range(5):
                timed(
                    client.post,
                    "/api/v1/auth/login",
                    json={"username": "dr_meera", "password": "WrongPassword!"},
                    headers={"X-Forwarded-For": "198.51.100.44"},
                )
            scenarios_hit.append("brute_force_login")

            # 2. Password spray across 5 accounts
            for u in ("dr_vikram", "dr_meera", "nurse_priya", "recept_rahul", "sec_karthik"):
                timed(
                    client.post,
                    "/api/v1/auth/login",
                    json={"username": u, "password": "SprayPass!"},
                    headers={"X-Forwarded-For": "203.0.113.55"},
                )
            scenarios_hit.append("password_spraying")

            # 3. Deactivated account login probe
            assert timed(
                client.post,
                "/api/v1/auth/login",
                json={"username": "former_rohan", "password": "Former@Shield2026!"},
            ).status_code == 401
            scenarios_hit.append("deactivated_account_access")

            # 4. Receptionist unauthorized medical report probe (403)
            assert timed(
                client.get, "/api/v1/records?patient_id=1", headers={"Authorization": f"Bearer {rec_tok}"}
            ).status_code == 403
            scenarios_hit.append("unauthorized_access_attempt")

            # 5. Bulk document download (4 rapid downloads by nurse)
            for _ in range(4):
                assert timed(
                    client.get,
                    f"/api/v1/documents/{doc_id}/download",
                    headers={"Authorization": f"Bearer {nurse_tok}"},
                ).status_code == 200
            scenarios_hit.append("bulk_data_download")

            # 6. Ransomware indicator upload
            assert timed(
                client.post,
                "/api/v1/documents/upload",
                data={"patient_id": "1"},
                files={"file": ("ward.pdf.locked", b"HOSPITALSHIELD_RANSOM_TEST", "application/octet-stream")},
                headers={"Authorization": f"Bearer {doc_tok}"},
            ).status_code == 400
            scenarios_hit.append("ransomware_malicious_file_indicator")

            # 7. Audit log tamper DELETE attempt (403)
            assert timed(
                client.delete, "/api/v1/audit/logs/1", headers={"Authorization": f"Bearer {admin_tok}"}
            ).status_code == 403
            scenarios_hit.append("audit_log_tamper_attempt")

            with BenchSession() as db:
                cats = {e.category for e in db.query(SecurityEvent).all()}
            detected_count = sum(1 for c in scenarios_hit if c in cats)

            print("=== HospitalShield HTTP-Driven Simulation Smoke Benchmark ===")
            print(f"HTTP Attack Scenarios Tested     : {len(scenarios_hit)}")
            print(f"Scenarios Detected via HTTP API  : {detected_count}/{len(scenarios_hit)}")
            print(f"False Positives on Benign Checks : {false_positives}/4")
            print(f"Mean HTTP Response Time          : {sum(api_latencies_ms)/len(api_latencies_ms):.2f} ms")

        app.dependency_overrides.clear()
        eng.dispose()


if __name__ == "__main__":
    run_benchmark()
