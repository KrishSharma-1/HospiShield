"""Phase 1 security hardening tests: proxy trust, uniform login errors, per-(user,IP) backoff, PHI encryption, key rotation, race-safe audit, and Redis rate limiter."""

import json
import socket
import threading
from types import SimpleNamespace

from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.api.deps import get_client_ip
from app.core.config import get_settings
from app.core.rate_limiter import InMemoryRateLimiter, RedisRateLimiter
from app.core.security import decrypt_field, encrypt_field
from app.main import app
from app.models import AuditLog, LoginLockout, Patient, PatientRecord, SecurityEvent
from app.services.audit_service import verify_audit_chain, write_audit_log


def test_trusted_proxy_ip_extraction(monkeypatch):
    monkeypatch.setenv("TRUSTED_PROXIES", "10.0.0.0/8,127.0.0.1")
    get_settings.cache_clear()

    # Untrusted peer spoofing X-Forwarded-For -> ignored
    untrusted_req = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.99"),
        headers={"x-forwarded-for": "1.2.3.4"},
    )
    assert get_client_ip(untrusted_req) == "198.51.100.99"

    # Trusted proxy forwarding real client IP -> honored
    trusted_req = SimpleNamespace(
        client=SimpleNamespace(host="10.1.2.3"),
        headers={"x-forwarded-for": "203.0.113.10, 10.1.2.4"},
    )
    assert get_client_ip(trusted_req) == "203.0.113.10"
    get_settings.cache_clear()


def test_login_forbids_phishing_flag_and_uses_generic_errors(test_env):
    client, SessionFactory, _settings = test_env

    # simulated_phishing_flag rejected on public login
    res_forbid = client.post(
        "/api/v1/auth/login",
        json={"username": "admin_ananya", "password": "Admin@Shield2026!", "simulated_phishing_flag": True},
    )
    assert res_forbid.status_code == 422

    # Unknown user, wrong password, and deactivated account return identical status & generic message
    r_unknown = client.post("/api/v1/auth/login", json={"username": "nonexistent_user", "password": "WrongPassword1!"})
    r_wrong = client.post("/api/v1/auth/login", json={"username": "dr_vikram", "password": "WrongPassword1!"})
    r_deact = client.post("/api/v1/auth/login", json={"username": "former_rohan", "password": "Former@Shield2026!"})

    assert r_unknown.status_code == r_wrong.status_code == r_deact.status_code == 401
    assert r_unknown.json()["detail"] == r_wrong.json()["detail"] == r_deact.json()["detail"] == "Invalid username or password."

    with SessionFactory() as db:
        deact_ev = db.scalar(select(SecurityEvent).where(SecurityEvent.category == "deactivated_account_access"))
        assert deact_ev is not None


def test_per_username_ip_lockout_with_exponential_backoff(test_env, monkeypatch):
    _client, SessionFactory, _settings = test_env
    monkeypatch.setenv("TRUSTED_PROXIES", "127.0.0.1")
    get_settings.cache_clear()

    with TestClient(app, client=("127.0.0.1", 50000)) as proxy_client:
        # Attacker at IP 203.0.113.40 fails 5 times -> locks (dr_vikram, 203.0.113.40) only
        for _ in range(5):
            r = proxy_client.post(
                "/api/v1/auth/login",
                json={"username": "dr_vikram", "password": "BadPassword!"},
                headers={"X-Forwarded-For": "203.0.113.40"},
            )
            assert r.status_code == 401

        r_locked = proxy_client.post(
            "/api/v1/auth/login",
            json={"username": "dr_vikram", "password": "Doctor@Shield2026!"},
            headers={"X-Forwarded-For": "203.0.113.40"},
        )
        assert r_locked.status_code == 423

        # Legitimate dr_vikram from 192.0.2.10 is NOT locked out
        r_legit = proxy_client.post(
            "/api/v1/auth/login",
            json={"username": "dr_vikram", "password": "Doctor@Shield2026!"},
            headers={"X-Forwarded-For": "192.0.2.10"},
        )
        assert r_legit.status_code == 200

    with SessionFactory() as db:
        lo = db.scalar(
            select(LoginLockout).where(
                LoginLockout.username == "dr_vikram",
                LoginLockout.ip_address == "203.0.113.40",
            )
        )
        assert lo is not None and lo.lockout_level == 1


def test_phi_encrypted_at_rest_and_key_rotation(test_env, monkeypatch):
    client, SessionFactory, _settings = test_env

    # Verify raw database rows store ciphertext, not plaintext
    with SessionFactory() as db:
        raw_pat = db.execute(text("SELECT phone, address FROM patients WHERE id = 1")).first()
        raw_rec = db.execute(text("SELECT diagnosis, prescription, treatment_notes FROM patient_records WHERE id = 1")).first()
        assert raw_pat is not None and raw_rec is not None
        assert raw_pat[0].startswith("enc:v1:")
        assert raw_pat[1].startswith("enc:v1:")
        assert raw_rec[0].startswith("enc:v1:")
        assert "+91-90000" not in raw_pat[0]
        assert "Hypertension" not in raw_rec[0]

        orm_pat = db.get(Patient, 1)
        orm_rec = db.get(PatientRecord, 1)
        assert orm_pat is not None and orm_rec is not None
        assert "+91-90000" in orm_pat.phone
        assert "Hypertension" in orm_rec.diagnosis

    # Rotate encryption key from v1 -> v2
    v1_secret = get_settings().FILE_ENCRYPTION_SECRET
    v2_secret = "new-rotated-master-encryption-secret-v2-32bytes"
    monkeypatch.setenv("ENCRYPTION_KEY_VERSION", "2")
    monkeypatch.setenv("FILE_ENCRYPTION_SECRET", v2_secret)
    monkeypatch.setenv("PREVIOUS_ENCRYPTION_KEYS", json.dumps({"1": v1_secret}))
    get_settings.cache_clear()

    admin_tok = client.post(
        "/api/v1/auth/login",
        json={"username": "admin_ananya", "password": "Admin@Shield2026!"},
    ).json()["access_token"]

    rot_res = client.post("/api/v1/security/rotate-keys", headers={"Authorization": f"Bearer {admin_tok}"})
    assert rot_res.status_code == 200
    assert rot_res.json()["counts"]["patients"] >= 5
    assert rot_res.json()["counts"]["records"] >= 4

    # Remove v1 from previous keys and verify v2 data still decrypts cleanly
    monkeypatch.setenv("PREVIOUS_ENCRYPTION_KEYS", "{}")
    get_settings.cache_clear()
    with SessionFactory() as db:
        raw_pat_v2 = db.execute(text("SELECT phone FROM patients WHERE id = 1")).first()
        assert raw_pat_v2 is not None and raw_pat_v2[0].startswith("enc:v2:")
        orm_pat_v2 = db.get(Patient, 1)
        assert orm_pat_v2 is not None and "+91-90000" in orm_pat_v2.phone

    # Round-trip sanity check
    enc = encrypt_field("sensitive-phi", key_version=2)
    assert enc.startswith("enc:v2:")
    assert decrypt_field(enc) == "sensitive-phi"


def test_audit_concurrency_and_rollback_mirror_safety(test_env):
    _client, SessionFactory, settings = test_env
    mirror_path = settings.AUDIT_MIRROR_PATH

    # Rolled-back audit entry must NOT be written to JSONL mirror
    from pathlib import Path
    before_lines = len(Path(mirror_path).read_text(encoding="utf-8").splitlines())
    with SessionFactory() as db:
        write_audit_log(
            db,
            user_id=1,
            action="test.rollback_only",
            resource_type="test",
            resource_id="rb1",
            result="success",
            session_id=None,
            request_id="req_rb",
        )
        db.rollback()
    after_rb_lines = len(Path(mirror_path).read_text(encoding="utf-8").splitlines())
    assert after_rb_lines == before_lines

    # Concurrent threads appending audit entries must produce valid unbroken chain
    errors: list[Exception] = []

    def worker(idx: int) -> None:
        try:
            with SessionFactory() as db:
                write_audit_log(
                    db,
                    user_id=1,
                    action=f"test.concurrent.{idx}",
                    resource_type="test",
                    resource_id=str(idx),
                    result="success",
                    session_id=None,
                    request_id=f"req_c_{idx}",
                )
                db.commit()
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    with SessionFactory() as db:
        report = verify_audit_chain(db)
        assert report["valid"] is True
        assert report["mirror_in_sync"] is True
        assert db.query(AuditLog).count() == report["checked_entries"]


def test_pluggable_rate_limiter_in_memory_and_redis_mock():
    mem = InMemoryRateLimiter()
    assert mem.check_and_increment("k1", limit=2, window_seconds=60) == (True, 1)
    assert mem.check_and_increment("k1", limit=2, window_seconds=60) == (True, 2)
    assert mem.check_and_increment("k1", limit=2, window_seconds=60) == (False, 2)

    # Fake minimal RESP2 Redis server to test RedisRateLimiter socket path
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)
    port = srv.getsockname()[1]
    counts: dict[str, int] = {}

    def fake_redis() -> None:
        for _ in range(3):
            conn, _addr = srv.accept()
            with conn:
                data = conn.recv(1024).decode("utf-8", errors="ignore")
                if "INCR" in data:
                    counts["hit"] = counts.get("hit", 0) + 1
                    conn.sendall(f":{counts['hit']}\r\n".encode("utf-8"))
                else:
                    conn.sendall(b"+OK\r\n")

    t = threading.Thread(target=fake_redis, daemon=True)
    t.start()

    limiter = RedisRateLimiter(f"redis://127.0.0.1:{port}/0")
    assert limiter.check_and_increment("u1", limit=2, window_seconds=60) == (True, 1)
    assert limiter.check_and_increment("u1", limit=2, window_seconds=60) == (True, 2)
    assert limiter.check_and_increment("u1", limit=2, window_seconds=60) == (False, 3)
    srv.close()

    # Fallback when Redis is unreachable
    fallback_limiter = RedisRateLimiter("redis://127.0.0.1:1/0")
    assert fallback_limiter.check_and_increment("u2", limit=1, window_seconds=60) == (True, 1)
    assert fallback_limiter.check_and_increment("u2", limit=1, window_seconds=60) == (False, 1)
