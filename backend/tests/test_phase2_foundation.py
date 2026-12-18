"""Phase 2 foundation verification tests: schema, FK constraints, crypto primitives, seed, health API."""

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.core.database import Base
from app.core.security import (
    decrypt_bytes,
    encrypt_bytes,
    generate_totp_secret,
    hash_password,
    verify_password,
    verify_totp_code,
)
from app.main import app
from app.models import AuditLog, Department, Patient, PatientRecord, RecordVersion, Role, User
from app.seed import seed_database


def _make_memory_session():
    eng = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False}, future=True)

    @event.listens_for(eng, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(bind=eng)
    return eng, sessionmaker(bind=eng, autoflush=False, autocommit=False, future=True)


def test_schema_tables_and_foreign_keys():
    eng, SessionFactory = _make_memory_session()
    tables = set(inspect(eng).get_table_names())
    expected = {
        "departments",
        "roles",
        "permissions",
        "role_permissions",
        "users",
        "user_sessions",
        "login_attempts",
        "patients",
        "patient_assignments",
        "patient_records",
        "record_versions",
        "medical_documents",
        "access_logs",
        "audit_logs",
        "security_events",
        "security_incidents",
        "incident_events",
        "notifications",
        "security_policies",
        "backups",
        "backup_versions",
    }
    assert expected.issubset(tables)

    with SessionFactory() as db:
        bad_user = User(
            username="bad_fk",
            email="bad@local",
            full_name="Bad FK",
            password_hash=hash_password("TempPass123!"),
            role_id=9999,
            department_id=9999,
        )
        db.add(bad_user)
        try:
            db.commit()
            assert False, "Expected IntegrityError for invalid FK"
        except IntegrityError:
            db.rollback()


def test_idempotent_seed_and_crypto_primitives():
    _eng, SessionFactory = _make_memory_session()
    with SessionFactory() as db:
        seed_database(db)
        seed_database(db)  # second run must be idempotent

        assert db.query(Role).count() == 5
        assert db.query(Department).count() == 4
        assert db.query(User).count() == 7
        assert db.query(Patient).count() == 5
        assert db.query(PatientRecord).count() == 4
        assert db.query(RecordVersion).count() == 4
        assert db.scalar(select(AuditLog).where(AuditLog.sequence_no == 1)) is not None

        admin = db.scalar(select(User).where(User.username == "admin_ananya"))
        assert admin is not None
        assert verify_password("Admin@Shield2026!", admin.password_hash)
        assert not verify_password("WrongPass!", admin.password_hash)

    blob = encrypt_bytes(b"synthetic-medical-pdf-bytes")
    assert b"synthetic-medical-pdf-bytes" not in blob
    assert decrypt_bytes(blob) == b"synthetic-medical-pdf-bytes"

    secret = generate_totp_secret()
    import pyotp
    assert verify_totp_code(secret, pyotp.TOTP(secret).now())


def test_health_endpoint():
    client = TestClient(app)
    res = client.get("/api/v1/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert res.headers["X-Frame-Options"] == "DENY"
