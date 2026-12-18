"""Shared pytest fixtures providing isolated temporary SQLite DB and storage directories."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from app.api.v1.auth import clear_rate_limit_cache
from app.core.config import get_settings
from app.core.database import Base, get_db
from app.main import app
from app.seed import seed_database


@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    """Create an isolated DB, vault, backup dir, and audit mirror per test module/function."""
    db_file = tmp_path / "test_hs.db"
    vault_dir = tmp_path / "vault"
    backup_dir = tmp_path / "backups"
    mirror_file = tmp_path / "audit" / "chain.jsonl"

    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("VAULT_STORAGE_DIR", str(vault_dir))
    monkeypatch.setenv("BACKUP_STORAGE_DIR", str(backup_dir))
    monkeypatch.setenv("AUDIT_MIRROR_PATH", str(mirror_file))
    get_settings.cache_clear()
    settings = get_settings()
    settings.ensure_storage_dirs()

    eng = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False}, future=True)

    @event.listens_for(eng, "connect")
    def _fk_on(dbapi_conn, _rec):
        dbapi_conn.isolation_level = None
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.execute("PRAGMA busy_timeout=5000")
        cur.close()

    @event.listens_for(eng, "begin")
    def _do_begin(conn):
        conn.exec_driver_sql("BEGIN")

    Base.metadata.create_all(bind=eng)
    TestingSession = sessionmaker(bind=eng, autoflush=False, autocommit=False, future=True)

    with TestingSession() as db:
        seed_database(db)

    def _override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    clear_rate_limit_cache()

    with TestClient(app) as client:
        yield client, TestingSession, settings

    app.dependency_overrides.clear()
    clear_rate_limit_cache()
    get_settings.cache_clear()
