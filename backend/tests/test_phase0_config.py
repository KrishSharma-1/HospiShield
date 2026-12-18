"""Phase 0 tests: enforce strict non-development secret startup validation."""

import pytest

from app.core.config import Settings, get_settings


def test_production_fails_with_default_dev_secrets(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="Unsafe startup configuration"):
        get_settings()
    get_settings.cache_clear()


def test_staging_fails_with_short_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "staging")
    monkeypatch.setenv("JWT_SECRET_KEY", "too-short")
    monkeypatch.setenv("FILE_ENCRYPTION_SECRET", "prod-encryption-secret-at-least-32-bytes-long")
    monkeypatch.setenv("AUDIT_HMAC_SECRET", "prod-audit-hmac-secret-at-least-32-bytes-long")
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        get_settings()
    get_settings.cache_clear()


def test_production_succeeds_with_strong_non_default_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'prod_check.db'}")
    monkeypatch.setenv("VAULT_STORAGE_DIR", str(tmp_path / "vault"))
    monkeypatch.setenv("BACKUP_STORAGE_DIR", str(tmp_path / "backups"))
    monkeypatch.setenv("AUDIT_MIRROR_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("JWT_SECRET_KEY", "prod-jwt-secret-key-at-least-32-bytes-123456")
    monkeypatch.setenv("FILE_ENCRYPTION_SECRET", "prod-file-enc-secret-at-least-32-bytes-123456")
    monkeypatch.setenv("AUDIT_HMAC_SECRET", "prod-audit-hmac-secret-at-least-32-bytes-123456")
    get_settings.cache_clear()
    s: Settings = get_settings()
    assert s.APP_ENV == "production"
    get_settings.cache_clear()
