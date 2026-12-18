"""Application settings loaded from environment variables."""

import ipaddress
import json
from functools import lru_cache
from pathlib import Path
from typing import Dict, List

from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_DEV_SECRETS = {
    "dev-only-change-me-hospitalshield-jwt-secret-32bytes",
    "dev-only-change-me-hospitalshield-aes-gcm-secret",
    "dev-only-change-me-hospitalshield-audit-hmac-secret",
}


class Settings(BaseSettings):
    """Central configuration for HospitalShield backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "HospitalShield"
    APP_ENV: str = "development"
    API_V1_PREFIX: str = "/api/v1"

    DATABASE_URL: str = "sqlite:///./data/hospitalshield.db"

    JWT_SECRET_KEY: str = "dev-only-change-me-hospitalshield-jwt-secret-32bytes"
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    MFA_CHALLENGE_EXPIRE_MINUTES: int = 5

    FILE_ENCRYPTION_SECRET: str = "dev-only-change-me-hospitalshield-aes-gcm-secret"
    ENCRYPTION_KEY_VERSION: int = 1
    PREVIOUS_ENCRYPTION_KEYS: str = "{}"
    AUDIT_HMAC_SECRET: str = "dev-only-change-me-hospitalshield-audit-hmac-secret"

    TRUSTED_PROXIES: str = ""
    REDIS_URL: str = ""
    HOSPITAL_TIMEZONE: str = "Asia/Kolkata"

    SMTP_HOST: str = ""
    SMTP_PORT: int = 587
    SMTP_USER: str = ""
    SMTP_PASSWORD: str = ""
    ALERT_EMAIL_TO: str = ""
    ALERT_WEBHOOK_URL: str = ""

    VAULT_STORAGE_DIR: str = "./data/vault"
    BACKUP_STORAGE_DIR: str = "./data/backups"
    AUDIT_MIRROR_PATH: str = "./data/audit_mirror/audit_chain.jsonl"

    MAX_UPLOAD_SIZE_BYTES: int = 5 * 1024 * 1024  # 5 MB
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def cors_origin_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def trusted_proxy_networks(self) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        nets: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for entry in self.TRUSTED_PROXIES.split(","):
            raw = entry.strip()
            if not raw:
                continue
            try:
                nets.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                continue
        return nets

    @property
    def previous_key_map(self) -> Dict[int, str]:
        if not self.PREVIOUS_ENCRYPTION_KEYS.strip():
            return {}
        try:
            parsed = json.loads(self.PREVIOUS_ENCRYPTION_KEYS)
            return {int(k): str(v) for k, v in parsed.items()}
        except (ValueError, TypeError):
            return {}

    def validate_startup_secrets(self) -> None:
        """Fail fast if running outside development with default or weak dev secrets."""
        if self.APP_ENV.lower() == "development":
            return
        secret_fields = {
            "JWT_SECRET_KEY": self.JWT_SECRET_KEY,
            "FILE_ENCRYPTION_SECRET": self.FILE_ENCRYPTION_SECRET,
            "AUDIT_HMAC_SECRET": self.AUDIT_HMAC_SECRET,
        }
        for name, val in secret_fields.items():
            if not val or val in DEFAULT_DEV_SECRETS or val.startswith("dev-only-") or len(val) < 32:
                raise RuntimeError(
                    f"Unsafe startup configuration: {name} must be a non-default secret (>= 32 chars) when APP_ENV={self.APP_ENV!r}."
                )

    def ensure_storage_dirs(self) -> None:
        """Ensure isolated runtime storage directories exist."""
        Path(self.VAULT_STORAGE_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.BACKUP_STORAGE_DIR).mkdir(parents=True, exist_ok=True)
        Path(self.AUDIT_MIRROR_PATH).parent.mkdir(parents=True, exist_ok=True)
        if self.DATABASE_URL.startswith("sqlite:///"):
            db_path = self.DATABASE_URL.replace("sqlite:///", "", 1)
            if db_path != ":memory:":
                Path(db_path).parent.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    settings = Settings()
    settings.validate_startup_secrets()
    settings.ensure_storage_dirs()
    return settings
