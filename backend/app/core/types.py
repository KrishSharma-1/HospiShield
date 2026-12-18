"""Custom SQLAlchemy column types for transparent versioned AES-256-GCM field encryption."""

from typing import Optional

from sqlalchemy import Dialect, Text
from sqlalchemy.types import TypeDecorator

from app.core.security import decrypt_field, encrypt_field


class EncryptedText(TypeDecorator[str]):
    """Transparently encrypts string values on DB bind and decrypts on DB load."""

    impl = Text
    cache_ok = True

    def process_bind_param(self, value: Optional[str], dialect: Dialect) -> Optional[str]:
        if value is None:
            return None
        return encrypt_field(value)

    def process_result_value(self, value: Optional[str], dialect: Dialect) -> Optional[str]:
        if value is None:
            return None
        return decrypt_field(value)
