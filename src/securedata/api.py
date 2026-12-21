"""Единый публичный фасад SDK без дублирования криптографических операций."""

import base64
import hmac
from pathlib import Path
from typing import Self

from securedata import encryption, integrity, keys
from securedata.exceptions import KeyValidationError


class SecureData:
    """Объединить операции SDK с отдельными ключами Fernet и HMAC.

    Конструктор принимает явные ключи. Для временных ключей — generate(),
    для существующих в окружении — from_env(). Ключи не сохраняются на диск.
    """

    __slots__ = ("_fernet_key", "_hmac_key")

    def __init__(self, fernet_key: str | bytes, hmac_key: bytes) -> None:
        """Проверить отдельные ключи и сохранить их в памяти."""
        keys.validate_fernet_key(fernet_key)
        keys.validate_hmac_key(hmac_key)
        encoded = (
            fernet_key.encode("ascii")
            if isinstance(fernet_key, str) else fernet_key
        )
        if hmac.compare_digest(base64.urlsafe_b64decode(encoded), hmac_key):
            raise KeyValidationError(
                "Ключи Fernet и HMAC должны быть разными."
            )
        self._fernet_key = encoded
        self._hmac_key = hmac_key

    @classmethod
    def generate(cls) -> Self:
        """Создать экземпляр с независимо сгенерированными ключами."""
        return cls(keys.generate_fernet_key(), keys.generate_hmac_key())

    @classmethod
    def from_env(cls) -> Self:
        """Загрузить оба ключа из окружения; при ошибке не заменять их."""
        return cls(
            keys.load_fernet_key_from_env(), keys.load_hmac_key_from_env()
        )

    def __repr__(self) -> str:
        """Вернуть представление без ключей и данных."""
        return "SecureData()"

    def encrypt_bytes(
        self, data: bytes,
    ) -> bytes:
        """Зашифровать bytes средствами encryption."""
        return encryption.encrypt_bytes(data, self._fernet_key)

    def encrypt_text(
        self, text: str,
    ) -> bytes:
        """Зашифровать text средствами encryption."""
        return encryption.encrypt_text(text, self._fernet_key)

    def encrypt_file(
        self, source: str | Path, destination: str | Path,
    ) -> None:
        """Зашифровать file средствами encryption."""
        return encryption.encrypt_file(source, destination, self._fernet_key)

    def decrypt_bytes(
        self, token: bytes,
    ) -> bytes:
        """Расшифровать bytes средствами encryption."""
        return encryption.decrypt_bytes(token, self._fernet_key)

    def decrypt_text(
        self, token: bytes,
    ) -> str:
        """Расшифровать text средствами encryption."""
        return encryption.decrypt_text(token, self._fernet_key)

    def decrypt_file(
        self, source: str | Path, destination: str | Path,
    ) -> None:
        """Расшифровать file средствами encryption."""
        return encryption.decrypt_file(source, destination, self._fernet_key)

    def sha256_bytes(
        self, data: bytes,
    ) -> str:
        """Вычислить SHA256 для bytes средствами integrity."""
        return integrity.sha256_bytes(data)

    def verify_sha256_bytes(
        self, data: bytes, expected: str,
    ) -> bool:
        """Проверить SHA256 для bytes средствами integrity."""
        return integrity.verify_sha256_bytes(data, expected)

    def sha256_text(
        self, text: str,
    ) -> str:
        """Вычислить SHA256 для text средствами integrity."""
        return integrity.sha256_text(text)

    def verify_sha256_text(
        self, text: str, expected: str,
    ) -> bool:
        """Проверить SHA256 для text средствами integrity."""
        return integrity.verify_sha256_text(text, expected)

    def sha256_file(
        self, source: str | Path,
    ) -> str:
        """Вычислить SHA256 для file средствами integrity."""
        return integrity.sha256_file(source)

    def verify_sha256_file(
        self, source: str | Path, expected: str,
    ) -> bool:
        """Проверить SHA256 для file средствами integrity."""
        return integrity.verify_sha256_file(source, expected)

    def hmac_sha256_bytes(
        self, data: bytes,
    ) -> str:
        """Вычислить HMAC_SHA256 для bytes средствами integrity."""
        return integrity.hmac_sha256_bytes(data, self._hmac_key)

    def verify_hmac_sha256_bytes(
        self, data: bytes, expected: str,
    ) -> bool:
        """Проверить HMAC_SHA256 для bytes средствами integrity."""
        return integrity.verify_hmac_sha256_bytes(
            data, expected, self._hmac_key
        )

    def hmac_sha256_text(
        self, text: str,
    ) -> str:
        """Вычислить HMAC_SHA256 для text средствами integrity."""
        return integrity.hmac_sha256_text(text, self._hmac_key)

    def verify_hmac_sha256_text(
        self, text: str, expected: str,
    ) -> bool:
        """Проверить HMAC_SHA256 для text средствами integrity."""
        return integrity.verify_hmac_sha256_text(
            text, expected, self._hmac_key
        )

    def hmac_sha256_file(
        self, source: str | Path,
    ) -> str:
        """Вычислить HMAC_SHA256 для file средствами integrity."""
        return integrity.hmac_sha256_file(source, self._hmac_key)

    def verify_hmac_sha256_file(
        self, source: str | Path, expected: str,
    ) -> bool:
        """Проверить HMAC_SHA256 для file средствами integrity."""
        return integrity.verify_hmac_sha256_file(
            source, expected, self._hmac_key
        )
