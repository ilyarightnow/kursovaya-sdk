"""Генерация, проверка и загрузка независимых ключей Fernet и HMAC.

Fernet представлен URL-safe Base64, HMAC — исходными 32 байтами.
В окружении HMAC хранится в стандартном Base64. Кодирование не скрывает ключ.
"""

import base64
import binascii
import os
import secrets

from cryptography.fernet import Fernet

from securedata.exceptions import KeyValidationError, MissingKeyError

FERNET_KEY_ENV = "SECUREDATA_FERNET_KEY"
HMAC_KEY_ENV = "SECUREDATA_HMAC_KEY"


def generate_fernet_key() -> bytes:
    """Создать новый ключ Fernet средствами cryptography, не сохраняя его."""
    return Fernet.generate_key()


def generate_hmac_key() -> bytes:
    """Создать независимый 256-битный HMAC-ключ: 32 случайных байта."""
    return secrets.token_bytes(32)


def _decode_key(value: str | bytes, *, urlsafe: bool) -> bytes:
    """Строго декодировать канонический Base64 для 32 байт."""
    if not isinstance(value, (str, bytes)):
        raise KeyValidationError("Ключ Base64 должен быть строкой или bytes.")
    try:
        encoded = value.encode("ascii") if isinstance(value, str) else value
        if len(encoded) != 44:
            raise ValueError
        decoded = base64.b64decode(
            encoded, altchars=b"-_" if urlsafe else None, validate=True
        )
        canonical = (
            base64.urlsafe_b64encode(decoded)
            if urlsafe else base64.b64encode(decoded)
        )
        if len(decoded) != 32 or encoded != canonical:
            raise ValueError
    except (UnicodeEncodeError, binascii.Error, ValueError):
        raise KeyValidationError(
            "Ожидается канонический Base64 для ключа длиной 32 байта."
        ) from None
    return decoded


def validate_fernet_key(key: str | bytes) -> None:
    """Проверить URL-safe Base64 ключа Fernet; при ошибке вызвать исключение.

    Допускается только каноническая ASCII-запись с padding, без пробелов.
    Проверяется формат, а не случайность или секретность ключа.
    """
    _decode_key(key, urlsafe=True)
    Fernet(key)


def validate_hmac_key(key: bytes) -> None:
    """Проверить тип bytes и длину HMAC-ключа: ровно 32 байта."""
    if not isinstance(key, bytes) or len(key) != 32:
        raise KeyValidationError(
            "HMAC-ключ должен быть bytes длиной 32 байта."
        )


def _read_environment(name: str) -> str:
    """Прочитать обязательную переменную без подстановки нового ключа."""
    value = os.environ.get(name)
    if value is None:
        raise MissingKeyError(f"Не задана переменная окружения {name}.")
    if not value:
        raise KeyValidationError(f"Переменная окружения {name} пуста.")
    return value


def load_fernet_key_from_env() -> bytes:
    """Загрузить SECUREDATA_FERNET_KEY, проверить и вернуть ASCII bytes.

    Отсутствие, пустое значение или неверный формат приводят к ошибке SDK.
    Новый ключ автоматически не создаётся.
    """
    value = _read_environment(FERNET_KEY_ENV)
    validate_fernet_key(value)
    return value.encode("ascii")


def load_hmac_key_from_env() -> bytes:
    """Загрузить SECUREDATA_HMAC_KEY из строгого стандартного Base64.

    Вернуть исходные 32 байта, а не строку Base64. Новый ключ не создаётся.
    """
    key = _decode_key(_read_environment(HMAC_KEY_ENV), urlsafe=False)
    validate_hmac_key(key)
    return key
