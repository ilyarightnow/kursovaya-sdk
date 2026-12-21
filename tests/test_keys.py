"""Проверки контрактов ключей без сохранения реальных секретов."""

import base64
import traceback
from collections.abc import Callable
from typing import Any

import pytest
from cryptography.fernet import Fernet

from securedata import keys
from securedata.exceptions import (
    KeyValidationError,
    MissingKeyError,
    SecureDataError,
)


def test_generated_keys_are_usable() -> None:
    """Генераторы возвращают нужные форматы, Fernet принимает свой ключ."""
    fernet_key = keys.generate_fernet_key()
    hmac_key = keys.generate_hmac_key()
    assert isinstance(fernet_key, bytes)
    assert len(fernet_key) == 44
    assert len(base64.urlsafe_b64decode(fernet_key)) == 32
    assert isinstance(hmac_key, bytes)
    assert len(hmac_key) == 32
    assert base64.urlsafe_b64decode(fernet_key) != hmac_key
    keys.validate_fernet_key(fernet_key)
    keys.validate_fernet_key(fernet_key.decode("ascii"))
    keys.validate_hmac_key(hmac_key)
    cipher = Fernet(fernet_key)
    assert cipher.decrypt(cipher.encrypt(b"test data")) == b"test data"


def test_generators_delegate_to_libraries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Используются разные библиотечные генераторы с нужными параметрами."""
    monkeypatch.setattr(
        keys.Fernet, "generate_key", lambda: b"fernet sentinel"
    )

    def token_bytes(size: int) -> bytes:
        assert size == 32
        return b"hmac sentinel"

    monkeypatch.setattr(keys.secrets, "token_bytes", token_bytes)
    assert keys.generate_fernet_key() == b"fernet sentinel"
    assert keys.generate_hmac_key() == b"hmac sentinel"


def test_load_correct_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Окружение возвращает Fernet в Base64 и HMAC в исходных байтах."""
    fernet_key = keys.generate_fernet_key()
    hmac_key = keys.generate_hmac_key()
    monkeypatch.setenv(keys.FERNET_KEY_ENV, fernet_key.decode("ascii"))
    monkeypatch.setenv(
        keys.HMAC_KEY_ENV, base64.b64encode(hmac_key).decode("ascii")
    )
    assert keys.load_fernet_key_from_env() == fernet_key
    assert keys.load_hmac_key_from_env() == hmac_key


@pytest.mark.parametrize("name,loader", [
    (keys.FERNET_KEY_ENV, keys.load_fernet_key_from_env),
    (keys.HMAC_KEY_ENV, keys.load_hmac_key_from_env),
])
def test_missing_environment(
    monkeypatch: pytest.MonkeyPatch, name: str, loader: Callable[[], bytes]
) -> None:
    """Отсутствующая переменная даёт отдельную ошибку, а не новый ключ."""
    monkeypatch.delenv(name, raising=False)
    with pytest.raises(MissingKeyError) as error:
        loader()
    assert isinstance(error.value, SecureDataError)
    assert name in str(error.value)


@pytest.mark.parametrize("name,loader", [
    (keys.FERNET_KEY_ENV, keys.load_fernet_key_from_env),
    (keys.HMAC_KEY_ENV, keys.load_hmac_key_from_env),
])
@pytest.mark.parametrize("value", [
    "", " ", "not-base64", "секрет", "A" * 43 + "!",
    "A" * 43, "A" * 44, "A" * 44 + "=", "A" * 42 + "B=",
    "A" * 43 + "=\n", base64.b64encode(b"x" * 31).decode(),
    base64.b64encode(b"x" * 33).decode(),
])
def test_invalid_environment(
    monkeypatch: pytest.MonkeyPatch, name: str,
    loader: Callable[[], bytes], value: str,
) -> None:
    """Пустые, повреждённые, неканонические значения и длины отклоняются."""
    monkeypatch.setenv(name, value)
    with pytest.raises(KeyValidationError) as error:
        loader()
    assert isinstance(error.value, SecureDataError)
    if value.strip():
        assert value not in str(error.value)


@pytest.mark.parametrize("key", [None, 42, bytearray(32), b"", b"x" * 31,
                                 b"x" * 33, "x" * 32])
def test_invalid_hmac_key(key: Any) -> None:
    """HMAC требует bytes ровно 32 байта, а не пароль или строку Base64."""
    with pytest.raises(KeyValidationError):
        keys.validate_hmac_key(key)


@pytest.mark.parametrize("key", [None, 42, bytearray(44), b"", b"x" * 44])
def test_invalid_fernet_key(key: Any) -> None:
    """Неверные типы и форматы Fernet отклоняются единообразно."""
    with pytest.raises(KeyValidationError):
        keys.validate_fernet_key(key)


def test_base64_alphabets_are_not_interchangeable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fernet использует URL-safe, HMAC в окружении — обычный Base64."""
    synthetic = b"\xff" * 32
    standard = base64.b64encode(synthetic).decode("ascii")
    urlsafe = base64.urlsafe_b64encode(synthetic).decode("ascii")
    with pytest.raises(KeyValidationError):
        keys.validate_fernet_key(standard)
    monkeypatch.setenv(keys.HMAC_KEY_ENV, urlsafe)
    with pytest.raises(KeyValidationError):
        keys.load_hmac_key_from_env()


def test_error_traceback_does_not_disclose_value(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Текст обычной трассировки не содержит введённого значения."""
    value = "private-marker-ключ"
    monkeypatch.setenv(keys.HMAC_KEY_ENV, value)
    with pytest.raises(KeyValidationError) as error:
        keys.load_hmac_key_from_env()
    formatted = "".join(traceback.format_exception(error.value))
    assert value not in formatted
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__
