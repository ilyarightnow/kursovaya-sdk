"""SHA-256 и HMAC-SHA256: lowercase hex, UTF-8 и блочное чтение файлов."""

import hashlib
import hmac
from pathlib import Path
import re
import stat

from securedata.exceptions import FileOperationError, InputValidationError
from securedata.files import _path
from securedata.keys import validate_hmac_key

BLOCK_SIZE = 64 * 1024


def _bytes(data: bytes) -> bytes:
    if not isinstance(data, bytes):
        raise InputValidationError("Данные должны иметь тип bytes.")
    return data


def _text(text: str) -> bytes:
    if not isinstance(text, str):
        raise InputValidationError("Текст должен иметь тип str.")
    try:
        return text.encode("utf-8")
    except UnicodeEncodeError:
        raise InputValidationError("Текст не кодируется в UTF-8.") from None


def _expected(value: str) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
    ):
        raise InputValidationError(
            "Ожидаются 64 символа lowercase hexadecimal."
        )
    return value


def _file_digest(source: str | Path, key: bytes | None = None) -> str:
    path = _path(source)
    digest = hashlib.sha256() if key is None else hmac.new(
        key, digestmod=hashlib.sha256
    )
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            raise FileOperationError("Источник должен быть обычным файлом.")
        with path.open("rb") as stream:
            while block := stream.read(BLOCK_SIZE):
                digest.update(block)
    except OSError:
        raise FileOperationError("Не удалось прочитать файл.") from None
    return digest.hexdigest()


def sha256_bytes(data: bytes) -> str:
    """Вычислить SHA256 для bytes; вернуть 64 символа hex."""
    return hashlib.sha256(_bytes(data)).hexdigest()


def verify_sha256_bytes(
    data: bytes, expected: str,
) -> bool:
    """Проверить SHA256: False при несовпадении, ошибка при неверном вводе."""
    reference = _expected(expected)
    actual = sha256_bytes(data)
    return hmac.compare_digest(actual, reference)


def sha256_text(text: str) -> str:
    """Вычислить SHA256 для text; вернуть 64 символа hex."""
    return hashlib.sha256(_text(text)).hexdigest()


def verify_sha256_text(
    text: str, expected: str,
) -> bool:
    """Проверить SHA256: False при несовпадении, ошибка при неверном вводе."""
    reference = _expected(expected)
    actual = sha256_text(text)
    return hmac.compare_digest(actual, reference)


def sha256_file(source: str | Path) -> str:
    """Вычислить SHA256 для file; вернуть 64 символа hex."""
    return _file_digest(source)


def verify_sha256_file(
    source: str | Path, expected: str,
) -> bool:
    """Проверить SHA256: False при несовпадении, ошибка при неверном вводе."""
    reference = _expected(expected)
    actual = sha256_file(source)
    return hmac.compare_digest(actual, reference)


def hmac_sha256_bytes(data: bytes, key: bytes) -> str:
    """Вычислить HMAC_SHA256 для bytes; вернуть 64 символа hex."""
    validate_hmac_key(key)
    return hmac.new(key, _bytes(data), hashlib.sha256).hexdigest()


def verify_hmac_sha256_bytes(
    data: bytes, expected: str, key: bytes,
) -> bool:
    """Проверить HMAC-SHA256; несовпадение — False, неверный ввод — ошибка."""
    reference = _expected(expected)
    actual = hmac_sha256_bytes(data, key)
    return hmac.compare_digest(actual, reference)


def hmac_sha256_text(text: str, key: bytes) -> str:
    """Вычислить HMAC_SHA256 для text; вернуть 64 символа hex."""
    validate_hmac_key(key)
    return hmac.new(key, _text(text), hashlib.sha256).hexdigest()


def verify_hmac_sha256_text(
    text: str, expected: str, key: bytes,
) -> bool:
    """Проверить HMAC-SHA256; несовпадение — False, неверный ввод — ошибка."""
    reference = _expected(expected)
    actual = hmac_sha256_text(text, key)
    return hmac.compare_digest(actual, reference)


def hmac_sha256_file(source: str | Path, key: bytes) -> str:
    """Вычислить HMAC_SHA256 для file; вернуть 64 символа hex."""
    validate_hmac_key(key)
    return _file_digest(source, key)


def verify_hmac_sha256_file(
    source: str | Path, expected: str, key: bytes,
) -> bool:
    """Проверить HMAC-SHA256; несовпадение — False, неверный ввод — ошибка."""
    reference = _expected(expected)
    actual = hmac_sha256_file(source, key)
    return hmac.compare_digest(actual, reference)
