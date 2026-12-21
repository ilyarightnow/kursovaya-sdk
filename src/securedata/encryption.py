"""Fernet для байтов, UTF-8 текста и небольших файлов, без логирования."""

from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from securedata.exceptions import (
    DecryptionError,
    EncryptionError,
    FileSizeError,
    InputValidationError,
)
from securedata.files import _destination, _read_file, _write_file
from securedata.keys import validate_fernet_key

MAX_FILE_SIZE = 10 * 1024 * 1024
# Версия, время, IV, HMAC: 57 байт; PKCS7: минимум один байт padding.
# Далее Base64, группы по три байта превращаются в четыре символа.
MAX_TOKEN_FILE_SIZE = 4 * ((57 + 16 * (MAX_FILE_SIZE // 16 + 1) + 2) // 3)


def _cipher(key: str | bytes) -> Fernet:
    validate_fernet_key(key)
    return Fernet(key)


def encrypt_bytes(data: bytes, key: str | bytes) -> bytes:
    """Зашифровать bytes и вернуть аутентифицированный токен Fernet."""
    if not isinstance(data, bytes):
        raise InputValidationError("Данные должны иметь тип bytes.")
    cipher = _cipher(key)
    try:
        return cipher.encrypt(data)
    except (ValueError, OverflowError):
        raise EncryptionError("Не удалось зашифровать данные.") from None


def decrypt_bytes(token: bytes, key: str | bytes) -> bytes:
    """Проверить и расшифровать bytes, не возвращая недостоверные данные."""
    if not isinstance(token, bytes):
        raise InputValidationError("Токен должен иметь тип bytes.")
    cipher = _cipher(key)
    try:
        return cipher.decrypt(token)
    except (InvalidToken, ValueError, OverflowError):
        raise DecryptionError(
            "Не удалось проверить и расшифровать токен."
        ) from None


def encrypt_text(text: str, key: str | bytes) -> bytes:
    """Кодировать str в UTF-8 и вернуть токен Fernet в bytes."""
    if not isinstance(text, str):
        raise InputValidationError("Текст должен иметь тип str.")
    try:
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        raise InputValidationError("Текст не кодируется в UTF-8.") from None
    return encrypt_bytes(data, key)


def decrypt_text(token: bytes, key: str | bytes) -> str:
    """Расшифровать токен bytes и декодировать результат строго как UTF-8."""
    data = decrypt_bytes(token, key)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise DecryptionError(
            "Расшифрованные данные не являются UTF-8."
        ) from None


def encrypt_file(
    source: str | Path, destination: str | Path, key: str | bytes,
) -> None:
    """Зашифровать файл до 10 МиБ в новый файл, сохраняя исходник.

    Допускаются только обычные файлы в доверенных каталогах. При ошибке
    назначения или записи исходник не изменяется. Потоковой обработки нет.
    """
    output = _destination(destination)
    data = _read_file(source, MAX_FILE_SIZE)
    _write_file(output, encrypt_bytes(data, key))


def decrypt_file(
    source: str | Path, destination: str | Path, key: str | bytes,
) -> None:
    """Проверить и расшифровать файл в новое назначение без перезаписи.

    Лимит токена учитывает накладные расходы Fernet; результат не больше
    10 МиБ. Выходной файл публикуется только после успешной проверки токена.
    """
    output = _destination(destination)
    token = _read_file(source, MAX_TOKEN_FILE_SIZE)
    data = decrypt_bytes(token, key)
    if len(data) > MAX_FILE_SIZE:
        raise FileSizeError("Расшифрованный файл превышает допустимый размер.")
    _write_file(output, data)
