"""Логика демонстрации без зависимости от Tkinter и дисплея."""

import base64
import binascii
from collections.abc import Callable
from queue import Queue
from typing import Any

from securedata import InputValidationError, SecureData, SecureDataError
from securedata.keys import (
    generate_fernet_key,
    generate_hmac_key,
    load_fernet_key_from_env,
    load_hmac_key_from_env,
)


class DemoSession:
    """Хранить применённые ключи только в памяти и вызывать публичный SDK."""

    def __init__(self) -> None:
        """Начать без ключей и автоматической генерации."""
        self.sdk: SecureData | None = None
        self.fernet = ""
        self.hmac = ""

    def __repr__(self) -> str:
        """Не раскрывать ключи в строковом представлении."""
        return "DemoSession()"

    def _apply(self, fernet: str, hmac: bytes) -> None:
        sdk = SecureData(fernet, hmac)
        # Состояние заменяется только после успешной проверки обоих ключей.
        self.sdk = sdk
        self.fernet = fernet
        self.hmac = base64.b64encode(hmac).decode("ascii")

    def generate(self) -> None:
        """Явно создать независимые ключи публичными генераторами SDK."""
        self._apply(generate_fernet_key().decode("ascii"), generate_hmac_key())

    def from_env(self) -> None:
        """Загрузить оба ключа без замены прежнего состояния при ошибке."""
        fernet = load_fernet_key_from_env()
        hmac = load_hmac_key_from_env()
        self._apply(fernet.decode("ascii"), hmac)

    def manual(self, fernet: str, hmac: str) -> None:
        """Принять Fernet и стандартный Base64 HMAC, не исправляя ввод."""
        try:
            raw = base64.b64decode(hmac.encode("ascii"), validate=True)
            if base64.b64encode(raw).decode("ascii") != hmac:
                raise ValueError
        except (UnicodeEncodeError, binascii.Error, ValueError):
            raise InputValidationError(
                "HMAC должен быть записан в стандартном Base64."
            ) from None
        self._apply(fernet, raw)

    def ready(self) -> SecureData:
        """Вернуть активный SDK или сообщить о необходимости задать ключи."""
        if self.sdk is None:
            raise InputValidationError(
                "Сначала задайте ключи на вкладке ключей."
            )
        return self.sdk

    def text(self, value: str, decrypt: bool = False) -> str:
        """Преобразовать текст или ASCII-токен публичным API."""
        sdk = self.ready()
        if not decrypt:
            return sdk.encrypt_text(value).decode("ascii")
        try:
            token = value.encode("ascii")
        except UnicodeEncodeError:
            raise InputValidationError(
                "Токен Fernet должен содержать только ASCII-символы."
            ) from None
        return sdk.decrypt_text(token)

    def file(self, source: str, output: str, decrypt: bool = False) -> str:
        """Обработать файл, не меняя правил сохранения SDK."""
        sdk = self.ready()
        if decrypt:
            sdk.decrypt_file(source, output)
        else:
            sdk.encrypt_file(source, output)
        return "Файл сохранён. Исходный файл не изменён."

    def integrity(
        self,
        algorithm: str,
        kind: str,
        value: str,
        expected: str | None = None,
    ) -> str | bool:
        """Вычислить или проверить контрольное значение через SecureData."""
        if algorithm not in ("SHA-256", "HMAC-SHA256"):
            raise InputValidationError("Выберите алгоритм проверки.")
        if kind not in ("Текст", "Файл"):
            raise InputValidationError("Выберите текст или файл.")
        name = "sha256" if algorithm == "SHA-256" else "hmac_sha256"
        name += "_text" if kind == "Текст" else "_file"
        sdk = self.ready()
        if expected is not None:
            return getattr(sdk, "verify_" + name)(value, expected)
        return getattr(sdk, name)(value)


def execute(
    operation: Callable[[], Any],
    results: Queue[tuple[bool, Any]],
) -> None:
    """Выполнить операцию без Tk; передать результат или безопасную ошибку."""
    try:
        result = operation()
    except SecureDataError as error:
        results.put((False, str(error)))
    except Exception:  # noqa: BLE001 — граница фоновой задачи GUI
        # Не отправляем внутренние детали/traceback в UI или терминал.
        results.put((False, "Не удалось выполнить операцию. Проверьте ввод."))
    else:
        results.put((True, result))
