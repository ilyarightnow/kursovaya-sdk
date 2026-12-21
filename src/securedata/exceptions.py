"""Публичные исключения SecureData без секретных данных в сообщениях."""


class SecureDataError(Exception):
    """Базовая ошибка SDK."""


class KeyValidationError(SecureDataError):
    """Ключ имеет неподдерживаемый тип, формат или длину."""


class MissingKeyError(SecureDataError):
    """Обязательная переменная окружения с ключом отсутствует."""
