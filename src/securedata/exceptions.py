"""Публичные исключения SecureData без секретных данных в сообщениях."""


class SecureDataError(Exception):
    """Базовая ошибка SDK."""


class KeyValidationError(SecureDataError):
    """Ключ имеет неподдерживаемый тип, формат или длину."""


class MissingKeyError(SecureDataError):
    """Обязательная переменная окружения с ключом отсутствует."""


class InputValidationError(SecureDataError):
    """Входные данные имеют неподдерживаемый тип или кодировку."""


class EncryptionError(SecureDataError):
    """Библиотека не смогла зашифровать данные."""


class DecryptionError(SecureDataError):
    """Токен не прошёл проверку или не содержит ожидаемый текст."""


class FileOperationError(SecureDataError):
    """Не удалось безопасно прочитать или сохранить файл."""


class FileSizeError(FileOperationError):
    """Размер файла превышает установленное ограничение."""
