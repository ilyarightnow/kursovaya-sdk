"""Публичный фасад SecureData и исключения SDK."""

from securedata.api import SecureData
from securedata.exceptions import (
    SecureDataError,
    KeyValidationError,
    MissingKeyError,
    InputValidationError,
    EncryptionError,
    DecryptionError,
    FileOperationError,
    FileSizeError,
)

__all__ = [
    "SecureData",
    "SecureDataError",
    "KeyValidationError",
    "MissingKeyError",
    "InputValidationError",
    "EncryptionError",
    "DecryptionError",
    "FileOperationError",
    "FileSizeError",
]
