"""Внутренние операции ограниченного чтения и публикации нового файла.

Каталоги должны быть доверенными. Гонки с процессом, меняющим каталог,
и очистка при аварийном завершении процесса не входят в гарантии.
"""

import os
from pathlib import Path
import stat
import tempfile

from securedata.exceptions import (
    FileOperationError,
    FileSizeError,
    InputValidationError,
)


def _path(value: str | Path) -> Path:
    if not isinstance(value, (str, Path)):
        raise InputValidationError("Путь должен быть str или pathlib.Path.")
    if isinstance(value, str) and (not value or "\0" in value):
        raise InputValidationError("Некорректный путь к файлу.")
    return Path(value)


def _destination(value: str | Path) -> Path:
    path = _path(value)
    if os.path.lexists(path):
        raise FileOperationError("Выходной путь уже существует.")
    return path


def _read_file(value: str | Path, limit: int) -> bytes:
    path = _path(value)
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise FileOperationError("Источник должен быть обычным файлом.")
        if info.st_size > limit:
            raise FileSizeError("Превышен допустимый размер входного файла.")
        with path.open("rb") as stream:
            data = stream.read(limit + 1)
    except OSError:
        raise FileOperationError(
            "Не удалось прочитать входной файл."
        ) from None
    if len(data) > limit:
        raise FileSizeError("Превышен допустимый размер входного файла.")
    return data


def _write_file(destination: Path, data: bytes) -> None:
    staged: Path | None = None
    try:
        # Временный файл закрывается до публикации: это нужно и для Windows.
        with tempfile.NamedTemporaryFile(
            dir=destination.parent, prefix=".securedata-", delete=False
        ) as stream:
            staged = Path(stream.name)
            if stream.write(data) != len(data):
                raise OSError
            stream.flush()
            os.fsync(stream.fileno())
        # Создание новой ссылки атомарно отклоняет уже существующий путь.
        # В отличие от replace/rename здесь нет режима перезаписи.
        os.link(staged, destination)
    except OSError:
        raise FileOperationError(
            "Не удалось сохранить новый выходной файл."
        ) from None
    finally:
        if staged is not None:
            try:
                staged.unlink()
            except OSError:
                raise FileOperationError(
                    "Не удалось удалить временный файл; "
                    "нужна очистка каталога."
                ) from None
