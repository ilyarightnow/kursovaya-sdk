"""Функциональные и файловые проверки Fernet без рабочих секретов."""

import base64
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from cryptography.fernet import Fernet

from securedata import encryption as enc
from securedata import files
from securedata.exceptions import (
    DecryptionError,
    EncryptionError,
    FileOperationError,
    FileSizeError,
    InputValidationError,
    KeyValidationError,
)
from securedata.keys import generate_fernet_key


@pytest.fixture
def key() -> bytes:
    """Создать отдельный ключ в памяти для каждого теста."""
    return generate_fernet_key()


@pytest.mark.parametrize(
    "text", ["", "hello", "Привет, мир!", "🔐 e\u0301\0漢字"],
)
def test_text_round_trip(text: str, key: bytes) -> None:
    token = enc.encrypt_text(text, key)
    assert isinstance(token, bytes)
    assert enc.decrypt_text(token, key) == text


@pytest.mark.parametrize("data", [b"", b"\x00\xff\xfe", bytes(range(256))])
def test_bytes_round_trip(data: bytes, key: bytes) -> None:
    token = enc.encrypt_bytes(data, key.decode("ascii"))
    assert enc.decrypt_bytes(token, key) == data
    assert Fernet(key).decrypt(token) == data


def test_randomized_tokens(key: bytes) -> None:
    assert enc.encrypt_bytes(b"data", key) != enc.encrypt_bytes(b"data", key)


def test_wrong_key(key: bytes) -> None:
    token = enc.encrypt_bytes(b"private", key)
    with pytest.raises(DecryptionError):
        enc.decrypt_bytes(token, generate_fernet_key())


@pytest.mark.parametrize("kind", ["changed", "truncated", "invalid", "empty"])
def test_invalid_token(kind: str, key: bytes) -> None:
    token = enc.encrypt_bytes(b"private", key)
    if kind == "changed":
        raw = bytearray(base64.urlsafe_b64decode(token))
        raw[30] ^= 1
        token = base64.urlsafe_b64encode(raw)
    elif kind == "truncated":
        token = token[:-10]
    elif kind == "invalid":
        token = b"not-a-token"
    else:
        token = b""
    with pytest.raises(DecryptionError):
        enc.decrypt_bytes(token, key)


@pytest.mark.parametrize("function", [enc.encrypt_bytes, enc.decrypt_bytes,
                                      enc.decrypt_text])
@pytest.mark.parametrize("value", [None, "text", 123, bytearray(b"data")])
def test_invalid_bytes_type(function: Any, value: Any, key: bytes) -> None:
    with pytest.raises(InputValidationError):
        function(value, key)


@pytest.mark.parametrize("value", [None, b"data", 123, "\ud800"])
def test_invalid_text(value: Any, key: bytes) -> None:
    with pytest.raises(InputValidationError):
        enc.encrypt_text(value, key)


def test_non_utf8_plaintext(key: bytes) -> None:
    with pytest.raises(DecryptionError):
        enc.decrypt_text(enc.encrypt_bytes(b"\xff", key), key)


@pytest.mark.parametrize("function", [enc.encrypt_bytes, enc.decrypt_bytes])
def test_invalid_key(function: Any) -> None:
    with pytest.raises(KeyValidationError):
        function(b"data", b"invalid-key")


def test_encryption_failure(
    monkeypatch: pytest.MonkeyPatch, key: bytes,
) -> None:
    def fail(*args: Any) -> bytes:
        raise ValueError("private library detail")

    monkeypatch.setattr(Fernet, "encrypt", fail)
    with pytest.raises(EncryptionError, match="^Не удалось зашифровать"):
        enc.encrypt_bytes(b"data", key)


@pytest.mark.parametrize("data", [b"", bytes(range(256)), "Привет 🔐".encode()])
def test_files(tmp_path: Path, key: bytes, data: bytes) -> None:
    source = tmp_path / "исходник.bin"
    token = tmp_path / "токен.bin"
    output = tmp_path / "результат.bin"
    source.write_bytes(data)
    assert enc.encrypt_file(str(source), token, key) is None
    assert source.read_bytes() == data
    assert token.stat().st_size > len(data)
    saved_token = token.read_bytes()
    assert enc.decrypt_file(token, output, key) is None
    assert output.read_bytes() == data
    assert token.read_bytes() == saved_token
    assert not list(tmp_path.glob(".securedata-*"))


@pytest.mark.parametrize("operation", [enc.encrypt_file, enc.decrypt_file])
@pytest.mark.parametrize("kind", ["same", "existing", "hardlink", "symlink",
                                  "dangling"])
def test_no_overwrite(
    tmp_path: Path, key: bytes, operation: Any, kind: str,
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"original")
    output = tmp_path / "output"
    if kind == "same":
        output = source.parent / "." / source.name
    elif kind == "existing":
        output.write_bytes(b"existing")
    else:
        try:
            if kind == "hardlink":
                output.hardlink_to(source)
            else:
                output.symlink_to(source if kind == "symlink"
                                  else tmp_path / "absent")
        except (OSError, NotImplementedError):
            pytest.skip("Создание ссылок недоступно на этой платформе")
    with pytest.raises(FileOperationError):
        operation(source, output, key)
    assert source.read_bytes() == b"original"
    if kind == "existing":
        assert output.read_bytes() == b"existing"


@pytest.mark.parametrize("operation", [enc.encrypt_file, enc.decrypt_file])
def test_missing_source(tmp_path: Path, key: bytes, operation: Any) -> None:
    output = tmp_path / "output"
    with pytest.raises(FileOperationError):
        operation(tmp_path / "absent", output, key)
    assert not output.exists()


def test_directory_source(tmp_path: Path, key: bytes) -> None:
    with pytest.raises(FileOperationError):
        enc.encrypt_file(tmp_path, tmp_path / "output", key)


@pytest.mark.parametrize("value", [None, 42, "", "bad\0path"])
def test_invalid_paths(tmp_path: Path, key: bytes, value: Any) -> None:
    with pytest.raises(InputValidationError):
        enc.encrypt_file(value, tmp_path / "output", key)
    with pytest.raises(InputValidationError):
        enc.encrypt_file(tmp_path / "source", value, key)


def test_file_limit_and_overhead(tmp_path: Path, key: bytes) -> None:
    source, token, output = (tmp_path / n for n in ("s", "t", "o"))
    data = b"x" * enc.MAX_FILE_SIZE
    source.write_bytes(data)
    enc.encrypt_file(source, token, key)
    assert token.stat().st_size == enc.MAX_TOKEN_FILE_SIZE
    enc.decrypt_file(token, output, key)
    assert output.read_bytes() == data
    source.write_bytes(data + b"x")
    with pytest.raises(FileSizeError):
        enc.encrypt_file(source, tmp_path / "too-large", key)
    # +1 байт открытого текста может иметь тот же размер токена (padding).
    token.write_bytes(Fernet(key).encrypt(data + b"x"))
    with pytest.raises(FileSizeError):
        enc.decrypt_file(token, tmp_path / "too-large", key)
    token.write_bytes(b"x" * (enc.MAX_TOKEN_FILE_SIZE + 1))
    with pytest.raises(FileSizeError):
        enc.decrypt_file(token, tmp_path / "too-large", key)
    assert not (tmp_path / "too-large").exists()


def test_growth_during_read(
    tmp_path: Path, key: bytes, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"123")
    monkeypatch.setattr(enc, "MAX_FILE_SIZE", 2)
    info = source.stat()
    monkeypatch.setattr(Path, "stat", lambda *a, **k: SimpleNamespace(
        st_size=0, st_mode=info.st_mode,
    ))
    with pytest.raises(FileSizeError):
        enc.encrypt_file(source, tmp_path / "output", key)


def test_bad_file_token(tmp_path: Path, key: bytes) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    source.write_bytes(b"damaged token")
    with pytest.raises(DecryptionError):
        enc.decrypt_file(source, output, key)
    assert not output.exists()
    assert list(tmp_path.iterdir()) == [source]


def test_output_race_preserves_competing_file(
    tmp_path: Path, key: bytes, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    source.write_bytes(b"data")
    original_link = files.os.link

    def compete(staged: Path, destination: Path) -> None:
        destination.write_bytes(b"competitor")
        original_link(staged, destination)

    monkeypatch.setattr(files.os, "link", compete)
    with pytest.raises(FileOperationError):
        enc.encrypt_file(source, output, key)
    assert output.read_bytes() == b"competitor"
    assert not list(tmp_path.glob(".securedata-*"))


@pytest.mark.parametrize("phase", ["write", "short_write", "flush", "close"])
def test_partial_write_cleanup(
    tmp_path: Path, key: bytes, monkeypatch: pytest.MonkeyPatch, phase: str,
) -> None:
    source, output = tmp_path / "source", tmp_path / "output"
    source.write_bytes(b"data")
    original_temp = files.tempfile.NamedTemporaryFile

    class FaultyFile:
        def __init__(self, **kwargs: Any) -> None:
            self.stream = original_temp(**kwargs)
            self.name = self.stream.name

        def __enter__(self) -> "FaultyFile":
            return self

        def write(self, data: bytes) -> int:
            if phase in ("write", "short_write"):
                self.stream.write(data[:2])
                if phase == "write":
                    raise OSError("private data")
                return 2
            return self.stream.write(data)

        def flush(self) -> None:
            if phase == "flush":
                raise OSError("private data")
            self.stream.flush()

        def fileno(self) -> int:
            return self.stream.fileno()

        def __exit__(self, *args: Any) -> None:
            self.stream.close()
            if phase == "close":
                raise OSError("private data")

    monkeypatch.setattr(files.tempfile, "NamedTemporaryFile", FaultyFile)
    with pytest.raises(FileOperationError):
        enc.encrypt_file(source, output, key)
    assert not output.exists()
    assert list(tmp_path.iterdir()) == [source]
    assert source.read_bytes() == b"data"


def test_missing_destination_directory(tmp_path: Path, key: bytes) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"data")
    with pytest.raises(FileOperationError):
        enc.encrypt_file(source, tmp_path / "absent" / "output", key)


def test_no_disclosure(key: bytes) -> None:
    secret = "private-marker-данные"
    for function, value in [(enc.decrypt_bytes, secret.encode()),
                            (enc.encrypt_text, secret + "\ud800")]:
        with pytest.raises((DecryptionError, InputValidationError)) as error:
            function(value, key)
        assert secret not in str(error.value)
        assert key.decode() not in str(error.value)


def test_read_error(
    tmp_path: Path, key: bytes, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"data")

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise PermissionError("private path")

    monkeypatch.setattr(Path, "open", fail)
    with pytest.raises(FileOperationError) as error:
        enc.encrypt_file(source, tmp_path / "output", key)
    assert "private path" not in str(error.value)
    assert not (tmp_path / "output").exists()


def test_fsync_failure_cleanup(
    tmp_path: Path, key: bytes, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"data")

    def fail(*args: Any) -> None:
        raise OSError("private data")

    monkeypatch.setattr(files.os, "fsync", fail)
    with pytest.raises(FileOperationError):
        enc.encrypt_file(source, tmp_path / "output", key)
    assert list(tmp_path.iterdir()) == [source]


def test_cleanup_denied_is_reported(
    tmp_path: Path, key: bytes, monkeypatch: pytest.MonkeyPatch,
) -> None:
    source = tmp_path / "source"
    source.write_bytes(b"data")

    def fail(*args: Any) -> None:
        raise PermissionError("private path")

    with monkeypatch.context() as patch:
        patch.setattr(files.os, "link", fail)
        patch.setattr(Path, "unlink", fail)
        with pytest.raises(FileOperationError, match="очистка каталога"):
            enc.encrypt_file(source, tmp_path / "output", key)
    assert not (tmp_path / "output").exists()
    for staged in tmp_path.glob(".securedata-*"):
        staged.unlink()
