"""Известные векторы и функциональная корректность контроля целостности."""

import hashlib
import hmac
from pathlib import Path
from typing import Any

import pytest

from securedata import integrity as sdk
from securedata.exceptions import (
    FileOperationError, InputValidationError, KeyValidationError,
)
from securedata.keys import generate_hmac_key


@pytest.mark.parametrize("data,expected", [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427"
          "ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223"
             "b00361a396177a9cb410ff61f20015ad"),
])
def test_sha_vectors(data: bytes, expected: str) -> None:
    assert sdk.sha256_bytes(data) == expected


def test_rfc4868() -> None:
    # RFC 4868 section 2.7.1, Test Case AUTH256-1. Public test key only.
    assert sdk.hmac_sha256_bytes(b"Hi There", b"\x0b" * 32) == (
        "198a607eb44bfbc69903a0f1cf2bbdc5"
        "ba0aa3f3d9ae3c1c7a3b1696a0b68cf7"
    )


@pytest.mark.parametrize("algorithm", ["sha256", "hmac_sha256"])
@pytest.mark.parametrize(
    "data", [b"", bytes(range(256)), "Привет 🔐漢字".encode()],
)
def test_data_and_files(
    tmp_path: Path, algorithm: str, data: bytes,
) -> None:
    key = generate_hmac_key()
    args = (key,) if algorithm.startswith("hmac") else ()
    compute = getattr(sdk, algorithm + "_bytes")
    verify = getattr(sdk, "verify_" + algorithm + "_bytes")
    expected = compute(data, *args)
    oracle = (hmac.new(key, data, hashlib.sha256).hexdigest() if args
              else hashlib.sha256(data).hexdigest())
    assert expected == oracle
    assert verify(data, expected, *args)
    assert not verify(data + b"!", expected, *args)
    source = tmp_path / "данные.bin"
    source.write_bytes(data)
    before = source.stat()
    assert getattr(sdk, algorithm + "_file")(str(source), *args) == expected
    check_file = getattr(sdk, "verify_" + algorithm + "_file")
    assert check_file(source, expected, *args)
    assert not check_file(source, "0" * 64, *args)
    assert source.read_bytes() == data
    assert source.stat().st_mtime_ns == before.st_mtime_ns


@pytest.mark.parametrize("algorithm", ["sha256", "hmac_sha256"])
@pytest.mark.parametrize("text", ["", "Русский 🔐 e\u0301漢字"])
def test_text(algorithm: str, text: str) -> None:
    args = (generate_hmac_key(),) if algorithm.startswith("hmac") else ()
    expected = getattr(sdk, algorithm + "_bytes")(text.encode(), *args)
    assert getattr(sdk, algorithm + "_text")(text, *args) == expected
    verify = getattr(sdk, "verify_" + algorithm + "_text")
    assert verify(text, expected, *args)
    assert not verify(text + "!", expected, *args)


@pytest.mark.parametrize("algorithm", ["sha256", "hmac_sha256"])
@pytest.mark.parametrize("kind,value", [
    ("bytes", None), ("bytes", "secret"), ("bytes", bytearray(1)),
    ("text", None), ("text", b"secret"), ("text", "private\ud800"),
    ("file", None), ("file", ""), ("file", "secret\0file"),
])
def test_bad_input(algorithm: str, kind: str, value: Any) -> None:
    args = (generate_hmac_key(),) if algorithm.startswith("hmac") else ()
    with pytest.raises(InputValidationError):
        getattr(sdk, algorithm + "_" + kind)(value, *args)


@pytest.mark.parametrize("kind", ["bytes", "text", "file"])
@pytest.mark.parametrize("key", [None, "x" * 32, b"", b"x" * 31, b"x" * 33])
def test_bad_key(kind: str, key: Any) -> None:
    with pytest.raises(KeyValidationError):
        getattr(sdk, "hmac_sha256_" + kind)(b"", key)


@pytest.mark.parametrize("algorithm", ["sha256", "hmac_sha256"])
@pytest.mark.parametrize("kind", ["bytes", "text", "file"])
@pytest.mark.parametrize("expected", [None, b"a" * 64, "", "a" * 63,
                                      "a" * 65, "A" * 64, "я" * 64,
                                      "g" * 64, "0" * 63 + "\n"])
def test_bad_expected(algorithm: str, kind: str, expected: Any) -> None:
    args = (generate_hmac_key(),) if algorithm.startswith("hmac") else ()
    with pytest.raises(InputValidationError):
        getattr(sdk, "verify_" + algorithm + "_" + kind)(b"", expected, *args)


def test_wrong_key() -> None:
    key = generate_hmac_key()
    expected = sdk.hmac_sha256_bytes(b"data", key)
    assert not sdk.verify_hmac_sha256_bytes(
        b"data", expected, generate_hmac_key(),
    )


@pytest.mark.parametrize("algorithm", ["sha256", "hmac_sha256"])
def test_file_errors(tmp_path: Path, algorithm: str) -> None:
    args = (generate_hmac_key(),) if algorithm.startswith("hmac") else ()
    for path in [tmp_path / "missing", tmp_path]:
        with pytest.raises(FileOperationError):
            getattr(sdk, algorithm + "_file")(path, *args)


@pytest.mark.parametrize("keyed", [False, True])
def test_block_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, keyed: bool,
) -> None:
    data = b"abc" * sdk.BLOCK_SIZE
    path = tmp_path / "file"
    path.write_bytes(data)
    original_open = Path.open
    sizes = []

    class Reader:
        def __enter__(self) -> "Reader":
            self.stream = original_open(path, "rb")
            return self

        def read(self, size: int) -> bytes:
            assert size == sdk.BLOCK_SIZE
            sizes.append(size)
            return self.stream.read(size)

        def __exit__(self, *args: Any) -> None:
            self.stream.close()

    monkeypatch.setattr(Path, "open", lambda *a, **k: Reader())
    key = generate_hmac_key()
    if keyed:
        expected = sdk.hmac_sha256_bytes(data, key)
        assert sdk.hmac_sha256_file(path, key) == expected
    else:
        assert sdk.sha256_file(path) == sdk.sha256_bytes(data)
    assert len(sizes) == 4


def test_read_failure_and_no_disclosure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "private-name"
    path.write_bytes(b"private-data")

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise OSError("private-data private-key")

    monkeypatch.setattr(Path, "open", fail)
    with pytest.raises(FileOperationError) as error:
        sdk.sha256_file(path)
    assert "private" not in str(error.value)
    assert error.value.__suppress_context__
    for value in ["private-value", b"private-value"]:
        with pytest.raises(InputValidationError) as error:
            sdk.verify_sha256_bytes(b"data", value)
        assert "private" not in str(error.value)
