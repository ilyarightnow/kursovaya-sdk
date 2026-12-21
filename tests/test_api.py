"""Сценарии использования публичного фасада установленного SDK."""

import base64
from pathlib import Path
from typing import Any

import pytest

import securedata
from securedata import (
    DecryptionError,
    FileOperationError,
    InputValidationError,
    KeyValidationError,
    MissingKeyError,
    SecureData,
)
from securedata import encryption, integrity, keys


def test_public_exports() -> None:
    assert SecureData.__name__ == "SecureData"
    for name in securedata.__all__:
        value = getattr(securedata, name)
        if name != "SecureData":
            assert issubclass(value, securedata.SecureDataError)


def test_same_keys_and_function_compatibility() -> None:
    fernet, hmac = keys.generate_fernet_key(), keys.generate_hmac_key()
    first = SecureData(fernet, hmac)
    second = SecureData(fernet.decode("ascii"), hmac)
    assert second.decrypt_text(first.encrypt_text("Привет 🔐")) == "Привет 🔐"
    assert second.decrypt_bytes(first.encrypt_bytes(b"\0\xff")) == b"\0\xff"
    token = first.encrypt_text("data")
    assert encryption.decrypt_text(token, fernet) == "data"
    token = encryption.encrypt_bytes(b"data", fernet)
    assert first.decrypt_bytes(token) == b"data"
    tag = integrity.hmac_sha256_bytes(b"data", hmac)
    assert first.verify_hmac_sha256_bytes(b"data", tag)
    assert second.hmac_sha256_bytes(b"data") == tag


def test_independent_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    fernet, hmac = keys.generate_fernet_key(), keys.generate_hmac_key()
    calls = []

    def generate_fernet() -> bytes:
        calls.append("fernet")
        return fernet

    def generate_hmac() -> bytes:
        calls.append("hmac")
        return hmac

    monkeypatch.setattr(keys, "generate_fernet_key", generate_fernet)
    monkeypatch.setattr(keys, "generate_hmac_key", generate_hmac)
    sdk = SecureData.generate()
    assert calls == ["fernet", "hmac"]
    token = sdk.encrypt_bytes(b"test")
    assert encryption.decrypt_bytes(token, fernet) == b"test"
    assert sdk.hmac_sha256_bytes(b"test") == integrity.hmac_sha256_bytes(
        b"test", hmac,
    )


def test_separate_instances_and_partial_key_compatibility() -> None:
    f1, f2 = keys.generate_fernet_key(), keys.generate_fernet_key()
    h1, h2 = keys.generate_hmac_key(), keys.generate_hmac_key()
    first, other = SecureData(f1, h1), SecureData(f2, h2)
    token = first.encrypt_text("private")
    with pytest.raises(DecryptionError):
        other.decrypt_text(token)
    assert SecureData(f1, h2).decrypt_text(token) == "private"
    tag = first.hmac_sha256_text("private")
    assert SecureData(f2, h1).verify_hmac_sha256_text("private", tag)
    assert not other.verify_hmac_sha256_text("private", tag)
    generated = SecureData.generate()
    with pytest.raises(DecryptionError):
        SecureData.generate().decrypt_bytes(generated.encrypt_bytes(b"test"))


def test_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    fernet, hmac = keys.generate_fernet_key(), keys.generate_hmac_key()
    monkeypatch.setenv(keys.FERNET_KEY_ENV, fernet.decode())
    monkeypatch.setenv(keys.HMAC_KEY_ENV, base64.b64encode(hmac).decode())
    sdk = SecureData.from_env()
    peer = SecureData(fernet, hmac)
    assert peer.decrypt_text(sdk.encrypt_text("data")) == "data"
    assert peer.verify_hmac_sha256_text("data", sdk.hmac_sha256_text("data"))


@pytest.mark.parametrize("name", [keys.FERNET_KEY_ENV, keys.HMAC_KEY_ENV])
@pytest.mark.parametrize("value", [None, "", "private-invalid-value"])
def test_bad_environment_no_generation(
    monkeypatch: pytest.MonkeyPatch, name: str, value: str | None,
) -> None:
    monkeypatch.setenv(
        keys.FERNET_KEY_ENV, keys.generate_fernet_key().decode()
    )
    monkeypatch.setenv(keys.HMAC_KEY_ENV,
                       base64.b64encode(keys.generate_hmac_key()).decode())
    if value is None:
        monkeypatch.delenv(name)
    else:
        monkeypatch.setenv(name, value)

    def forbidden() -> bytes:
        pytest.fail("Не должна вызываться генерация при загрузке окружения")

    monkeypatch.setattr(keys, "generate_fernet_key", forbidden)
    monkeypatch.setattr(keys, "generate_hmac_key", forbidden)
    expected = MissingKeyError if value is None else KeyValidationError
    with pytest.raises(expected):
        SecureData.from_env()


@pytest.mark.parametrize("fernet,hmac", [(None, b"x" * 32),
                                        (b"invalid", b"x" * 32),
                                        ("valid", None)])
def test_bad_explicit_keys(fernet: Any, hmac: Any) -> None:
    if fernet == "valid":
        fernet = keys.generate_fernet_key()
    with pytest.raises(KeyValidationError):
        SecureData(fernet, hmac)


def test_key_reuse_and_representations() -> None:
    fernet, hmac = keys.generate_fernet_key(), keys.generate_hmac_key()
    sdk = SecureData(fernet, hmac)
    assert repr(sdk) == str(sdk) == "SecureData()"
    with pytest.raises(KeyValidationError) as error:
        SecureData(fernet, base64.urlsafe_b64decode(fernet))
    for secret in [fernet.decode(), base64.b64encode(hmac).decode()]:
        assert secret not in repr(sdk)
        assert secret not in str(error.value)


@pytest.mark.parametrize("kind,value", [("bytes", b"\0\xffdata"),
                                       ("text", "Русский 🔐")])
def test_integrity_methods(kind: str, value: Any) -> None:
    sdk = SecureData.generate()
    for alg in ["sha256", "hmac_sha256"]:
        digest = getattr(sdk, alg + "_" + kind)(value)
        verify = getattr(sdk, "verify_" + alg + "_" + kind)
        assert verify(value, digest)
        changed = value + (b"!" if kind == "bytes" else "!")
        assert not verify(changed, digest)
    assert getattr(sdk, "sha256_" + kind)(value) == getattr(
        integrity, "sha256_" + kind,
    )(value)


def test_files(tmp_path: Path) -> None:
    sdk = SecureData.generate()
    source, token, output = (tmp_path / n for n in ("s", "t", "o"))
    data = b"\0\xff" * 100
    source.write_bytes(data)
    checksum, tag = sdk.sha256_file(source), sdk.hmac_sha256_file(source)
    assert sdk.verify_sha256_file(source, checksum)
    assert sdk.verify_hmac_sha256_file(source, tag)
    sdk.encrypt_file(source, token)
    sdk.decrypt_file(token, output)
    assert source.read_bytes() == output.read_bytes() == data
    with pytest.raises(FileOperationError):
        sdk.encrypt_file(source, token)
    source.write_bytes(data + b"!")
    assert not sdk.verify_sha256_file(source, checksum)
    assert not sdk.verify_hmac_sha256_file(source, tag)


def test_errors_and_damaged_data() -> None:
    sdk = SecureData.generate()
    token = sdk.encrypt_bytes(b"private-data")
    with pytest.raises(DecryptionError) as error:
        sdk.decrypt_bytes(token[:-8])
    assert "private-data" not in str(error.value)
    with pytest.raises(InputValidationError):
        sdk.verify_sha256_text("data", "private-invalid")
    with pytest.raises(InputValidationError):
        sdk.encrypt_bytes("private-data")
