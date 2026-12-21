"""Тесты демонстрационной логики без создания Tk и дисплея."""

import base64
import importlib.util
import sys
import tkinter
from pathlib import Path
from queue import Queue
from typing import Any

import pytest

from securedata import (
    DecryptionError,
    FileOperationError,
    InputValidationError,
    KeyValidationError,
    MissingKeyError,
)
from securedata.keys import generate_fernet_key, generate_hmac_key

# demo не входит в устанавливаемый SDK: загружаем его из репозитория,
# не меняя sys.path или PYTHONPATH для пакета securedata.
ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "demo_logic", ROOT / "demo/logic.py"
)
assert SPEC and SPEC.loader
logic = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(logic)


def test_no_gui_on_import(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: Any, **kwargs: Any) -> None:
        pytest.fail("Импорт не должен создавать Tk или запускать mainloop")

    monkeypatch.setattr(tkinter, "Tk", forbidden)
    monkeypatch.setitem(sys.modules, "logic", logic)
    spec = importlib.util.spec_from_file_location(
        "demo_app", ROOT / "demo/app.py"
    )
    assert spec and spec.loader
    spec.loader.exec_module(importlib.util.module_from_spec(spec))


def test_session_starts_without_keys() -> None:
    session = logic.DemoSession()
    assert session.sdk is None
    assert session.fernet == session.hmac == ""
    with pytest.raises(InputValidationError):
        session.text("data")


def test_generate_and_text() -> None:
    session = logic.DemoSession()
    session.generate()
    token = session.text("Привет 🔐")
    assert session.text(token, True) == "Привет 🔐"
    assert base64.urlsafe_b64decode(session.fernet) != base64.b64decode(
        session.hmac
    )
    assert repr(session) == "DemoSession()"
    with pytest.raises(DecryptionError):
        session.text(token[:-5], True)
    with pytest.raises(InputValidationError):
        session.text("не токен", True)


def test_manual_and_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    fernet = generate_fernet_key().decode()
    hmac = base64.b64encode(generate_hmac_key()).decode()
    session = logic.DemoSession()
    session.manual(fernet, hmac)
    token = session.text("data")
    monkeypatch.setenv("SECUREDATA_FERNET_KEY", fernet)
    monkeypatch.setenv("SECUREDATA_HMAC_KEY", hmac)
    other = logic.DemoSession()
    other.from_env()
    assert other.text(token, True) == "data"


@pytest.mark.parametrize("value", ["", "broken", "ключ", "A" * 42 + "B="])
def test_bad_manual_preserves_session(value: str) -> None:
    session = logic.DemoSession()
    session.generate()
    previous = session.sdk
    with pytest.raises((InputValidationError, KeyValidationError)) as error:
        session.manual(session.fernet, value)
    assert session.sdk is previous
    assert not value or value not in str(error.value)


def test_bad_fernet_and_reused_keys() -> None:
    session = logic.DemoSession()
    session.generate()
    previous = session.sdk
    with pytest.raises(KeyValidationError):
        session.manual("invalid", session.hmac)
    with pytest.raises(KeyValidationError):
        session.manual(
            session.fernet,
            base64.b64encode(
                base64.urlsafe_b64decode(session.fernet)
            ).decode(),
        )
    assert session.sdk is previous


def test_bad_environment_preserves_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = logic.DemoSession()
    session.generate()
    previous = session.sdk
    monkeypatch.delenv("SECUREDATA_FERNET_KEY", raising=False)
    with pytest.raises(MissingKeyError):
        session.from_env()
    monkeypatch.setenv("SECUREDATA_FERNET_KEY", session.fernet)
    monkeypatch.setenv("SECUREDATA_HMAC_KEY", "bad")
    with pytest.raises(KeyValidationError):
        session.from_env()
    assert session.sdk is previous


@pytest.mark.parametrize("algorithm", ["SHA-256", "HMAC-SHA256"])
@pytest.mark.parametrize("kind", ["Текст", "Файл"])
def test_integrity(tmp_path: Path, algorithm: str, kind: str) -> None:
    session = logic.DemoSession()
    session.generate()
    source = tmp_path / "source"
    source.write_text("Привет 🔐", encoding="utf-8")
    value = "Привет 🔐" if kind == "Текст" else str(source)
    digest = session.integrity(algorithm, kind, value)
    assert len(digest) == 64
    assert session.integrity(algorithm, kind, value, digest) is True
    assert session.integrity(algorithm, kind, value, "0" * 64) is False
    with pytest.raises(InputValidationError):
        session.integrity(algorithm, kind, value, "invalid")
    assert source.read_text(encoding="utf-8") == "Привет 🔐"


def test_invalid_choices() -> None:
    session = logic.DemoSession()
    with pytest.raises(InputValidationError):
        session.integrity("wrong", "Текст", "value")
    with pytest.raises(InputValidationError):
        session.integrity("SHA-256", "wrong", "value")


def test_files(tmp_path: Path) -> None:
    session = logic.DemoSession()
    session.generate()
    source, token, output = (tmp_path / n for n in ("s", "t", "o"))
    source.write_bytes(b"data")
    assert "сохранён" in session.file(str(source), str(token))
    session.file(str(token), str(output), True)
    assert source.read_bytes() == output.read_bytes() == b"data"
    with pytest.raises(FileOperationError):
        session.file(str(source), str(token))
    with pytest.raises(FileOperationError):
        session.file(str(tmp_path / "missing"), str(tmp_path / "new"))


def test_worker_success_false_and_errors() -> None:
    queue: Queue = Queue()
    logic.execute(lambda: "result", queue)
    assert queue.get_nowait() == (True, "result")
    logic.execute(lambda: False, queue)
    assert queue.get_nowait() == (True, False)

    def sdk_error() -> None:
        raise InputValidationError("Проверьте ввод.")

    logic.execute(sdk_error, queue)
    assert queue.get_nowait() == (False, "Проверьте ввод.")

    def unexpected() -> None:
        raise RuntimeError("private-key private-data")

    logic.execute(unexpected, queue)
    ok, message = queue.get_nowait()
    assert not ok
    assert "private" not in message
