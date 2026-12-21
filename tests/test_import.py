"""Проверка доступности установленного пакета."""

import importlib


def test_package_can_be_imported() -> None:
    """Пакет импортируется под публичным именем securedata."""
    package = importlib.import_module("securedata")
    assert package.__name__ == "securedata"
