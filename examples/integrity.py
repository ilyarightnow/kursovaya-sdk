"""Контроль данных без вывода секретов и содержимого."""

from securedata.integrity import (
    hmac_sha256_text,
    sha256_text,
    verify_hmac_sha256_text,
    verify_sha256_text,
)
from securedata.keys import generate_hmac_key


def main() -> None:
    """Проверить синтетический текст с отдельным ключом HMAC."""
    text = "Учебные данные 🔐"
    key = generate_hmac_key()
    checksum = sha256_text(text)
    tag = hmac_sha256_text(text, key)
    assert verify_sha256_text(text, checksum)
    assert verify_hmac_sha256_text(text, tag, key)
    assert not verify_hmac_sha256_text(text + "!", tag, key)
    print("Проверки целостности выполнены; секретные значения не выводятся.")


if __name__ == "__main__":
    main()
