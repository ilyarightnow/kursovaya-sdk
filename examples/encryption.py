"""Шифрование текста и файлов без вывода ключей и содержимого."""

from pathlib import Path
from tempfile import TemporaryDirectory

from securedata.encryption import (
    decrypt_file,
    decrypt_text,
    encrypt_file,
    encrypt_text,
)
from securedata.keys import generate_fernet_key


def main() -> None:
    """Выполнить круговой цикл на учебных данных во временном каталоге."""
    key = generate_fernet_key()
    text = "Учебный пример 🔐"
    token = encrypt_text(text, key)
    assert decrypt_text(token, key) == text
    with TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "source.txt"
        encrypted = root / "encrypted.fernet"
        restored = root / "restored.txt"
        source.write_text(text, encoding="utf-8")
        encrypt_file(source, encrypted, key)
        decrypt_file(encrypted, restored, key)
        assert source.read_bytes() == restored.read_bytes()
    print("Проверки пройдены. Ключи и содержимое не выводятся.")


if __name__ == "__main__":
    main()
