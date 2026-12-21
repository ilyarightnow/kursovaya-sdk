"""Комплексный пример фасада на демонстрационных данных без вывода секретов."""

from pathlib import Path
from tempfile import TemporaryDirectory

from securedata import SecureData
from securedata.keys import generate_fernet_key, generate_hmac_key


def main() -> None:
    """Использовать общие ключи двух экземпляров только в памяти."""
    fernet_key = generate_fernet_key()
    hmac_key = generate_hmac_key()
    sdk = SecureData(fernet_key, hmac_key)
    peer = SecureData(fernet_key, hmac_key)
    text, data = "Учебные данные 🔐", b"\0\xff demo"
    assert peer.decrypt_text(sdk.encrypt_text(text)) == text
    assert peer.decrypt_bytes(sdk.encrypt_bytes(data)) == data
    assert sdk.verify_sha256_text(text, sdk.sha256_text(text))
    assert sdk.verify_sha256_bytes(data, sdk.sha256_bytes(data))
    assert peer.verify_hmac_sha256_text(text, sdk.hmac_sha256_text(text))
    assert peer.verify_hmac_sha256_bytes(data, sdk.hmac_sha256_bytes(data))
    tag = sdk.hmac_sha256_text(text)
    assert not sdk.verify_hmac_sha256_text(text + "!", tag)
    with TemporaryDirectory() as directory:
        root = Path(directory)
        source, token, output = (root / n for n in ("s", "t", "o"))
        source.write_bytes(data)
        sdk.encrypt_file(source, token)
        peer.decrypt_file(token, output)
        assert output.read_bytes() == data
        assert sdk.verify_sha256_file(output, sdk.sha256_file(source))
        tag = sdk.hmac_sha256_file(source)
        assert peer.verify_hmac_sha256_file(output, tag)
    print("Публичный API проверен. Ключи и содержимое не выводятся.")


if __name__ == "__main__":
    main()
