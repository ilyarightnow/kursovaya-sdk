"""Пример генерации и проверки без вывода или сохранения ключей."""

from securedata.keys import (
    generate_fernet_key,
    generate_hmac_key,
    validate_fernet_key,
    validate_hmac_key,
)


def main() -> None:
    """Создать отдельные ключи только в памяти и проверить их формат."""
    fernet_key = generate_fernet_key()
    hmac_key = generate_hmac_key()
    validate_fernet_key(fernet_key)
    validate_hmac_key(hmac_key)
    print("Независимые ключи созданы и проверены. Значения не выводятся.")


if __name__ == "__main__":
    main()
