# SecureData SDK

Учебный проект по теме «Разработка SDK для обеспечения конфиденциальности и контроля
целостности данных на языке Python», специальность «Информационная безопасность».
Цель — простой устанавливаемый пакет с единым интерфейсом для Python-приложений.

**Текущий статус:** реализованы генерация, проверка и загрузка ключей в
`securedata.keys`, Fernet для байтов, UTF-8 текста и файлов до 10 МиБ в
`securedata.encryption`, SHA-256 и HMAC-SHA256 в `securedata.integrity`,
единый фасад `SecureData`, исключения и тесты.
Демонстрация Tkinter реализована в demo; эксперименты ещё не реализованы.

Доступны независимые ключи Fernet и HMAC, загрузка из окружения и шифрование Fernet.
Доступны SHA-256 и HMAC-SHA256. Доступна демонстрация Tkinter через публичный API.

## Быстрый старт

После установки пакета выбранным интерпретатором:

```python
from securedata import SecureData

sdk = SecureData.generate()  # Временные ключи только для этого экземпляра
token = sdk.encrypt_text("Учебные данные")
assert sdk.decrypt_text(token) == "Учебные данные"
tag = sdk.hmac_sha256_text("Учебные данные")
assert sdk.verify_hmac_sha256_text("Учебные данные", tag)
```

Для долговременных данных используйте `SecureData(fernet_key, hmac_key)`
с отдельно сохранёнными приложением ключами или `SecureData.from_env()`.
При ошибках окружения новые ключи не создаются. Новый вызов `generate()` создаёт
другие ключи и не восстановит доступ к старым данным. SDK ключи не сохраняет.

[Публичный API и жизненный цикл](docs/api.md). Полный пример без вывода секретов:
`python examples/public_api.py`. Модульные функции по прежним путям сохранены.

## Установка для разработки

Основная версия — Python 3.12. Команды выполнять из корня репозитория.

Windows (PowerShell, без необходимости активировать окружение):

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m pytest
```

Linux / Codex Cloud:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
.venv/bin/python -m pytest
```

В PyCharm открыть корень проекта и выбрать существующий интерпретатор
`.venv\Scripts\python.exe`. Установка editable делает пакет доступным без
ручной настройки PYTHONPATH или добавления src в код тестов.

Для обычной установки: `python -m pip install .`.
Для будущих экспериментов: `python -m pip install -e ".[dev,experiments]"`.
Обязательная внешняя зависимость — cryptography; dev содержит pytest, pytest-cov
и build, experiments — Matplotlib. Остальные планируемые модули — стандартная
библиотека. Все выбранные инструменты доступны бесплатно.

## Проверки и сборка

В активированном окружении или с полным путём к его python:

```sh
python -c "import securedata; print(securedata.__name__)"
python -m pytest --cov=securedata --cov-report=term-missing
python -m build
```

GitHub Actions настроен на Python 3.12 в Ubuntu и Windows: установка, тест и сборка.
Локальный запуск не подтверждает успешность удалённого CI. Тесты проверяют импорт, форматы и загрузку ключей, ошибки и совместимость ключа
с библиотекой Fernet, текстовые и файловые операции, запрет перезаписи, лимиты
и очистку после ошибок. Они не исследуют стойкость алгоритмов.

## Структура и документация

- `src/securedata/` — устанавливаемый пакет; `tests/` — тесты.
- `examples/`, `demo/`, `benchmarks/` — места будущих примеров, GUI и экспериментов.
- [Требования](docs/requirements.md).
- [Архитектура и Mermaid-диаграмма](docs/architecture.md).
- [План разработки](docs/development-plan.md).
- [Модель угроз и ограничения](SECURITY.md).
- [Инструкции для дальнейшей разработки](AGENTS.md).

Не храните ключи в репозитории. SHA-256 требует доверенной исходной суммы;
для проверки подлинности планируется HMAC. Проект не сертифицирован и не заявляет
соответствие ГОСТ. Лицензия на распространение собственного кода пока не выбрана.

## Управление ключами

```python
from securedata.keys import generate_fernet_key, generate_hmac_key
from securedata.keys import load_fernet_key_from_env, load_hmac_key_from_env

# Явная генерация отдельных новых ключей только в памяти:
fernet_key = generate_fernet_key()
hmac_key = generate_hmac_key()
# Загрузка ранее сохранённых ключей — отдельная операция:
# fernet_key = load_fernet_key_from_env()
# hmac_key = load_hmac_key_from_env()
```

`validate_fernet_key(key)` и `validate_hmac_key(key)` возвращают `None` при
успешной проверке, иначе вызывают `KeyValidationError`. Контракты и форматы
описаны в [документации ключей](docs/keys.md).

`SECUREDATA_FERNET_KEY` содержит ASCII URL-safe Base64 Fernet (44 символа).
`SECUREDATA_HMAC_KEY` содержит обычный Base64 от 32 байт HMAC; для представления
используйте `base64.b64encode(hmac_key).decode("ascii")` в памяти, не в логах.
При загрузке отсутствующая переменная вызывает `MissingKeyError`, пустая или
некорректная — `KeyValidationError`. Ошибки наследуются от `SecureDataError`.
Значения не исправляются и ключи автоматически не генерируются.

Base64 — обратимое кодирование, доступное любому, а не шифрование. Окружение
не заменяет защищённое хранилище: ключи доступны процессу, отладчику и могут
наследоваться дочерними процессами. Не включайте их в команды, историю терминала,
скриншоты или общие настройки PyCharm. Подробнее — [SECURITY.md](SECURITY.md).

Безопасный пример без вывода секретов: `python examples/key_management.py`.
Проверка покрытия: `python -m pytest --cov=securedata --cov-branch --cov-report=term-missing`.

## Шифрование Fernet

```python
from securedata.encryption import encrypt_text, decrypt_text
from securedata.keys import generate_fernet_key

key = generate_fernet_key()  # Отдельный новый ключ, остаётся в памяти
token = encrypt_text("Учебные данные", key)  # bytes
restored = decrypt_text(token, key)  # str
assert restored == "Учебные данные"
```

Для существующих данных загрузите прежний ключ из окружения вместо генерации нового.
Бинарный интерфейс: `encrypt_bytes(data, key)` и `decrypt_bytes(token, key)`.
Файловый интерфейс: `encrypt_file(source, destination, key)` и
`decrypt_file(source, destination, key)`; результат — новый файл, возврат `None`.
Исходник и существующее назначение не перезаписываются.

Открытый файл — максимум 10 МиБ; лимит токена учитывает увеличение Fernet.
Нужны обычные файлы в доверенных каталогах и поддержка жёстких ссылок файловой
системой назначения (обычно NTFS/ext4). При её отсутствии возвращается ошибка,
не включается небезопасный способ перезаписи. Обработка целиком в памяти;
Fernet раскрывает время создания токена.

[Контракты, ошибки, лимиты и очистка](docs/encryption.md).
Пример без вывода ключей или данных: `python examples/encryption.py`.

## Целостность и подлинность

`securedata.integrity` предоставляет `sha256_bytes/text/file`,
`hmac_sha256_bytes/text/file` и соответствующие `verify_...`. Все значения —
64 символа lowercase hex. Проверка возвращает bool, неверный ввод — ошибку SDK.
Порядок аргументов: данные (или путь), expected для проверки, key для HMAC.
Файлы читаются блоками по 64 КиБ, без ограничения Fernet в 10 МиБ и без записи.

SHA-256 требует доверенного эталона и не аутентифицирует данные. HMAC использует
отдельный секретный ключ, не является цифровой подписью и не шифрует данные.
Файл должен оставаться неизменным во время чтения и дальнейшего использования.

[Контракты и источники векторов](docs/integrity.md).
Пример: `python examples/integrity.py`.

## Демонстрационное приложение

После установки SDK в окружение, из корня репозитория:

```sh
python demo/app.py
```

Windows / PyCharm с существующим окружением:

```powershell
.\.venv\Scripts\python.exe demo/app.py
```

Пять вкладок: шифрование текста, защита файлов, контроль целостности, управление
ключами и информация о проекте. Сначала явно задайте ключи; приложение ничего
не генерирует и не сохраняет автоматически. Файловые операции выполняются
в фоне с блокировкой конфликтующих действий. Закрытие во время операции
откладывается до её завершения. SDK остаётся основным продуктом.

Нужны Tkinter, графический дисплей и установленный SDK. В Linux системный пакет
Tkinter может устанавливаться отдельно; это не зависимость SDK из PyPI.
Windows DPI учитывается до создания окна; фактическое масштабирование нужно
проверить локально. Подробности, сценарий защиты и ручной чек-лист:
[docs/demo-guide.md](docs/demo-guide.md).
