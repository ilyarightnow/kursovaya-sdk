# Публичный API SecureData

Импорт: `from securedata import SecureData`. Фасад не заменяет модульные функции:
старые импорты securedata.keys/encryption/integrity сохраняются. Новых зависимостей нет.

## Создание

- `SecureData(fernet_key: str | bytes, hmac_key: bytes)` — явные ключи. Fernet
  в URL-safe Base64, HMAC — ровно 32 байта. Оба валидируются существующим SDK.
- `SecureData.generate()` — независимая генерация двух временных ключей.
- `SecureData.from_env()` — SECUREDATA_FERNET_KEY и SECUREDATA_HMAC_KEY,
  по прежним правилам keys.py. Отсутствие или ошибка не включает генерацию.

Конструктор дополнительно отвергает равенство HMAC-ключа декодированному ключу
Fernet. Проверка не доказывает независимость происхождения разных ключей.
Не передавайте ключи Fernet в HMAC и не выводите ключи в отчёты или журналы.

## Методы

Методы экземпляра используют его ключи; параметр ключа не передаётся.

| Сигнатура (self опущен) | Назначение |
| --- | --- |
| `decrypt_bytes(token: bytes) -> bytes` | Расшифровать bytes средствами encryption. |
| `decrypt_file(source: str &#124; pathlib.Path, destination: str &#124; pathlib.Path) -> None` | Расшифровать file средствами encryption. |
| `decrypt_text(token: bytes) -> str` | Расшифровать text средствами encryption. |
| `encrypt_bytes(data: bytes) -> bytes` | Зашифровать bytes средствами encryption. |
| `encrypt_file(source: str &#124; pathlib.Path, destination: str &#124; pathlib.Path) -> None` | Зашифровать file средствами encryption. |
| `encrypt_text(text: str) -> bytes` | Зашифровать text средствами encryption. |
| `hmac_sha256_bytes(data: bytes) -> str` | Вычислить HMAC_SHA256 для bytes средствами integrity. |
| `hmac_sha256_file(source: str &#124; pathlib.Path) -> str` | Вычислить HMAC_SHA256 для file средствами integrity. |
| `hmac_sha256_text(text: str) -> str` | Вычислить HMAC_SHA256 для text средствами integrity. |
| `sha256_bytes(data: bytes) -> str` | Вычислить SHA256 для bytes средствами integrity. |
| `sha256_file(source: str &#124; pathlib.Path) -> str` | Вычислить SHA256 для file средствами integrity. |
| `sha256_text(text: str) -> str` | Вычислить SHA256 для text средствами integrity. |
| `verify_hmac_sha256_bytes(data: bytes, expected: str) -> bool` | Проверить HMAC_SHA256 для bytes средствами integrity. |
| `verify_hmac_sha256_file(source: str &#124; pathlib.Path, expected: str) -> bool` | Проверить HMAC_SHA256 для file средствами integrity. |
| `verify_hmac_sha256_text(text: str, expected: str) -> bool` | Проверить HMAC_SHA256 для text средствами integrity. |
| `verify_sha256_bytes(data: bytes, expected: str) -> bool` | Проверить SHA256 для bytes средствами integrity. |
| `verify_sha256_file(source: str &#124; pathlib.Path, expected: str) -> bool` | Проверить SHA256 для file средствами integrity. |
| `verify_sha256_text(text: str, expected: str) -> bool` | Проверить SHA256 для text средствами integrity. |

`data` — bytes, `text` — str, кодируется UTF-8 без нормализации, `token` — bytes.
`source` и `destination` — str или pathlib.Path. `expected` — доверенное значение
SHA-256 или тег HMAC в виде ровно 64 lowercase hex-символов.

Шифрование текста/байтов возвращает bytes-токен; расшифрование текста — str,
байтов — bytes. Файловые операции шифрования возвращают None и создают новый файл.
Вычисление SHA-256/HMAC возвращает str, проверки — bool (False при несовпадении).
Некорректный формат или тип вызывает исключение, а не False.

## Исключения и экспорты

Явный __all__ корня пакета: SecureData, SecureDataError, KeyValidationError,
MissingKeyError, InputValidationError, EncryptionError, DecryptionError,
FileOperationError и FileSizeError. Это те же классы из exceptions.py.

- Создание: KeyValidationError при неверных/совпадающих ключах; from_env также
  MissingKeyError при отсутствующей переменной.
- Методы данных: InputValidationError при неверном типе/UTF-8/эталоне.
- encrypt_*: EncryptionError при библиотечной ошибке шифрования.
- decrypt_*: DecryptionError при неверном ключе, токене или UTF-8 результата.
- Файловые методы: FileOperationError при ошибке ввода/вывода.
- Шифрование файлов: FileSizeError (подкласс FileOperationError) при превышении
  лимита; существующий выход запрещён и вызывает FileOperationError.

Фасад сохраняет исключения модулей, не перехватывая и не подменяя их.
Известное неустранённое отклонение: NUL в объекте Path может привести к обычному
ValueError. Это следует учитывать при обработке недоверенных путей;
см. [ограничения проекта](../README.md#ограничения).
Подробности: [шифрование](encryption.md), [целостность](integrity.md), [ключи](keys.md).

## Жизненный цикл и ограничения

Ключи хранятся в экземпляре только в памяти; автоматического сохранения и экспорта
нет. generate() подходит для временной работы. Новый экземпляр со случайными
ключами не расшифрует старые данные. Для длительного хранения заранее организуйте
защищённое хранение ключей приложением и используйте конструктор или from_env().
Утрата Fernet-ключа делает расшифрование невозможным; утрата HMAC-ключа исключает
проверку и создание тегов с ним. Гарантированное стирание памяти не обещается.

Два экземпляра совместимы для шифрования при одинаковом Fernet-ключе, для HMAC —
при одинаковом HMAC-ключе. SHA-256 ключей не использует и требует доверенного эталона.
repr/str возвращают SecureData() без ключей. Python не изолирует секреты от
интроспекции и отладчика; не сериализуйте экземпляры с секретами.

Все файловые ограничения сохранены: Fernet — 10 МиБ открытых данных,
13 981 112 байт токена, чтение целиком; публикация через hardlink без перезаписи,
доверенные каталоги и ограничения очистки при сбоях ОС. SHA-256/HMAC — чтение
блоками 64 КиБ без ограничения размера, без блокировки меняющегося файла.
Fernet раскрывает время создания токена; безопасное удаление не реализовано.

## Facade для курсовой

Фасад — одна панель управления существующими модулями. Он запоминает ключи и
направляет вызов нужной функции; шифрование, проверки и работа с файлами остаются
в ранее проверенных модулях. Пользователь получает короткий интерфейс, а SDK
не дублирует криптографическую логику. Пример: examples/public_api.py.
