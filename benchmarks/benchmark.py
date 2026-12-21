"""Измерения полных файловых операций публичного API SecureData SDK."""

import argparse
import csv
import json
import os
import platform
import secrets
import statistics
import sys
import tempfile
import time
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

from securedata import SecureData

MIB = 1024 * 1024
WARMUPS = 3
REPEATS = 30
SIZES = (
    ("1 КиБ", 1024),
    ("10 КиБ", 10 * 1024),
    ("100 КиБ", 100 * 1024),
    ("1 МиБ", MIB),
    ("5 МиБ", 5 * MIB),
    ("10 МиБ", 10 * MIB),
)
OPERATIONS = (
    "encrypt_file",
    "decrypt_file",
    "sha256_file",
    "hmac_sha256_file",
)
RAW_FIELDS = (
    "operation",
    "size_label",
    "plaintext_size_bytes",
    "input_size_bytes",
    "repeat",
    "elapsed_ns",
    "elapsed_ms",
)
SUMMARY_FIELDS = (
    "operation",
    "size_label",
    "plaintext_size_bytes",
    "input_size_bytes",
    "samples",
    "mean_ms",
    "median_ms",
    "min_ms",
    "max_ms",
    "stdev_ms",
    "p95_ms",
    "throughput_mib_s",
)


def utc_now() -> str:
    """Вернуть время UTC для описания запуска, не для измерения операций."""
    return datetime.now(UTC).isoformat()


def package_version(name: str) -> str | None:
    """Получить версию установленного пакета, если доступны метаданные."""
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def cpu_description() -> str:
    """Получить описание CPU без внешних программ и дампа окружения."""
    description = platform.processor() or os.environ.get(
        "PROCESSOR_IDENTIFIER", ""
    )
    if not description and sys.platform.startswith("linux"):
        try:
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.lower().startswith("model name"):
                    return line.split(":", 1)[1].strip()
        except OSError:
            pass
    return description or "unavailable"


def environment(temp_parent: Path | None) -> dict[str, Any]:
    """Описать среду и фиксированную методику, не сохраняя секреты."""
    clock = time.get_clock_info("perf_counter")
    return {
        "schema_version": 1,
        "status": "running",
        "started_at_utc": utc_now(),
        "os": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
        },
        "processor": cpu_description(),
        "logical_cpu_count": os.cpu_count(),
        "python_version": platform.python_version(),
        "python_implementation": platform.python_implementation(),
        "cryptography_version": package_version("cryptography"),
        "sdk_version": package_version("securedata-sdk"),
        "temporary_parent": str(temp_parent or Path(tempfile.gettempdir())),
        "warmup_runs_per_case": WARMUPS,
        "measured_runs_per_case": REPEATS,
        "sizes": [{"label": label, "bytes": size} for label, size in SIZES],
        "operations": list(OPERATIONS),
        "operation_order": "ascending sizes, then listed operation blocks",
        "timer": "time.perf_counter_ns",
        "clock_resolution_seconds": clock.resolution,
        "clock_monotonic": clock.monotonic,
        "stdev_definition": "sample standard deviation (n-1)",
        "p95_definition": "linear interpolation at (n-1)*0.95 (inclusive)",
        "throughput_definition": "plaintext MiB / median seconds",
        "scope": "full SDK file call; external setup/checks/cleanup excluded",
        "cache_policy": "warmup and repeated input; OS caches not cleared",
        "completed_cases": 0,
    }


def write_environment(output: Path, info: dict[str, Any]) -> None:
    """Сохранить среду и статус запуска в его новый каталог."""
    (output / "environment.json").write_text(
        json.dumps(info, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def summarize(
    operation: str,
    label: str,
    size: int,
    input_size: int,
    elapsed_ns: list[int],
) -> dict[str, str | int | float]:
    """Вычислить статистики без округления исходных измерений."""
    milliseconds = [value / 1_000_000 for value in elapsed_ns]
    median = statistics.median(milliseconds)
    return {
        "operation": operation,
        "size_label": label,
        "plaintext_size_bytes": size,
        "input_size_bytes": input_size,
        "samples": len(elapsed_ns),
        "mean_ms": statistics.mean(milliseconds),
        "median_ms": median,
        "min_ms": min(milliseconds),
        "max_ms": max(milliseconds),
        "stdev_ms": statistics.stdev(milliseconds),
        "p95_ms": statistics.quantiles(
            milliseconds, n=100, method="inclusive"
        )[94],
        "throughput_mib_s": (size / MIB) / (median / 1000),
    }


def measure_case(
    sdk: SecureData,
    operation: str,
    label: str,
    data: bytes,
    source: Path,
    prepared_token: Path,
    directory: Path,
    writer: csv.DictWriter,
) -> dict[str, str | int | float]:
    """Измерить один размер/метод; подготовка и проверки вне интервала."""
    method = getattr(sdk, operation)
    input_path = prepared_token if operation == "decrypt_file" else source
    input_size = input_path.stat().st_size
    writes_file = operation in ("encrypt_file", "decrypt_file")
    # Path-объекты и аргументы готовятся до начала прогревов и измерений.
    destinations = [
        directory / f"{operation}-{index}.bin"
        for index in range(WARMUPS + REPEATS)
    ]
    arguments = [
        (input_path, destination) if writes_file else (input_path,)
        for destination in destinations
    ]
    expected = None
    if operation == "sha256_file":
        expected = sdk.sha256_bytes(data)
    elif operation == "hmac_sha256_file":
        expected = sdk.hmac_sha256_bytes(data)

    samples = []
    for index, args in enumerate(arguments):
        started = time.perf_counter_ns()
        result = method(*args)
        finished = time.perf_counter_ns()
        elapsed = finished - started
        if elapsed <= 0:
            raise RuntimeError("Таймер не вернул положительную длительность.")

        # Проверяем также прогревы. Эти чтения/расшифрование не измеряются.
        destination = destinations[index]
        if operation == "encrypt_file":
            if sdk.decrypt_bytes(destination.read_bytes()) != data:
                raise RuntimeError("Ошибка проверки зашифрованного файла.")
        elif operation == "decrypt_file":
            if destination.read_bytes() != data:
                raise RuntimeError(
                    "Расшифрованный файл отличается от источника."
                )
        elif result != expected:
            raise RuntimeError("Контрольное значение не прошло проверку.")
        if writes_file:
            destination.unlink()

        if index < WARMUPS:
            continue
        repeat = index - WARMUPS + 1
        samples.append(elapsed)
        writer.writerow(
            {
                "operation": operation,
                "size_label": label,
                "plaintext_size_bytes": len(data),
                "input_size_bytes": input_size,
                "repeat": repeat,
                "elapsed_ns": elapsed,
                "elapsed_ms": elapsed / 1_000_000,
            }
        )
        if repeat % 10 == 0:
            print(f"    измерения: {repeat}/{REPEATS}", flush=True)

    if source.read_bytes() != data:
        raise RuntimeError("Исходный файл изменился во время эксперимента.")
    return summarize(operation, label, len(data), input_size, samples)


def run_experiment(output: Path, temp_parent: Path | None = None) -> None:
    """Выполнить 24 серии и записать отчёты без замены прежнего запуска."""
    if temp_parent is not None and not temp_parent.is_dir():
        raise ValueError("Родительский временный каталог должен существовать.")
    output.mkdir(parents=True, exist_ok=False)
    info = environment(temp_parent)
    write_environment(output, info)
    summaries = []
    try:
        sdk = SecureData.generate()  # Генерация ключей вне всех интервалов.
        with (
            tempfile.TemporaryDirectory(
                prefix="securedata-benchmark-", dir=temp_parent
            ) as temporary,
            (output / "results_raw.csv").open(
                "w", newline="", encoding="utf-8-sig"
            ) as raw_file,
        ):
            writer = csv.DictWriter(raw_file, fieldnames=RAW_FIELDS)
            writer.writeheader()
            for label, size in SIZES:
                directory = Path(temporary) / str(size)
                directory.mkdir()
                data = secrets.token_bytes(size)
                source = directory / "source.bin"
                source.write_bytes(data)
                prepared_token = directory / "prepared.fernet"
                sdk.encrypt_file(source, prepared_token)
                for operation in OPERATIONS:
                    case = len(summaries) + 1
                    print(
                        f"[{case}/{len(SIZES) * len(OPERATIONS)}] "
                        f"{label}, {operation}: {WARMUPS} прогрева, "
                        f"{REPEATS} измерений",
                        flush=True,
                    )
                    summary = measure_case(
                        sdk,
                        operation,
                        label,
                        data,
                        source,
                        prepared_token,
                        directory,
                        writer,
                    )
                    summaries.append(summary)
                    raw_file.flush()
                    info["completed_cases"] = len(summaries)
                    print(
                        f"    медиана: {summary['median_ms']:.6f} мс",
                        flush=True,
                    )
                # Удаляем фикстуры; при ошибке поможет контекстный менеджер.
                prepared_token.unlink()
                source.unlink()
                directory.rmdir()

        with (output / "results_summary.csv").open(
            "w", newline="", encoding="utf-8-sig"
        ) as summary_file:
            writer = csv.DictWriter(summary_file, fieldnames=SUMMARY_FIELDS)
            writer.writeheader()
            writer.writerows(summaries)
    except BaseException as error:
        # В том числе помечаем прерванный Ctrl+C запуск как незавершённый.
        info["status"] = (
            "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
        )
        info["error_type"] = type(error).__name__
        info["finished_at_utc"] = utc_now()
        write_environment(output, info)
        raise
    info["status"] = "completed"
    info["finished_at_utc"] = utc_now()
    write_environment(output, info)


def main() -> int:
    """Разобрать параметры и запустить эксперимент без вывода секретов."""
    stamp = datetime.now(UTC).strftime("run-%Y%m%dT%H%M%S%fZ")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "results" / stamp,
        help="Новый каталог результатов; существующий путь запрещён.",
    )
    parser.add_argument(
        "--temp-dir",
        type=Path,
        default=None,
        help="Существующий каталог для временных файлов (NTFS/ext4).",
    )
    args = parser.parse_args()
    try:
        run_experiment(args.output_dir, args.temp_dir)
    except KeyboardInterrupt:
        print(
            "Эксперимент прерван. Частичные CSV не являются итогом.",
            file=sys.stderr,
        )
        return 130
    except Exception as error:  # noqa: BLE001 — граница консольного инструмента
        print(
            f"Эксперимент не завершён ({type(error).__name__}). "
            "Проверьте установку SDK, новый каталог результатов, "
            "свободное место и поддержку жёстких ссылок. "
            "Частичные CSV не являются итогом.",
            file=sys.stderr,
        )
        return 1
    print(f"Готово: {args.output_dir.resolve()}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
