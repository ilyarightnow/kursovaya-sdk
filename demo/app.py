"""Русскоязычная демонстрация SDK. Запуск из корня: python demo/app.py."""

import os
import threading
import tkinter as tk
from collections.abc import Callable
from queue import Empty, Queue
from tkinter import filedialog, messagebox, ttk
from typing import Any

if __package__:
    from demo.logic import DemoSession, execute
else:
    from logic import DemoSession, execute


class DemoApp:
    """Пять вкладок демонстрации; обращения к Tk только из главного потока."""

    def __init__(self, root: tk.Tk) -> None:
        """Построить интерфейс без автоматического создания ключей."""
        self.root = root
        self.session = DemoSession()
        self.busy = False
        self.results: Queue[tuple[bool, Any]] = Queue()
        self.saved_states: list[tuple[Any, str]] = []
        self.hide_timer: str | None = None
        root.title("SecureData SDK — демонстрация")
        root.geometry("1000x700")
        root.minsize(900, 640)
        root.configure(background="#f4f7fb")
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.font_family = "Segoe UI" if os.name == "nt" else "DejaVu Sans"
        self._style()
        shell = ttk.Frame(root, padding=20)
        shell.pack(fill="both", expand=True)
        ttk.Label(shell, text="SecureData SDK", style="Title.TLabel").pack(
            anchor="w"
        )
        ttk.Label(
            shell,
            text="Конфиденциальность · целостность · подлинность",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 14))
        self.key_status = tk.StringVar(value="Ключи не заданы")
        ttk.Label(shell, textvariable=self.key_status).pack(anchor="w")
        self.book = ttk.Notebook(shell)
        self.book.pack(fill="both", expand=True, pady=(12, 8))
        self.pages: list[ttk.Frame] = []
        for title in [
            "Шифрование текста",
            "Защита файлов",
            "Контроль целостности",
            "Управление ключами",
            "О программе",
        ]:
            page = ttk.Frame(self.book, padding=16)
            self.book.add(page, text=title)
            self.pages.append(page)
        self._text_tab(self.pages[0])
        self._files_tab(self.pages[1])
        self._integrity_tab(self.pages[2])
        self._keys_tab(self.pages[3])
        self._about_tab(self.pages[4])
        self.status = tk.StringVar(
            value="Задайте ключи на вкладке управления ключами."
        )
        self.status_label = ttk.Label(
            shell, textvariable=self.status, wraplength=850
        )
        self.status_label.pack(anchor="w", fill="x")
        self.progress = ttk.Progressbar(shell, mode="indeterminate")
        self.progress.pack(fill="x", pady=(6, 0))
        # Сначала резервируем место для нижней строки состояния и индикатора.
        self.book.pack_forget()
        self.status_label.pack_forget()
        self.progress.pack_forget()
        self.progress.pack(side="bottom", fill="x", pady=(6, 0))
        self.status_label.pack(side="bottom", anchor="w", fill="x")
        self.book.pack(fill="both", expand=True, pady=(12, 8))
        self.book.bind(
            "<<NotebookTabChanged>>", lambda event: self.hide_keys()
        )
        root.report_callback_exception = self.callback_error

    def callback_error(self, *args: Any) -> None:
        """Скрыть детали неожиданной ошибки callback, не печатая traceback."""
        self._status(
            "Ошибка интерфейса. Проверьте ввод или перезапустите приложение.",
            True,
        )

    def _style(self) -> None:
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", font=(self.font_family, 10))
        style.configure("TFrame", background="#f4f7fb")
        style.configure("TLabel", background="#f4f7fb", foreground="#163253")
        style.configure("Title.TLabel", font=(self.font_family, 22, "bold"))
        style.configure("Muted.TLabel", foreground="#52657b")
        style.configure("TButton", padding=(12, 7))
        style.configure(
            "Accent.TButton", background="#193f70", foreground="white"
        )
        style.map("Accent.TButton", background=[("active", "#28588d")])
        style.configure("TNotebook.Tab", padding=(10, 8))
        style.configure("Good.TLabel", foreground="#166340")
        style.configure("Bad.TLabel", foreground="#a62632")

    def _note(self, page: ttk.Frame, text: str) -> None:
        ttk.Label(page, text=text, wraplength=800, justify="left").pack(
            anchor="w", pady=(0, 10)
        )

    def _text_box(self, page: ttk.Frame, label: str, height: int) -> tk.Text:
        ttk.Label(page, text=label).pack(anchor="w", pady=(4, 4))
        frame = ttk.Frame(page)
        frame.pack(fill="both", expand=True)
        box = tk.Text(
            frame,
            height=height,
            wrap="word",
            undo=False,
            font=(self.font_family, 11),
            relief="solid",
            borderwidth=1,
            padx=10,
            pady=8,
            background="white",
            foreground="#163253",
            exportselection=False,
        )
        scroll = ttk.Scrollbar(frame, command=box.yview)
        box.configure(yscrollcommand=scroll.set)
        box.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return box

    def _button(
        self,
        parent: ttk.Frame,
        title: str,
        command: Callable[[], None],
        accent: bool = False,
    ) -> None:
        ttk.Button(
            parent,
            text=title,
            command=command,
            style="Accent.TButton" if accent else "TButton",
        ).pack(side="left", padx=(0, 8), pady=8)

    @staticmethod
    def _value(box: tk.Text) -> str:
        return box.get("1.0", "end-1c")

    @staticmethod
    def _set(box: tk.Text, value: str) -> None:
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("1.0", value)
        box.configure(state="disabled")

    def _text_tab(self, page: ttk.Frame) -> None:
        self._note(
            page,
            "Введите текст для шифрования или токен Fernet для расшифрования.",
        )
        self.text_input = self._text_box(page, "Исходный текст или токен", 6)
        row = ttk.Frame(page)
        row.pack(fill="x")
        self._button(
            row, "Зашифровать", lambda: self.text_operation(False), True
        )
        self._button(row, "Расшифровать", lambda: self.text_operation(True))
        self._button(
            row, "Копировать результат", lambda: self.copy(self.text_output)
        )
        self._button(row, "Очистить", self.clear_text)
        self.text_output = self._text_box(page, "Результат", 6)
        self.text_output.configure(state="disabled")

    def clear_text(self) -> None:
        """Очистить текстовые поля без обещания стирания памяти."""
        self.text_input.delete("1.0", "end")
        self._set(self.text_output, "")
        self._status("Поля очищены.")

    def text_operation(self, decrypt: bool) -> None:
        """Снять ввод в главном потоке и передать его рабочему потоку."""
        value = self._value(self.text_input)
        self._set(self.text_output, "")
        self.run(
            lambda: self.session.text(value, decrypt),
            lambda result: self._set(self.text_output, result),
        )

    def _path_field(
        self,
        page: ttk.Frame,
        label: str,
        variable: tk.StringVar,
        save: bool = False,
    ) -> None:
        ttk.Label(page, text=label).pack(anchor="w", pady=(10, 4))
        row = ttk.Frame(page)
        row.pack(fill="x")
        ttk.Entry(row, textvariable=variable).pack(
            side="left", fill="x", expand=True, padx=(0, 8)
        )

        def browse() -> None:
            dialog = (
                filedialog.asksaveasfilename
                if save
                else filedialog.askopenfilename
            )
            options = {"confirmoverwrite": False} if save else {}
            value = dialog(parent=self.root, title=label, **options)
            if value:
                variable.set(value)

        self._button(row, "Выбрать…", browse)

    def _files_tab(self, page: ttk.Frame) -> None:
        self._note(
            page,
            "Открытые данные: до 10 МиБ. Токен: до 13 981 112 байт.\n"
            "Исходник сохраняется. Выходной файл должен быть "
            "новым; нужны NTFS/ext4 "
            "или другая файловая система с поддержкой жёстких ссылок.",
        )
        self.file_source = tk.StringVar()
        self.file_output = tk.StringVar()
        self._path_field(page, "Исходный файл", self.file_source)
        self._path_field(page, "Новый выходной файл", self.file_output, True)
        row = ttk.Frame(page)
        row.pack(fill="x", pady=12)
        self._button(
            row, "Зашифровать файл", lambda: self.file_operation(False), True
        )
        self._button(
            row, "Расшифровать файл", lambda: self.file_operation(True)
        )
        self.file_result = tk.StringVar(value="Файл ещё не обрабатывался.")
        ttk.Label(page, textvariable=self.file_result, wraplength=800).pack(
            anchor="w"
        )

    def file_operation(self, decrypt: bool) -> None:
        """Запустить файловую операцию с отдельным назначением."""
        source, output = self.file_source.get(), self.file_output.get()
        self.file_result.set("Обработка…")
        self.run(
            lambda: self.session.file(source, output, decrypt),
            self.file_result.set,
            lambda: self.file_result.set(
                "Операция не завершена. Проверьте сообщение ниже."
            ),
        )

    def _integrity_tab(self, page: ttk.Frame) -> None:
        # Самая плотная вкладка прокручивается при небольшом размере окна.
        viewport = tk.Canvas(page, background="#f4f7fb", highlightthickness=0)
        scroll = ttk.Scrollbar(page, command=viewport.yview)
        viewport.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        viewport.pack(fill="both", expand=True)
        content = ttk.Frame(viewport)
        window = viewport.create_window((0, 0), window=content, anchor="nw")
        content.bind(
            "<Configure>",
            lambda event: viewport.configure(
                scrollregion=viewport.bbox("all")
            ),
        )
        viewport.bind(
            "<Configure>",
            lambda event: viewport.itemconfigure(window, width=event.width),
        )
        page = content
        self._note(
            page,
            "SHA-256 требует доверенного эталона и сам по себе "
            "не подтверждает "
            "подлинность. HMAC-SHA256 использует общий секретный ключ; "
            "это не цифровая подпись и не шифрование.",
        )
        row = ttk.Frame(page)
        row.pack(fill="x")
        self.algorithm = tk.StringVar(value="SHA-256")
        self.kind = tk.StringVar(value="Текст")
        for variable, values in [
            (self.algorithm, ("SHA-256", "HMAC-SHA256")),
            (self.kind, ("Текст", "Файл")),
        ]:
            ttk.Combobox(
                row,
                textvariable=variable,
                values=values,
                state="readonly",
                width=20,
            ).pack(side="left", padx=(0, 12))
        self.integrity_input = self._text_box(
            page, "Текст (для режима «Текст»)", 2
        )
        self.integrity_file = tk.StringVar()
        self._path_field(page, "Файл (для режима «Файл»)", self.integrity_file)
        row = ttk.Frame(page)
        row.pack(fill="x")
        self._button(
            row, "Вычислить", lambda: self.integrity_operation(False), True
        )
        self._button(
            row, "Копировать HEX", lambda: self.copy(self.integrity_output)
        )
        self.integrity_output = self._text_box(page, "Результат HEX", 1)
        self.integrity_output.configure(state="disabled")
        ttk.Label(
            page, text="Доверенное контрольное значение (64 символа 0–9, a–f)"
        ).pack(anchor="w", pady=(8, 4))
        self.expected = tk.StringVar()
        ttk.Entry(page, textvariable=self.expected).pack(fill="x")
        row = ttk.Frame(page)
        row.pack(fill="x")
        self._button(
            row,
            "Проверить соответствие",
            lambda: self.integrity_operation(True),
        )
        self.check_result = ttk.Label(row, text="Проверка ещё не выполнена.")
        self.check_result.pack(side="left", padx=8)

    def integrity_operation(self, verify: bool) -> None:
        """Вычислить или сравнить, не выдавая несовпадение за успех."""
        algorithm, kind = self.algorithm.get(), self.kind.get()
        value = (
            self._value(self.integrity_input)
            if kind == "Текст"
            else self.integrity_file.get()
        )
        expected = self.expected.get() if verify else None
        self.check_result.configure(
            text="Проверка ещё не завершена.", style="TLabel"
        )
        self._set(self.integrity_output, "")

        def success(result: str | bool) -> None:
            if verify:
                self.check_result.configure(
                    text="✓ Совпадает" if result else "✗ Не совпадает",
                    style="Good.TLabel" if result else "Bad.TLabel",
                )
                self._status(
                    "Значения совпадают."
                    if result
                    else "Значения не совпадают.",
                    not bool(result),
                )
            else:
                self._set(self.integrity_output, str(result))

        self.run(
            lambda: self.session.integrity(algorithm, kind, value, expected),
            success,
            lambda: self.check_result.configure(
                text="Ошибка проверки.", style="Bad.TLabel"
            ),
        )

    def _keys_tab(self, page: ttk.Frame) -> None:
        self._note(
            page,
            "Ключи хранятся только в памяти этого сеанса. Утрата "
            "старого ключа "
            "Fernet лишает доступа к его данным. Закрытие "
            "приложения ключи не сохраняет.\n"
            "Ввод HMAC — стандартный Base64 от 32 байт; Base64 "
            "не является шифрованием.",
        )
        self.fernet_input = tk.StringVar()
        self.hmac_input = tk.StringVar()
        self.key_entries = []
        for label, variable in [
            ("Ключ Fernet (URL-safe Base64)", self.fernet_input),
            ("Ключ HMAC (стандартный Base64)", self.hmac_input),
        ]:
            ttk.Label(page, text=label).pack(anchor="w", pady=(12, 4))
            entry = ttk.Entry(
                page, textvariable=variable, show="•", exportselection=False
            )
            entry.pack(fill="x")
            self.key_entries.append(entry)
        row = ttk.Frame(page)
        row.pack(fill="x", pady=10)
        self._button(
            row, "Сгенерировать", lambda: self.change_keys("generate"), True
        )
        self._button(row, "Из окружения", lambda: self.change_keys("env"))
        self._button(
            row, "Применить введённые", lambda: self.change_keys("manual")
        )
        row = ttk.Frame(page)
        row.pack(fill="x")
        self._button(row, "Показать на 10 секунд", self.show_keys)
        self._button(row, "Скрыть", self.hide_keys)
        self._note(
            page,
            "Для повторного доступа управляйте ключами отдельно. "
            "Не используйте "
            "демонстрацию как хранилище секретов. Не публикуйте "
            "снимки вкладки ключей.",
        )

    def change_keys(self, mode: str) -> None:
        """Подтвердить замену; не терять активные ключи при ошибке ввода."""
        from securedata import SecureDataError

        if self.busy:
            return
        self.hide_keys()
        if self.session.sdk is not None and not messagebox.askyesno(
            "Смена ключей",
            "Старые данные могут стать недоступными без прежнего ключа. "
            "Прежние теги HMAC также требуют старого ключа. Продолжить?",
            parent=self.root,
        ):
            return
        try:
            if mode == "generate":
                self.session.generate()
            elif mode == "env":
                self.session.from_env()
            else:
                self.session.manual(
                    self.fernet_input.get(), self.hmac_input.get()
                )
        except SecureDataError as error:
            self._status(str(error) + " Активные ключи не изменены.", True)
            return
        self.fernet_input.set(self.session.fernet)
        self.hmac_input.set(self.session.hmac)
        self.key_status.set("Ключи готовы: Fernet и HMAC прошли проверку")
        self._status("Новые ключи применены. Значения скрыты.")

    def show_keys(self) -> None:
        """Явно раскрыть поля на короткое время без копирования в буфер."""
        if self.busy:
            return
        self.hide_keys()
        for entry in self.key_entries:
            entry.configure(show="")
        self.hide_timer = self.root.after(10_000, self.hide_keys)

    def hide_keys(self) -> None:
        """Вернуть маскирование полей, отменив прежний таймер."""
        if self.hide_timer is not None:
            self.root.after_cancel(self.hide_timer)
            self.hide_timer = None
        for entry in self.key_entries:
            entry.configure(show="•")

    def _about_tab(self, page: ttk.Frame) -> None:
        self._note(page, "SecureData SDK — учебная библиотека Python")
        self._note(
            page,
            "Тема: «Разработка SDK для обеспечения конфиденциальности "
            "и контроля целостности данных на языке Python».",
        )
        self._note(
            page,
            "SDK — основной продукт. Это приложение демонстрирует его "
            "публичный интерфейс: Fernet, SHA-256 и HMAC-SHA256.",
        )
        self._note(
            page,
            "Технологии: Python 3.12, cryptography, hashlib, hmac, "
            "secrets, pathlib, Tkinter/ttk; тесты pytest.",
        )
        self._note(
            page,
            "Ограничения: учебная реализация без сертификации и "
            "заявлений ГОСТ. "
            "Fernet раскрывает время токена; не гарантируются "
            "стирание памяти, "
            "безопасное удаление и очистка временных файлов при сбоях ОС. "
            "Меняющийся файл не проверяется как единый снимок.",
        )

    def copy(self, box: tk.Text) -> None:
        """Копировать результат только по явной команде пользователя."""
        value = self._value(box)
        if not value:
            self._status("Нет результата для копирования.", True)
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self._status(
            "Результат скопирован. Буфер обмена может быть "
            "доступен другим программам."
        )

    def _status(self, message: str, error: bool = False) -> None:
        self.status.set(message)
        self.status_label.configure(
            style="Bad.TLabel" if error else "Good.TLabel"
        )

    def _lock(self, widget: tk.Misc) -> None:
        for child in widget.winfo_children():
            if isinstance(
                child, (ttk.Button, ttk.Entry, ttk.Combobox, tk.Text)
            ):
                self.saved_states.append((child, str(child.cget("state"))))
                child.configure(state="disabled")
            self._lock(child)

    def run(
        self,
        operation: Callable[[], Any],
        success: Callable[[Any], None],
        failure: Callable[[], None] | None = None,
    ) -> None:
        """Разрешить одну операцию; рабочий поток не обращается к Tk."""
        if self.busy:
            return
        self.hide_keys()
        self.busy = True
        self._lock(self.book)
        self._status("Выполняется операция…")
        self.progress.start(12)
        threading.Thread(
            target=execute,
            args=(operation, self.results),
            daemon=True,
        ).start()

        def poll() -> None:
            try:
                ok, result = self.results.get_nowait()
            except Empty:
                self.root.after(80, poll)
                return
            self.progress.stop()
            for widget, state in self.saved_states:
                widget.configure(state=state)
            self.saved_states.clear()
            self.busy = False
            if ok:
                self._status("Операция выполнена.")
                success(result)
            else:
                self._status(result, True)
                if failure:
                    failure()

        self.root.after(80, poll)

    def close(self) -> None:
        """Не прерывать файловую запись закрытием окна во время обработки."""
        if self.busy:
            messagebox.showinfo(
                "Операция выполняется",
                "Дождитесь завершения операции.",
                parent=self.root,
            )
            return
        self.hide_keys()
        self.root.destroy()


def main() -> None:
    """Настроить Windows DPI до создания окна и запустить цикл Tk."""
    if os.name == "nt":
        import ctypes

        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except (AttributeError, OSError):
            pass
    try:
        root = tk.Tk()
    except tk.TclError:
        raise SystemExit(
            "Не удалось открыть окно Tkinter. Проверьте дисплей "
            "и python -m tkinter."
        ) from None
    DemoApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
