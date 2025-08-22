import os
import re
import ast
import json
import queue
import threading
import tkinter as tk
from dataclasses import dataclass
from typing import List, Dict, Any, Optional, Tuple
from pygments import lex
from pygments.lexers import PythonLexer
from tkinter import ttk, filedialog, messagebox
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import CountVectorizer
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)

"""
Дата классы и базовые правила
"""


@dataclass
class Finding:
    idx: int  # Индекс записи в файле, где найдена уязвимость
    rec_id: str  # ID записи (из исходного JSON)
    rule_id: str  # Идентификатор правила
    severity: str
    line: int = 0
    column: int = 0
    message: Optional[str] = None  # Описание проблемы
    snippet: Optional[str] = None  # Сниппет кода с уязвимостью


"""
Абстрактный базовый класс для всех правил анализа.
Определяет интерфейс, который должны реализовывать все конкретные правила.
"""


class Rule:
    id = "base"  # Идентификатор правила
    description = ""  # Описание правила
    severity = "LOW"  # Уровень серьезности уязвимости по умолчанию

    def scan(self, code: str, idx: int, rec_id: str):
        """
        Абстрактный метод сканирования. Должен быть реализован в дочерних классах.

        Аргументы:
             code: Исходный код для анализа
             idx: Индекс записи в датасете
             rec_id: ID записи

        Возвращает:
             List[Finding]: Список найденных уязвимостей
        """
        raise NotImplementedError


class DangerousExecRule(Rule):
    # Ищет eval(), exec(), pickle.load(), yaml.load() без SafeLoader
    id = "PY001"
    description = "Опасные вызовы eval/exec/pickle/yaml.load"
    severity = "HIGH"

    def scan(self, code: str, idx: int, rec_id: str) -> List[Finding]:
        out: List[Finding] = []
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return out

        rid, sev = self.id, self.severity

        class V(ast.NodeVisitor):
            """
            Внутренний класс-посетитель AST узлов.
            Наследуется от ast.NodeVisitor для обхода дерева.
            """

            def visit_Call(self, node: ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id in {"eval", "exec"}:
                    out.append(
                        Finding(
                            idx,
                            rec_id,
                            rid,
                            sev,
                            node.lineno,
                            node.col_offset,
                            f"Вызов {node.func.id}()",
                            code.splitlines()[node.lineno - 1].strip(),
                        )
                    )

                if isinstance(node.func, ast.Attribute):
                    root = None
                    if isinstance(node.func.value, ast.Name):
                        root = node.func.value.id
                    elif isinstance(node.func.value, ast.Attribute):
                        root = node.func.value.attr

                    if node.func.attr in {"load", "loads"} and root == "pickle":
                        out.append(
                            Finding(
                                idx,
                                rec_id,
                                rid,
                                sev,
                                node.lineno,
                                node.col_offset,
                                "Опасный десериализатор pickle.load/loads",
                                code.splitlines()[node.lineno - 1].strip(),
                            )
                        )

                    if node.func.attr == "load" and root == "yaml":
                        uses_safe = any(
                            (kw.arg == "Loader")
                            and (
                                (
                                    isinstance(kw.value, ast.Attribute)
                                    and kw.value.attr == "SafeLoader"
                                )
                                or (
                                    isinstance(kw.value, ast.Name)
                                    and kw.value.id == "SafeLoader"
                                )
                            )
                            for kw in node.keywords
                        )
                        if not uses_safe:
                            out.append(
                                Finding(
                                    idx,
                                    rec_id,
                                    rid,
                                    sev,
                                    node.lineno,
                                    node.col_offset,
                                    "yaml.load без SafeLoader",
                                    code.splitlines()[node.lineno - 1].strip(),
                                )
                            )
                self.generic_visit(node)

        V().visit(tree)
        return out


class SubprocessShellTrueRule(Rule):
    # Ищет subprocess.*(shell=True), os.system()
    id = "PY002"
    description = "subprocess.*(shell=True) / os.system"
    severity = "HIGH"

    def scan(self, code: str, idx: int, rec_id: str) -> List[Finding]:
        out: List[Finding] = []
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return out

        rid, sev = self.id, self.severity

        class V(ast.NodeVisitor):
            def visit_Call(self, node: ast.Call):
                if isinstance(node.func, ast.Attribute) and isinstance(
                    node.func.value, ast.Name
                ):
                    if node.func.value.id == "os" and node.func.attr == "system":
                        out.append(
                            Finding(
                                idx,
                                rec_id,
                                rid,
                                sev,
                                node.lineno,
                                node.col_offset,
                                "os.system(...)",
                                code.splitlines()[node.lineno - 1].strip(),
                            )
                        )

                if isinstance(node.func, ast.Attribute) and isinstance(
                    node.func.value, ast.Name
                ):
                    if node.func.value.id == "subprocess" and node.func.attr in {
                        "run",
                        "call",
                        "Popen",
                        "check_output",
                    }:
                        has_shell_true = any(
                            (kw.arg == "shell")
                            and isinstance(kw.value, ast.Constant)
                            and kw.value.value is True
                            for kw in node.keywords
                        )
                        if has_shell_true:
                            out.append(
                                Finding(
                                    idx,
                                    rec_id,
                                    rid,
                                    sev,
                                    node.lineno,
                                    node.col_offset,
                                    f"subprocess.{node.func.attr}(shell=True)",
                                    code.splitlines()[node.lineno - 1].strip(),
                                )
                            )
                self.generic_visit(node)

        V().visit(tree)
        return out


class SqlConcatRule(Rule):
    # Ищет cursor.execute с конкатенацией или f-строками
    id = "PY003"
    description = "cursor.execute(...): конкатенация / f-строки"
    severity = "HIGH"

    def scan(self, code: str, idx: int, rec_id: str) -> List[Finding]:
        out: List[Finding] = []
        try:
            tree = ast.parse(code)
        except SyntaxError:
            return out

        rid, sev = self.id, self.severity

        def is_sql_like(node: ast.AST) -> bool:
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return bool(
                    re.match(
                        r"\s*(select|insert|update|delete)\b", node.value.strip(), re.I
                    )
                )
            return isinstance(node, (ast.BinOp, ast.JoinedStr))

        class V(ast.NodeVisitor):
            def visit_Call(self, node: ast.Call):
                if isinstance(node.func, ast.Attribute) and node.func.attr in {
                    "execute",
                    "executemany",
                }:
                    if node.args:
                        arg0 = node.args[0]
                        if isinstance(arg0, (ast.BinOp, ast.JoinedStr)) and is_sql_like(
                            arg0
                        ):
                            out.append(
                                Finding(
                                    idx,
                                    rec_id,
                                    rid,
                                    sev,
                                    node.lineno,
                                    node.col_offset,
                                    f"{node.func.attr}: строка запроса собирается конкатенацией / f-строкой",
                                    code.splitlines()[node.lineno - 1].strip(),
                                )
                            )
                self.generic_visit(node)

        V().visit(tree)
        return out


class HardcodedSecretRule(Rule):
    # Ищет API ключи, пароли, токены в коде и переменных
    id = "PY004"
    description = "Хардкоженные секреты/токены"
    severity = "HIGH"

    NAME_RE = re.compile(r"(api[_-]?key|secret|token|password)", re.I)
    STRING_ONLY_PATTERNS = [
        re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS ключи
        re.compile(r"(?i)-----BEGIN (RSA|DSA|EC) PRIVATE KEY-----"),  # Частные ключи
        re.compile(
            r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        ),  # JWT токены
        re.compile(r"sk-[A-Za-z0-9]{32}"),  # OpenAI API ключи
    ]

    def scan(self, code: str, idx: int, rec_id: str) -> List[Finding]:
        """
        Сканирует код, используя лексер и AST.
        Комбинированный подход для большей точности.
        """
        out: List[Finding] = []

        def line_text(ln: int) -> str:
            lines = code.splitlines()
            if 1 <= ln <= len(lines):
                return lines[ln - 1].strip()
            return ""

        rid, sev = self.id, self.severity

        try:
            tree = ast.parse(code)
        except SyntaxError:
            tree = None

        if tree is not None:
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign):
                    targets: List[Tuple[str, int, int]] = []
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            targets.append((t.id, t.lineno, t.col_offset))
                        elif isinstance(t, (ast.Tuple, ast.List)):
                            for elt in t.elts:
                                if isinstance(elt, ast.Name):
                                    targets.append((elt.id, elt.lineno, elt.col_offset))

                    if isinstance(node.value, ast.Constant) and isinstance(
                        node.value.value, str
                    ):
                        for name, ln, col in targets:
                            if self.NAME_RE.search(name):
                                out.append(
                                    Finding(
                                        idx,
                                        rec_id,
                                        rid,
                                        sev,
                                        ln,
                                        col,
                                        f'Хардкоженный секрет в переменной "{name}"',
                                        line_text(ln),
                                    )
                                )

        try:
            toks = list(lex(code, PythonLexer()))
        except Exception:
            toks = []

        positions: List[Tuple[int, int]] = []
        ln, col = 1, 0
        for ttype, value in toks:
            positions.append((ln, col))
            parts = value.split("\n")
            for i, seg in enumerate(parts):
                if i > 0:
                    ln += 1
                    col = 0
                col += len(seg)

        def is_name(t):
            return "Name" in str(t)

        def is_op(t):
            return "Operator" in str(t)

        def is_string(t):
            s = str(t)
            return ("String" in s) or ("Literal.String" in s)

        for i in range(len(toks) - 2):
            (tt1, v1), (tt2, v2), (tt3, v3) = toks[i], toks[i + 1], toks[i + 2]
            if is_name(tt1) and is_op(tt2) and v2 == "=" and is_string(tt3):
                if self.NAME_RE.search(v1):
                    l0, c0 = positions[i]
                    out.append(
                        Finding(
                            idx,
                            rec_id,
                            rid,
                            sev,
                            l0,
                            c0,
                            f'Хардкоженный секрет в переменной "{v1.strip()}"',
                            line_text(l0),
                        )
                    )

        for (tt, val), (start_ln, start_col) in zip(toks, positions):
            if is_string(tt):
                for pat in self.STRING_ONLY_PATTERNS:
                    if pat.search(val):
                        out.append(
                            Finding(
                                idx,
                                rec_id,
                                rid,
                                sev,
                                start_ln,
                                start_col,
                                "Похоже на секретный токен в строковом литерале",
                                line_text(start_ln),
                            )
                        )
                        break

        return out


"""
Словари и константы
"""

DEFAULT_RULES: Dict[str, Rule] = {
    # Словарь всех доступных правил для быстрого доступа по ID
    DangerousExecRule.id: DangerousExecRule(),
    SubprocessShellTrueRule.id: SubprocessShellTrueRule(),
    SqlConcatRule.id: SqlConcatRule(),
    HardcodedSecretRule.id: HardcodedSecretRule(),
}

# Списки для автоматического определения полей в JSON
COMMON_CODE_KEYS = [
    "code",
    "source",
    "snippet",
    "Insecure_code",
    "secure_code",
    "unsafe_code",
    "safe_code",
]
COMMON_ID_KEYS = [
    "id",
    "ID",
    "uuid",
    "uid",
    "pk",
    "name",
    "title",
]
COMMON_LABEL_KEYS = [
    "label",
    "y",
    "is_vulnerable",
    "vulnerable",
    "unsafe",
    "is_unsafe",
    "class",
]


"""
Вспомогательные функции
"""

def guess_key(d: Dict[str, Any], candidates: List[str]) -> Optional[str]:
    """
    Автоматически определяет ключ в словаре по списку кандидатов.
    Используется для определения полей code, id, label в JSON.
    """
    for k in candidates:
        if k in d and isinstance(d[k], (str, int, bool)):
            return k
    for k in candidates:
        if k in d and isinstance(d[k], list) and all(isinstance(x, str) for x in d[k]):
            return k
    return None


def load_json_records(path: str) -> List[Dict[str, Any]]:
    """
    Загружает записи из JSON файла.
    Поддерживает различные форматы:
    """
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        content = fh.read().strip()
        if "\n" in content and content.lstrip().startswith("{") and "\n{" in content:
            recs = []
            for i, line in enumerate(content.splitlines()):
                line = line.strip()
                if not line:
                    continue
                try:
                    recs.append(json.loads(line))
                except Exception:
                    recs.append({"_raw": line})
            return recs
        data = json.loads(content)
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            if "data" in data and isinstance(data["data"], list):
                return data["data"]
            return [data]
        raise ValueError("Unsupported JSON shape")


def normalize_code(value: Any) -> str:
    """
    Приводит значение кода к строковому формату.
    Поддерживает строки и массивы строк.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, list) and all(isinstance(x, str) for x in value):
        return "\n".join(value)
    return ""


def code_signature(code: str) -> str:
    """
    Создает сигнатуру кода для групповой валидации в ML.
    Токенизирует код, сохраняя только структуру (имена операторов, типы токенов).
    """
    try:
        import io, tokenize as py_tokenize

        buf = io.BytesIO(code.encode("utf-8", "ignore"))
        toks = []
        for tok in py_tokenize.tokenize(buf.readline):
            ttype, tval = tok.type, tok.string
            if ttype in (
                py_tokenize.ENCODING,
                py_tokenize.NL,
                py_tokenize.NEWLINE,
                py_tokenize.ENDMARKER,
                py_tokenize.INDENT,
                py_tokenize.DEDENT,
            ):
                continue
            if ttype == py_tokenize.NAME:
                toks.append(tval.lower())
            elif ttype == py_tokenize.OP:
                toks.append(tval)
            elif ttype == py_tokenize.STRING:
                toks.append("STR")
            elif ttype == py_tokenize.NUMBER:
                toks.append("NUM")
            else:
                toks.append(py_tokenize.tok_name.get(ttype, "OTHER"))
        return " ".join(toks)
    except Exception:
        return " ".join(code.strip().split())


def label_to_bool(v: Any) -> Optional[bool]:
    """
    Преобразует различные форматы меток к булевому значению.
    Поддерживает: bool, int, строки ("true"/"false"), и др.
    """
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return bool(v)
    if isinstance(v, str):
        s = v.strip().lower()
        if s in {"1", "true", "yes", "y", "vulnerable", "unsafe", "insecure"}:
            return True
        if s in {"0", "false", "no", "n", "safe", "secure"}:
            return False
    return None


"""Главный класс приложения с графическим интерфейсом"""

class JsonApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Python Code Vulnerability Scanner — JSON Dataset Scanner")
        self.geometry("1200x700")
        self.minsize(1050, 600)

        self.json_path = tk.StringVar()
        self.code_key = tk.StringVar(value="code")
        self.id_key = tk.StringVar(value="id")
        self.label_key = tk.StringVar(value="label")

        self.records: List[Dict[str, Any]] = []
        self.findings: List[Finding] = []
        self.enabled_rules: Dict[str, tk.BooleanVar] = {}
        self.row_finding: Dict[str, Finding] = {}

        self._build_ui()
        self._populate_rules()

        self.worker: Optional[threading.Thread] = None
        self.work_q: "queue.Queue[Tuple[str, Any]]" = queue.Queue()
        self.after(100, self._poll_worker)

    def _build_ui(self):
        top = ttk.Frame(self, padding=8)
        top.pack(side=tk.TOP, fill=tk.X)

        ttk.Label(top, text="JSON файл:").pack(side=tk.LEFT)
        ttk.Entry(top, state="disabled", textvariable=self.json_path).pack(
            side=tk.LEFT, fill=tk.X, expand=True, padx=6
        )
        ttk.Button(top, text="Открыть…", command=self._choose_json).pack(
            side=tk.LEFT, padx=4
        )

        conf = ttk.LabelFrame(self, text="Настройка полей", padding=8)
        conf.pack(side=tk.TOP, fill=tk.X, padx=8, pady=6)
        ttk.Label(conf, text="Поле ID:").grid(row=0, column=0, sticky="w")
        ttk.Entry(conf, textvariable=self.id_key, width=20).grid(
            row=0, column=1, sticky="w", padx=4
        )
        ttk.Label(conf, text="Поле кода:").grid(row=0, column=2, sticky="w")
        ttk.Entry(conf, textvariable=self.code_key, width=20).grid(
            row=0, column=3, sticky="w", padx=4
        )
        ttk.Label(conf, text="Поле метки (небезопасно=True):").grid(
            row=0, column=4, sticky="w"
        )
        ttk.Entry(conf, textvariable=self.label_key, width=20).grid(
            row=0, column=5, sticky="w", padx=4
        )

        mid = ttk.Frame(self, padding=8)
        mid.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        left = ttk.LabelFrame(mid, text="Правила", padding=8)
        left.pack(side=tk.LEFT, fill=tk.Y)
        self.rules_box = ttk.Frame(left)
        self.rules_box.pack(fill=tk.BOTH, expand=True)

        right = ttk.Notebook(mid)
        right.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        self.results_frame = ttk.Frame(right, padding=6)
        right.add(self.results_frame, text="Результаты")

        columns = ("idx", "id", "rule", "severity", "message", "line")
        self.tree = ttk.Treeview(
            self.results_frame, columns=columns, show="headings", height=20
        )
        for col, width in [
            ("idx", 60),
            ("id", 160),
            ("rule", 80),
            ("severity", 80),
            ("message", 640),
            ("line", 60),
        ]:
            self.tree.heading(col, text=col.upper())
            self.tree.column(col, width=width, anchor=tk.W)
        self.tree.pack(fill=tk.BOTH, expand=True)

        btns = ttk.Frame(self.results_frame)
        btns.pack(fill=tk.X, pady=6)
        ttk.Button(btns, text="Сканировать", command=self._scan_clicked).pack(
            side=tk.LEFT
        )
        ttk.Button(btns, text="Экспорт JSON", command=self._export_json).pack(
            side=tk.LEFT, padx=6
        )

        self.metrics_frame = ttk.Frame(right, padding=6)
        right.add(self.metrics_frame, text="Метрики")
        self.metrics_text = tk.Text(self.metrics_frame, height=12, wrap="word")
        self.metrics_text.configure(state="disabled")
        self.metrics_text.pack(fill=tk.BOTH, expand=True)
        ttk.Button(
            self.metrics_frame, text="Посчитать метрики", command=self._compute_metrics
        ).pack(side=tk.LEFT, pady=6)

        self.preview_frame = ttk.Frame(right, padding=6)
        right.add(self.preview_frame, text="Просмотр записи")
        self.preview_info = tk.Text(self.preview_frame, height=18, wrap="none")
        self.preview_info.configure(state="disabled")
        self.preview_info.pack(fill=tk.BOTH, expand=True)
        self.preview_info.tag_configure(
            "highlight", background="#fff59d", foreground="black"
        )

        ttk.Button(
            self.preview_frame,
            text="Показать выделенную запись",
            command=self._show_selected_record,
        ).pack(side=tk.LEFT, pady=6)

        self.status = ttk.Label(self, text="Готово", anchor="w")
        self.status.pack(side=tk.BOTTOM, fill=tk.X)

    def _set_text(self, widget: tk.Text, content: str):
        widget.configure(state="normal")
        widget.delete("1.0", tk.END)
        widget.insert(tk.END, content)
        widget.configure(state="disabled")

    def _populate_rules(self):
        for rid, rule in DEFAULT_RULES.items():
            var = tk.BooleanVar(value=True)
            self.enabled_rules[rid] = var
            cb = ttk.Checkbutton(
                self.rules_box,
                text=f"{rid}: {rule.description} [{rule.severity}]",
                variable=var,
            )
            cb.pack(anchor="w")

    def _choose_json(self):
        path: str = filedialog.askopenfilename(
            title="Выберите JSON/JSONL/NDJSON",
            filetypes=[
                ("JSON", "*.json *.jsonl *.ndjson *.txt *.log"),
                ("All files", "*.*"),
            ],
        ).strip()
        if path:
            self.json_path.set(path)

        if not path or not os.path.exists(path):
            messagebox.showerror("Ошибка", "Укажите корректный путь к JSON.")
            return
        try:
            recs = load_json_records(path)
        except Exception as e:
            messagebox.showerror("Ошибка загрузки", str(e))
            return

        if recs:
            k_id = guess_key(recs[0], COMMON_ID_KEYS) or self.id_key.get()
            k_code = guess_key(recs[0], COMMON_CODE_KEYS) or self.code_key.get()
            k_label = guess_key(recs[0], COMMON_LABEL_KEYS) or self.label_key.get()
            self.id_key.set(k_id)
            self.code_key.set(k_code)
            self.label_key.set(k_label)

        self.records = recs
        self.status.config(text=f"Загружено записей: {len(recs)}.")
        messagebox.showinfo(
            "Загрузка",
            f"Загружено записей: {len(recs)}\nID: {self.id_key.get()}  CODE: {self.code_key.get()}  LABEL: {self.label_key.get()}",
        )
        self._scan_clicked()

    def _scan_clicked(self):
        if not self.records:
            messagebox.showwarning("Внимание", "Сначала загрузите JSON с данными.")
            return

        enabled = [rid for rid, var in self.enabled_rules.items() if var.get()]
        if not enabled:
            messagebox.showwarning("Внимание", "Нужно включить хотя бы одно правило.")
            return

        for i in self.tree.get_children():
            self.tree.delete(i)
        self.findings = []
        self.status.config(text="Сканирование…")

        code_key = self.code_key.get()
        id_key = self.id_key.get()

        def worker():
            try:
                rules = [DEFAULT_RULES[rid] for rid in enabled]
                res = []
                for idx, rec in enumerate(self.records):
                    rec_id = str(rec.get(id_key, idx))
                    code = normalize_code(rec.get(code_key, ""))
                    if not code:
                        continue
                    for rule in rules:
                        res.extend(rule.scan(code, idx, rec_id))
                hit_idxs = {f.idx for f in res}
                self.work_q.put(("done", (res, len(hit_idxs))))
            except Exception as e:
                self.work_q.put(("error", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_worker(self):
        """Обрабатывает результаты сканирования из фонового потока."""
        while True:
            try:
                tag, payload = self.work_q.get_nowait()
            except queue.Empty:
                break

            if tag == "done":
                res, hit_count = payload
                self.findings = res
                self.row_finding.clear()
                for f in self.findings:
                    iid = self.tree.insert(
                        "",
                        tk.END,
                        values=(
                            f.idx,
                            f.rec_id,
                            f.rule_id,
                            f.severity,
                            f.message,
                            f.line,
                        ),
                    )
                    self.row_finding[iid] = f
                    self.status.config(
                        text=f"Готово: найдено {len(self.findings)} проблем(ы) в {hit_count} из {len(self.records)} записей."
                    )
                if len(self.findings) == 0:
                    messagebox.showinfo("Сканирование", "Срабатываний не найдено.")
            elif tag == "error":
                self.status.config(text=f"Ошибка сканирования: {payload}")
                messagebox.showerror("Ошибка сканирования", payload)

        self.after(100, self._poll_worker)

    def _compute_metrics(self):
        """Вычисляет ML метрики на основе данных и найденных уязвимостей."""
        if not self.records:
            messagebox.showinfo("ML-метрики", "Нет загруженных данных.")
            return

        code_key = self.code_key.get()
        label_key = self.label_key.get()

        X_raw: List[str] = []
        y: List[int] = []
        for rec in self.records:
            code = rec.get(code_key, "")
            lab = label_to_bool(rec.get(label_key, None))
            if lab is None:
                continue
            code = normalize_code(code)
            if not code:
                continue
            X_raw.append(code)
            y.append(1 if lab else 0)

        if len(X_raw) < 4 or len(set(y)) < 2:
            messagebox.showwarning(
                "ML-метрики",
                "Слишком мало данных или метки одного класса. Нужны примеры обоих классов.",
            )
            return

        groups: List[str] = [code_signature(c) for c in X_raw]

        test_size = 0.2

        gss = GroupShuffleSplit(n_splits=1, test_size=test_size, random_state=42)
        train_idx, test_idx = next(gss.split(X_raw, y, groups=groups))

        X_train = [X_raw[i] for i in train_idx]
        X_test = [X_raw[i] for i in test_idx]
        y_train = [y[i] for i in train_idx]
        y_test = [y[i] for i in test_idx]

        vectorizer = CountVectorizer(
            max_features=10000, token_pattern=r"[A-Za-z_][A-Za-z0-9_]*"
        )
        X_train_vec = vectorizer.fit_transform(X_train)
        X_test_vec = vectorizer.transform(X_test)

        clf = RandomForestClassifier(n_estimators=300, n_jobs=-1, random_state=42)
        clf.fit(X_train_vec, y_train)

        y_pred = clf.predict(X_test_vec)
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)
        cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
        report = classification_report(y_test, y_pred, digits=4)

        buf = [
            "=== ML-метрики (BoW + RandomForest) на тестовой выборке ===",
            f"Samples: total={len(X_raw)}  train={len(y_train)}  test={len(y_test)}",
            f"Accuracy: {acc:.4f}",
            f"Precision: {prec:.4f}",
            f"Recall: {rec:.4f}",
            f"F1: {f1:.4f}",
            "",
            "=== Confusion Matrix (y_true rows x y_pred cols; rows: 0,1) ===",
            str(cm),
            "",
            "=== Classification Report ===",
            report,
        ]

        self._set_text(self.metrics_text, "\n".join(buf))
        self.status.config(text="ML-метрики посчитаны.")

    def _show_selected_record(self):
        """Показывает детали выбранной записи"""
        sel = self.tree.selection()
        if not sel:
            self._set_text(self.preview_info, "Выберите строку в таблице результатов.")
            return

        iid = sel[0]
        item = self.tree.item(iid)
        vals = item.get("values", [])
        if not vals:
            return

        try:
            idx = int(vals[0])
        except Exception:
            return

        ck, ik, lk = self.code_key.get(), self.id_key.get(), self.label_key.get()
        rec = self.records[idx] if 0 <= idx < len(self.records) else {}
        code = normalize_code(rec.get(ck, ""))
        meta = {
            "idx": idx,
            "id": rec.get(ik, idx),
            "label(raw)": rec.get(lk, None),
            "label(bool)": label_to_bool(rec.get(lk, None)),
            "fields": list(rec.keys()),
        }

        header = json.dumps(meta, ensure_ascii=False, indent=2) + "\n\n--- CODE ---\n"

        self.preview_info.configure(state="normal")
        self.preview_info.delete("1.0", "end")
        self.preview_info.insert("end", header)

        self.preview_info.mark_set("code_start", "end")
        self.preview_info.mark_gravity("code_start", "left")

        code_to_insert = code if code.endswith("\n") else code + "\n"
        self.preview_info.insert("end", code_to_insert)
        self.preview_info.update()

        self.preview_info.update_idletasks()

    def _export_json(self):
        if not self.records:
            messagebox.showinfo("Экспорт", "Нет данных.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json", filetypes=[("JSON", "*.json")]
        )
        if not path:
            return
        by_idx: Dict[int, List[Dict[str, Any]]] = {}
        for f in self.findings:
            by_idx.setdefault(f.idx, []).append(
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "message": f.message,
                    "line": f.line,
                    "column": f.column,
                    "snippet": f.snippet,
                }
            )
        enriched = []
        for i, rec in enumerate(self.records):
            r = dict(rec)
            r["_findings"] = by_idx.get(i, [])
            enriched.append(r)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(enriched, fh, ensure_ascii=False, indent=2)
        messagebox.showinfo("Экспорт", f"Сохранено: {path}")


def main():
    app = JsonApp()
    app.mainloop()


if __name__ == "__main__":
    main()
