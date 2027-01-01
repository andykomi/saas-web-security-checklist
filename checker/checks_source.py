"""Статические проверки исходного кода сайта.

Проверки носят эвристический характер (regex по тексту файлов) и не заменяют
полноценный SAST. Значения найденных секретов никогда не попадают в отчёт:
указывается только файл и строка. Идеи правил сверены с открытыми проектами
Bandit (Apache-2.0) и gitleaks (MIT); код самостоятельный.
"""

from __future__ import annotations

import math
import os
import re
import stat
import urllib.parse
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .checklist import Checklist
from .config import MAX_FINDINGS_PER_RULE, MAX_SOURCE_FILE_BYTES, MAX_SOURCE_FILES
from .models import make_check

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "vendor",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".cache",
    ".next",
    ".nuxt",
    ".idea",
    ".vscode",
    "dist",
    "build",
    "coverage",
    "htmlcov",
    "site-packages",
    "checker_data",
    ".opencode",
}

SKIP_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".tiff",
    ".svgz",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".otf",
    ".pdf",
    ".zip",
    ".gz",
    ".bz2",
    ".xz",
    ".7z",
    ".rar",
    ".tar",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".bin",
    ".class",
    ".jar",
    ".pyc",
    ".pyo",
    ".o",
    ".a",
    ".mp3",
    ".mp4",
    ".avi",
    ".mov",
    ".webm",
    ".wav",
    ".ogg",
    ".sqlite",
    ".db",
    ".woff",
    ".map",
}

LOCK_NAMES = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "poetry.lock",
    "pipfile.lock",
    "uv.lock",
    "composer.lock",
    "gemfile.lock",
    "cargo.lock",
    "go.sum",
}

CODE_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".php", ".rb", ".go"}
TEMPLATE_EXTENSIONS = {".html", ".htm", ".jinja", ".jinja2", ".j2", ".twig", ".vue", ".svelte"}
CONFIG_EXTENSIONS = {".conf", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".json"}
JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".html", ".htm"}
PY_EXTENSIONS = {".py"}
SECRET_SKIP_SUFFIXES = {".md", ".rst", ".txt", ".adoc"}
SECRET_SKIP_DIR_PARTS = {"docs", "doc", "examples", "example", "fixtures", "testdata", "samples"}
SAMPLE_NAME_MARKERS = (".example", ".sample", ".template", ".dist", ".md")

_PLACEHOLDER_VALUE_RE = re.compile(
    r"(?i)^(?:x+|\.+|\*+|-+|_+|change.?me|your[_-].*|example.*|sample.*|dummy.*|"
    r"placeholder.*|test(?:ing)?|secret|password|passwd|token|none|null|nil|true|"
    r"false|undefined|todo|fixme|redacted|replace.*|<.*>|\$\{.*\}|\{\{.*\}\}|"
    r"%.*%|\(.*\)|\[.*\]|0+|1+)$"
)
_GENERIC_SECRET_RE = re.compile(
    r"""(?i)["']?([A-Za-z0-9_.-]{0,40}?"""
    r"""(?:password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?key|apikey|access[_-]?token|"""
    r"""auth[_-]?token|private[_-]?key|client[_-]?secret|token))"""
    r"""["']?\s*[:=]\s*["']([^"'\s]{8,})["']"""
)

PatternInput = str | re.Pattern[str]


@dataclass(frozen=True)
class LineRule:
    check_id: str
    section: int
    title: str
    hint: str
    severity: str
    status: str
    extensions: frozenset[str] | None
    patterns: tuple[re.Pattern[str], ...]
    recommendation: str
    description: str
    masked: bool = False
    ignore_case: bool = True


def _rx(pattern: str, ignore_case: bool = True) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE if ignore_case else 0)


@dataclass(frozen=True)
class RuleSpec:
    check_id: str
    section: int
    title: str
    hint: str
    severity: str
    status: str
    extensions: frozenset[str] | None
    patterns: tuple[str, ...]
    recommendation: str
    description: str
    masked: bool = False
    ignore_case: bool = True


_RULE_SPECS: tuple[RuleSpec, ...] = (
    RuleSpec(
        "SRC-SQL-001", 4, "SQL-запросы параметризованы (f-строки и конкатенация)",
        "f-строки и конкатенация", "high", "fail", frozenset(PY_EXTENSIONS),
        (
            r"\.execute(?:many|script)?\s*\(\s*f[\"']",
            r"\.execute(?:many|script)?\s*\(\s*[\"'][^\"']*[\"']\s*(?:%|\+|\.format)",
            r"\.execute(?:many|script)?\s*\([^)\n]*\.format\s*\(",
            r"\btext\s*\(\s*f[\"']",
        ),
        "Использовать параметризованные запросы с плейсхолдерами (?, %s, :name); значения передавать отдельно.",
        "SQL-запрос собирается из f-строки/конкатенации/format",
    ),
    RuleSpec(
        "SRC-CMD-SHELL-001", 4, "Команды ОС запускаются списком аргументов без shell",
        "без shell", "high", "fail", frozenset(PY_EXTENSIONS),
        (
            r"\bshell\s*=\s*True\b",
            r"\bos\.system\s*\(",
            r"\bos\.popen\s*\(",
        ),
        "Использовать subprocess.run([...], shell=False) с фиксированными аргументами и allowlist; не подставлять ввод пользователя.",
        "Запуск команды через shell/os.system/os.popen",
    ),
    RuleSpec(
        "SRC-PY-EVAL-001", 4, "Нет динамического исполнения кода eval/exec",
        "динамического исполнения кода", "high", "fail", frozenset(PY_EXTENSIONS),
        (r"(?<![\w.])(?:eval|exec)\s*\(",),
        "Убрать eval/exec; для разбора данных использовать json/ast.literal_eval, для логики — явные функции.",
        "Вызов eval/exec",
    ),
    RuleSpec(
        "SRC-PY-DESER-001", 4, "Безопасная десериализация (без pickle/yaml.load)",
        "небезопасной десериализации", "high", "fail", frozenset(PY_EXTENSIONS),
        (
            r"\bpickle\.loads?\s*\(",
            r"\bmarshal\.loads?\s*\(",
            r"\bdill\.loads?\s*\(",
            r"\byaml\.load\s*\(",
        ),
        "Не использовать pickle/marshal/dill для недоверенных данных; yaml.load заменить на yaml.safe_load.",
        "Небезопасная десериализация (pickle/yaml.load)",
    ),
    RuleSpec(
        "SRC-JS-EVAL-001", 4, "Нет динамического исполнения кода в JS",
        "динамического исполнения кода", "high", "fail", frozenset(JS_EXTENSIONS),
        (r"(?<![\w.])eval\s*\(", r"\bnew\s+Function\s*\("),
        "Убрать eval/new Function; использовать JSON.parse и явную логику.",
        "Вызов eval/new Function в клиентском коде",
    ),
    RuleSpec(
        "SRC-XSS-SAFE-001", 5, "Ручной |safe/Markup только для доверенных данных",
        "экранируют вывод", "medium", "warn",
        frozenset(PY_EXTENSIONS | TEMPLATE_EXTENSIONS),
        (r"\|\s*safe\b", r"\bMarkup\s*\("),
        "Убрать |safe/Markup для пользовательских данных; если фрагмент доверенный — зафиксировать обоснование рядом с кодом.",
        "Ручное отключение экранирования (|safe / Markup)",
    ),
    RuleSpec(
        "SRC-AUTOESCAPE-001", 5, "Автоэкранирование шаблонов включено",
        "экранируют вывод", "high", "fail", frozenset(PY_EXTENSIONS | TEMPLATE_EXTENSIONS | CONFIG_EXTENSIONS),
        (
            r"autoescape\s*=\s*False\b",
            r"autoescape\s*[:=]\s*false\b",
            r"['\"]autoescape['\"]\s*:\s*false\b",
        ),
        "Включить автоэкранирование (Jinja2/Twig) и не отключать его для пользовательских шаблонов.",
        "Автоэкранирование шаблонов отключено",
    ),
    RuleSpec(
        "SRC-PY-SSTI-001", 5, "Нет рендера шаблонов из строки (render_template_string)",
        "экранируют вывод", "medium", "warn", frozenset(PY_EXTENSIONS),
        (r"\brender_template_string\s*\(",),
        "Использовать render_template с файлами шаблонов; строки с пользовательским вводом в шаблон не подставлять.",
        "render_template_string (риск SSTI при пользовательском вводе)",
    ),
    RuleSpec(
        "SRC-XSS-DOM-001", 5, "Нет innerHTML/dangerouslySetInnerHTML/document.write",
        "innerHTML", "high", "fail", frozenset(JS_EXTENSIONS),
        (
            r"\.innerHTML\s*\+?=",
            r"\.outerHTML\s*\+?=",
            r"\bdangerouslySetInnerHTML\b",
            r"\bdocument\.write(?:ln)?\s*\(",
        ),
        "Использовать textContent/createElement и DOM-API; для rich-text — санитайзер по allowlist.",
        "Запись HTML через innerHTML/outerHTML/document.write",
    ),
    RuleSpec(
        "SRC-OPEN-REDIRECT-001", 5, "Редиректы после логина только на внутренние пути",
        "Редиректы после логина", "high", "fail", frozenset(PY_EXTENSIONS | JS_EXTENSIONS | {".php"}),
        (
            r"\bredirect\s*\(\s*request\.(?:args|form|values)",
            r"\bredirect\s*\(\s*request\.GET(?:\.get)?\s*\(",
        ),
        "Проверять цель редиректа по allowlist внутренних путей (начинается с одного '/' и не '//').",
        "Редирект на значение из параметров запроса",
    ),
    RuleSpec(
        "SRC-TLS-VERIFY-001", 6, "TLS-сертификаты проверяются",
        "TLS-сертификаты проверяются", "high", "fail", frozenset(PY_EXTENSIONS | JS_EXTENSIONS),
        (
            r"\bverify\s*=\s*False\b",
            r"\bCERT_NONE\b",
            r"\b_create_unverified_context\b",
            r"\brejectUnauthorized\s*:\s*false\b",
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
        ),
        "Не отключать проверку сертификата; для внутренних CA добавить корневой сертификат в хранилище.",
        "Проверка TLS-сертификата отключена",
    ),
    RuleSpec(
        "SRC-COOKIE-001", 5, "Cookie выставляются с Secure/HttpOnly/SameSite",
        "Cookies:", "high", "fail", frozenset(PY_EXTENSIONS | JS_EXTENSIONS),
        (
            r"\bSESSION_COOKIE_SECURE['\"]?\]?\s*[:=]\s*False\b",
            r"\bSESSION_COOKIE_HTTPONLY['\"]?\]?\s*[:=]\s*False\b",
            r"\bSESSION_COOKIE_SAMESITE['\"]?\]?\s*[:=]\s*None\b",
            r"\bsecure\s*:\s*false\b",
            r"\bhttpOnly\s*:\s*false\b",
        ),
        "Включить SESSION_COOKIE_SECURE/HTTPONLY и SameSite=Lax/Strict; в JS не ставить secure:false/httpOnly:false.",
        "Небезопасная настройка атрибутов cookie",
    ),
    RuleSpec(
        "SRC-FLASK-DEBUG-001", 11, "Отладочный режим Flask выключен",
        "Отладочный режим Flask", "high", "fail", frozenset(PY_EXTENSIONS),
        (
            r"\bdebug\s*=\s*True\b",
            r"\bapp\.debug\s*=\s*True\b",
            r"\bFLASK_DEBUG\s*=\s*['\"]?(?:1|true)\b",
        ),
        "Запускать приложение без debug и без интерактивного отладчика; включать отладку только локально.",
        "Включён debug-режим",
    ),
    RuleSpec(
        "SRC-BIND-001", 11, "Приложение слушает 127.0.0.1, наружу — только nginx",
        "Приложение слушает", "medium", "warn", frozenset(PY_EXTENSIONS | JS_EXTENSIONS | CONFIG_EXTENSIONS),
        (r"0\.0\.0\.0",),
        "Привязать приложение к 127.0.0.1 (или unix-сокету); публиковать только nginx на 80/443.",
        "В коде/конфиге указан bind на 0.0.0.0",
    ),
    RuleSpec(
        "SRC-CORS-WILD-001", 9, "CORS: явный allowlist источников",
        "явный allowlist", "high", "fail",
        frozenset(PY_EXTENSIONS | JS_EXTENSIONS | CONFIG_EXTENSIONS),
        (
            r"Access-Control-Allow-Origin['\"]?\]?\s*[:=,]\s*['\"]\*['\"]",
            r"\borigins?\s*[:=]\s*\[?\s*['\"]\*['\"]",
            r"\bcors\s*\([^)\n]*['\"]\*['\"]",
        ),
        "Перечислить разрешённые источники явно; не сочетать '*' с credentials.",
        "CORS разрешает произвольный источник (или credentials с широкой политикой)",
    ),
    RuleSpec(
        "SRC-JWT-001", 2, "JWT: алгоритм зафиксирован, подпись проверяется",
        "JWT (если используется)", "high", "fail", frozenset(PY_EXTENSIONS | JS_EXTENSIONS),
        (
            r"['\"]algorithms?['\"]\s*:\s*\[\s*['\"]none['\"]",
            r"\balgorithms?\s*=\s*\[\s*['\"]none['\"]",
            r"\bjwt\.decode\s*\([^)\n]*verify\s*=\s*False",
            r"['\"]verify_signature['\"]\s*:\s*False",
        ),
        "Проверять подпись JWT с фиксированным алгоритмом (RS256/ES256), отклонять alg=none, задать срок жизни.",
        "JWT: отключена проверка подписи или разрешён alg=none",
    ),
    RuleSpec(
        "SRC-STORAGE-TOKEN-001", 2, "Токены не хранятся в localStorage",
        "JWT (если используется)", "medium", "warn", frozenset(JS_EXTENSIONS),
        (r"localStorage\.setItem\s*\(\s*['\"][^'\"]*(?:token|jwt|auth|session)",),
        "Хранить сессионные токены в HttpOnly/Secure/SameSite cookie; в localStorage — только нечувствительное состояние.",
        "Токен сохраняется в localStorage",
    ),
    RuleSpec(
        "SRC-SECRET-HARDCODED-001", 10, "Секреты только в переменных окружения",
        "Секреты только в переменных окружения", "high", "fail",
        frozenset(PY_EXTENSIONS | JS_EXTENSIONS | CONFIG_EXTENSIONS),
        (
            r"\b(?:SECRET_KEY|SECRET_KEY_BASE|JWT_SECRET|APP_SECRET|FLASK_SECRET_KEY)\s*[:=]\s*['\"][^'\"]{6,}['\"]",
        ),
        "Читать секрет из переменных окружения/Secret Manager; значение из репозитория удалить и ротировать.",
        "Секрет задан строковым литералом в коде/конфиге",
        masked=True,
    ),
    RuleSpec(
        "SRC-CRYPTO-WEAK-001", 10, "Не используются слабые криптоалгоритмы",
        "проверенные библиотеки", "medium", "warn", frozenset(PY_EXTENSIONS | JS_EXTENSIONS),
        (
            r"\bhashlib\.(?:md5|sha1)\s*\(",
            r"\b(?:MODE_ECB|modes\.ECB)\b",
            r"createHash\s*\(\s*['\"](?:md5|sha1)['\"]",
        ),
        "Для паролей — Argon2id/bcrypt, для целостности — SHA-256+, для шифрования — AEAD (AES-GCM/ChaCha20-Poly1305).",
        "Слабый алгоритм (MD5/SHA-1/ECB)",
    ),
)

_RULES: tuple[LineRule, ...] = tuple(
    LineRule(
        check_id=spec.check_id,
        section=spec.section,
        title=spec.title,
        hint=spec.hint,
        severity=spec.severity,
        status=spec.status,
        extensions=spec.extensions,
        patterns=tuple(_rx(p, spec.ignore_case) for p in spec.patterns),
        recommendation=spec.recommendation,
        description=spec.description,
        masked=spec.masked,
        ignore_case=spec.ignore_case,
    )
    for spec in _RULE_SPECS
)


@dataclass(frozen=True)
class SecretPatternRule:
    check_id: str
    title: str
    severity: str
    hint: str
    description: str
    patterns: tuple[re.Pattern[str], ...]
    recommendation: str
    section: int = 10
    status: str = "fail"


_SECRET_RULES: tuple[SecretPatternRule, ...] = (
    SecretPatternRule(
        "SRC-SECRET-PRIVKEY-001", "Приватный ключ в исходниках", "critical",
        "Секреты только в переменных окружения",
        "Блок приватного ключа",
        (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),),
        "Удалить ключ из репозитория, ротировать его, хранить в Secret Manager; проверить историю git (gitleaks).",
    ),
    SecretPatternRule(
        "SRC-SECRET-AWS-001", "Ключ доступа AWS в исходниках", "critical",
        "Секреты только в переменных окружения",
        "AWS access key id",
        (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),),
        "Отозвать ключ в AWS IAM, включить секреты в Secrets Manager/переменные окружения, проверить историю git.",
    ),
    SecretPatternRule(
        "SRC-SECRET-GH-001", "Токен GitHub в исходниках", "critical",
        "Секреты только в переменных окружения",
        "GitHub token",
        (
            re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
            re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
        ),
        "Отозвать токен в GitHub, выпустить новый с минимальными правами и коротким сроком, хранить в секретах CI.",
    ),
    SecretPatternRule(
        "SRC-SECRET-SLACK-001", "Токен Slack в исходниках", "high",
        "Секреты только в переменных окружения",
        "Slack token",
        (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),),
        "Отозвать токен в Slack и хранить новый в Secret Manager.",
    ),
    SecretPatternRule(
        "SRC-SECRET-STRIPE-001", "Живой ключ Stripe в исходниках", "critical",
        "Секреты только в переменных окружения",
        "Stripe live secret key",
        (re.compile(r"\bsk_live_[0-9A-Za-z]{16,}\b"),),
        "Отозвать ключ в Stripe Dashboard (roll key), перейти на ограниченные ключи и секреты окружения.",
    ),
    SecretPatternRule(
        "SRC-SECRET-GOOGLE-001", "Ключ Google API в исходниках", "high",
        "Секреты только в переменных окружения",
        "Google API key",
        (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),),
        "Ограничить и перевыпустить ключ в Google Cloud Console, хранить в секретах.",
    ),
    SecretPatternRule(
        "SRC-SECRET-TG-001", "Токен Telegram-бота в исходниках", "high",
        "Секреты только в переменных окружения",
        "Telegram bot token",
        (re.compile(r"(?<![\w])\d{8,10}:[A-Za-z0-9_-]{35}(?![\w])"),),
        "Перевыпустить токен через BotFather и хранить в переменных окружения.",
    ),
)

_GENERIC_SECRET_RULE = SecretPatternRule(
    "SRC-SECRET-GENERIC-001", "Похоже на секрет в присваивании", "high",
    "Секреты только в переменных окружения",
    "Строковый литерал в переменной с именем secret/password/token/api_key",
    (),
    "Проверить вручную: если это реальный секрет — удалить из репозитория, ротировать и вынести в переменные окружения; "
    "если пример/заглушка — заменить на очевидную заглушку или вынести в пример конфигурации.",
)

_SECRET_FILE_RE = re.compile(
    r"(?i)(?:^\.env(?:\..+)?$|\.pem$|\.key$|\.p12$|\.pfx$|^id_(?:rsa|dsa|ecdsa|ed25519)$|"
    r"\.sqlite3?$|\.db$|\.bak$|\.dump$|\.sql\.gz$|\.tar\.gz$)"
)
_SECRET_FILE_ALLOW_RE = re.compile(r"(?i)\.(?:example|sample|template|dist)$")


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    length = len(value)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _looks_like_secret_value(value: str) -> bool:
    low = value.strip().lower()
    if len(low) < 8 or _PLACEHOLDER_VALUE_RE.match(low):
        return False
    if "://" in low or low.startswith((".", "/", "\\", "$", "{", "<", "%")):
        return False
    if low in {"changeme", "password", "secret", "token", "undefined", "null", "false", "true", "none"}:
        return False
    if len(set(low)) <= 2:
        return False
    return _entropy(low) >= 3.2


def _is_secret_sample_file(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(marker) for marker in SAMPLE_NAME_MARKERS)


def _generic_secret_hit(line: str) -> bool:
    lower = line.lower()
    for needle in (
        "os.environ",
        "os.getenv",
        "getenv(",
        "process.env",
        "import.meta.env",
        "env(",
        "example",
        "placeholder",
        "dummy",
        "changeme",
        "your_",
        "your-",
    ):
        if needle in lower:
            return False
    for match in _GENERIC_SECRET_RE.finditer(line):
        value = match.group(2)
        if _looks_like_secret_value(value):
            return True
    return False


def _is_link_or_junction(path: Path) -> bool:
    """Симлинк или Windows junction/reparse point — за пределы каталога не выходим."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if is_junction is not None:
        try:
            if is_junction():
                return True
        except OSError:
            return True
    try:
        attrs = getattr(path.lstat(), "st_file_attributes", 0)
    except OSError:
        return True
    return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _walk_files(root: Path) -> tuple[list[Path], bool]:
    files: list[Path] = []
    truncated = False
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        current = Path(dirpath)
        kept: list[str] = []
        for dname in sorted(dirnames):
            if dname.lower() in SKIP_DIRS:
                continue
            if _is_link_or_junction(current / dname):
                continue
            kept.append(dname)
        dirnames[:] = kept
        for fname in sorted(filenames):
            path = current / fname
            if _is_link_or_junction(path) or not path.is_file():
                continue
            if len(files) >= MAX_SOURCE_FILES:
                truncated = True
                break
            files.append(path)
        if truncated:
            break
    return files, truncated


def validate_source_dir(source_dir: str | Path) -> Path:
    """Проверяет каталог исходников, не обращаясь к сетевым (UNC) путям."""
    raw = str(source_dir).strip()
    if not raw:
        raise ValueError("Каталог исходников не указан")
    if len(raw) > 1024:
        raise ValueError("Путь к исходникам слишком длинный")
    # UNC-путь в Windows — два разделителя в любом сочетании: \\, //, /\ и \/.
    # Проверяем до Path(), чтобы не обратиться к сети при exists()/is_dir().
    if re.match(r"^[\\/]{2}", raw):
        raise ValueError("Сетевые (UNC) пути к исходникам не поддерживаются")
    path = Path(raw).expanduser()
    if path.drive.startswith(("\\\\", "//")):
        raise ValueError("Сетевые (UNC) пути к исходникам не поддерживаются")
    if not path.exists() or not path.is_dir():
        raise ValueError("Каталог исходников не найден или не является каталогом")
    return path.resolve()


_URL_IN_REQUIREMENT_RE = re.compile(r"(?:git\+)?[A-Za-z][A-Za-z0-9+.\-]*://\S+")


def _safe_requirement_url(line: str, limit: int = 40) -> str:
    """URL зависимости без учётных данных (user:pass@), query и fragment."""
    match = _URL_IN_REQUIREMENT_RE.search(line)
    raw = match.group(0) if match else line
    is_git = raw.startswith("git+")
    candidate = raw[4:] if is_git else raw
    try:
        parsed = urllib.parse.urlsplit(candidate)
        port = parsed.port
    except ValueError:
        return "URL"
    host = parsed.hostname or ""
    if not host:
        return "URL"
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port else host
    prefix = "git+" if is_git else ""
    safe = f"{prefix}{parsed.scheme}://{netloc}{parsed.path}"
    return safe[:limit]


def _rel(path: Path, root: Path) -> str:
    try:
        rel = path.relative_to(root).as_posix()
    except ValueError:
        rel = path.name
    return rel[:200]


def _fmt_hits(hits: list[str], limit: int = MAX_FINDINGS_PER_RULE) -> tuple[str, int]:
    shown = hits[:limit]
    rest = max(0, len(hits) - limit)
    text = "; ".join(shown)
    if rest:
        text += f" … и ещё {rest}"
    return text, len(hits)


def _rule_applicable(rule_exts: frozenset[str] | None, files: list[Path]) -> bool:
    if rule_exts is None:
        return bool(files)
    return any(p.suffix.lower() in rule_exts for p in files)


def run_source_checks(
    checklist: Checklist,
    source_dir: str | Path,
    *,
    progress: Callable[[int], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Проверяет каталог исходников и возвращает (checks, meta)."""
    root = validate_source_dir(source_dir)

    all_files, walk_truncated = _walk_files(root)
    rel_files = {_rel(p, root) for p in all_files}

    lines_by_file: dict[str, list[str]] = {}
    files_scanned = 0
    skipped_large = 0
    skipped_binary = 0
    bytes_scanned = 0

    for path in all_files:
        rel = _rel(path, root)
        suffix = path.suffix.lower()
        if suffix in SKIP_SUFFIXES or path.name.lower() in LOCK_NAMES:
            continue
        if path.name.lower().endswith((".min.js", ".min.css")):
            continue
        # Потенциально чувствительные файлы не читаем: наличие уже фиксируется ниже.
        if _SECRET_FILE_RE.search(path.name) and not _SECRET_FILE_ALLOW_RE.search(path.name):
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > MAX_SOURCE_FILE_BYTES:
            skipped_large += 1
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:2048]:
            skipped_binary += 1
            continue
        text = data.decode("utf-8", "replace")
        bytes_scanned += len(data)
        lines_by_file[rel] = text.splitlines()
        files_scanned += 1

    has_code = any(p.suffix.lower() in CODE_EXTENSIONS for p in all_files)
    scan_note_parts: list[str] = []
    if walk_truncated:
        scan_note_parts.append(f"лимит {MAX_SOURCE_FILES} файлов")
    if skipped_large:
        scan_note_parts.append(f"пропущено крупных файлов: {skipped_large}")
    scan_note = (" (" + "; ".join(scan_note_parts) + ")") if scan_note_parts else ""

    checks: list[dict[str, Any]] = []
    hits_by_rule: dict[str, list[str]] = {rule.check_id: [] for rule in _RULES}
    for rule in _RULES:
        hits_by_rule[rule.check_id] = []
    secret_hits: dict[str, list[str]] = {rule.check_id: [] for rule in _SECRET_RULES}
    secret_hits[_GENERIC_SECRET_RULE.check_id] = []

    for rel, lines in lines_by_file.items():
        suffix = Path(rel).suffix.lower()
        parts_lower = {part.lower() for part in Path(rel).parts}
        skip_secret = (
            suffix in SECRET_SKIP_SUFFIXES
            or _is_secret_sample_file(Path(rel).name)
            or bool(parts_lower & SECRET_SKIP_DIR_PARTS)
        )
        for lineno, line in enumerate(lines, start=1):
            if len(line) > 4000:
                line = line[:4000]
            for rule in _RULES:
                if rule.extensions is not None and suffix not in rule.extensions:
                    continue
                if any(p.search(line) for p in rule.patterns):
                    # Для секретов не показываем даже фрагмент строки.
                    marker = f"{rel}:{lineno}" if rule.masked else f"{rel}:{lineno} — {rule.description}"
                    hits_by_rule[rule.check_id].append(marker)
            if skip_secret:
                continue
            for srule in _SECRET_RULES:
                if any(p.search(line) for p in srule.patterns):
                    secret_hits[srule.check_id].append(f"{rel}:{lineno} — {srule.description} (значение скрыто)")
            if _generic_secret_hit(line):
                secret_hits[_GENERIC_SECRET_RULE.check_id].append(
                    f"{rel}:{lineno} — имя похоже на секрет (значение скрыто)"
                )

    for rule in _RULES:
        hits = hits_by_rule[rule.check_id]
        applicable = files_scanned > 0 and _rule_applicable(rule.extensions, list(map(Path, lines_by_file)))
        if hits:
            shown, total = _fmt_hits(hits)
            evidence = f"Найдено совпадений: {total}: {shown}.{scan_note}"
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=rule.check_id,
                    section=rule.section,
                    title=rule.title,
                    status=rule.status,
                    severity=rule.severity,
                    evidence=evidence,
                    recommendation=rule.recommendation,
                    item_hint=rule.hint,
                )
            )
        elif not applicable:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=rule.check_id,
                    section=rule.section,
                    title=rule.title,
                    status="manual",
                    severity=rule.severity,
                    evidence="Файлы подходящего типа в каталоге исходников не найдены — проверка не выполнялась.",
                    recommendation="Проверить вручную или указать каталог с исходниками приложения.",
                    item_hint=rule.hint,
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=rule.check_id,
                    section=rule.section,
                    title=rule.title,
                    status="pass",
                    severity=rule.severity,
                    evidence=f"Совпадений правила «{rule.description}» не найдено; просканировано файлов: {files_scanned}{scan_note}.",
                    item_hint=rule.hint,
                )
            )

    scan_truncated_note = scan_note

    all_secret_rules = _SECRET_RULES + (_GENERIC_SECRET_RULE,)
    for srule in all_secret_rules:
        hits = secret_hits[srule.check_id]
        if hits:
            shown, total = _fmt_hits(hits)
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=srule.check_id,
                    section=srule.section,
                    title=srule.title,
                    status=srule.status,
                    severity=srule.severity,
                    evidence=f"Найдено совпадений: {total}: {shown}. Значения не выводятся.{scan_truncated_note}",
                    recommendation=srule.recommendation,
                    item_hint=srule.hint,
                )
            )
        elif files_scanned == 0:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=srule.check_id,
                    section=srule.section,
                    title=srule.title,
                    status="manual",
                    severity=srule.severity,
                    evidence="Текстовые файлы для поиска секретов не найдены или не прочитаны.",
                    recommendation=srule.recommendation,
                    item_hint=srule.hint,
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=srule.check_id,
                    section=srule.section,
                    title=srule.title,
                    status="pass",
                    severity=srule.severity,
                    evidence=f"Совпадений «{srule.description}» не найдено; просканировано файлов: {files_scanned}{scan_truncated_note}.",
                    item_hint=srule.hint,
                )
            )

    # --- Чувствительные файлы в дереве исходников ---
    sensitive_files = sorted(
        rel
        for rel in rel_files
        if _SECRET_FILE_RE.search(Path(rel).name)
        and not _SECRET_FILE_ALLOW_RE.search(Path(rel).name)
        and not (Path(rel).parts and Path(rel).parts[0].lower() in SKIP_DIRS)
    )
    if sensitive_files:
        shown, total = _fmt_hits(sensitive_files)
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-SENSITIVE-FILES-001",
                section=10,
                title="В дереве исходников нет .env, ключей и дампов",
                status="fail",
                severity="high",
                evidence=f"Найдено файлов: {total}: {shown}. Содержимое не читалось и не выводилось.",
                recommendation="Добавить файлы в .gitignore, удалить из индекса и истории git, ротировать возможные секреты, проверить .gitignore на .env.",
                item_hint="Секреты только в переменных окружения",
            )
        )
    elif files_scanned == 0:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-SENSITIVE-FILES-001",
                section=10,
                title="В дереве исходников нет .env, ключей и дампов",
                status="manual",
                severity="high",
                evidence="Текстовые файлы в каталоге не прочитаны — наличие .env, ключей и дампов проверить вручную.",
                recommendation="Убедиться, что .env, приватные ключи, дампы и бэкапы БД отсутствуют в репозитории и исключены .gitignore.",
                item_hint="Секреты только в переменных окружения",
            )
        )
    else:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-SENSITIVE-FILES-001",
                section=10,
                title="В дереве исходников нет .env, ключей и дампов",
                status="pass",
                severity="high",
                evidence="Файлы .env, приватные ключи, дампы и бэкапы БД в просмотренном дереве не найдены.",
                item_hint="Секреты только в переменных окружения",
            )
        )

    # --- .gitignore ---
    env_present = any(Path(rel).name == ".env" for rel in rel_files)
    has_gitignore = ".gitignore" in rel_files
    gitignore_patterns = [
        raw.strip()
        for raw in lines_by_file.get(".gitignore", [])
        if raw.strip() and not raw.strip().startswith(("#", "!"))
    ]
    env_ignored = any(
        pat.rstrip("/") in {".env", ".env*", "*.env", ".env.*", "/.env", "**/.env", "**/.env*"}
        for pat in gitignore_patterns
    )
    if has_gitignore and env_ignored:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-GITIGNORE-001",
                section=10,
                title=".gitignore исключает .env и секреты",
                status="pass",
                severity="medium",
                evidence="В .gitignore есть правило для .env"
                + ("; файл .env в каталоге присутствует (убедиться, что он не в git-истории)." if env_present else "; файл .env в каталоге не найден."),
                recommendation="Проверить, что .gitignore также исключает *.pem, *.key, дампы и бэкапы БД.",
                item_hint="Секреты только в переменных окружения",
            )
        )
    elif has_gitignore:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-GITIGNORE-001",
                section=10,
                title=".gitignore исключает .env и секреты",
                status="fail" if env_present else "warn",
                severity="high" if env_present else "medium",
                evidence=(
                    "В каталоге есть .env, но в .gitignore нет правила для .env."
                    if env_present
                    else "В .gitignore не найдено правило для .env."
                ),
                recommendation="Добавить в .gitignore строки .env, *.pem, *.key, *.sqlite, *.db, *.bak; при наличии .env в git — удалить из индекса и истории, ротировать секреты.",
                item_hint="Секреты только в переменных окружения",
            )
        )
    elif env_present:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-GITIGNORE-001",
                section=10,
                title=".gitignore исключает .env и секреты",
                status="fail",
                severity="high",
                evidence="В каталоге есть .env, но нет .gitignore.",
                recommendation="Создать .gitignore с .env, *.pem, *.key, *.sqlite, *.db, *.bak; проверить, что .env не попал в git.",
                item_hint="Секреты только в переменных окружения",
            )
        )
    else:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-GITIGNORE-001",
                section=10,
                title=".gitignore исключает .env и секреты",
                status="manual",
                severity="medium",
                evidence=".gitignore не найден; .env в каталоге также не найден.",
                recommendation="Если проект ведётся в git — добавить .gitignore с .env, ключами и дампами.",
                item_hint="Секреты только в переменных окружения",
            )
        )

    # --- MAX_CONTENT_LENGTH ---
    py_code_files = [rel for rel in lines_by_file if Path(rel).suffix.lower() == ".py"]
    flask_detected = any(
        re.search(r"(?i)\b(?:from\s+flask\s+import|import\s+flask|Flask\s*\()", text)
        for rel in py_code_files
        for text in ("\n".join(lines_by_file[rel]),)
    )
    max_content_found = any(
        re.search(r"\bMAX_CONTENT_LENGTH\b", "\n".join(lines_by_file[rel])) for rel in py_code_files
    )
    if not flask_detected:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-PY-MAX-CONTENT-001",
                section=7,
                title="Лимит размера тела запроса в приложении",
                status="manual",
                severity="medium",
                evidence="Flask-приложение в исходниках не распознано — лимит загрузки проверить вручную.",
                recommendation="Ограничить размер тела запроса в приложении (Flask MAX_CONTENT_LENGTH) и в nginx (client_max_body_size).",
                item_hint="MAX_CONTENT_LENGTH",
            )
        )
    elif max_content_found:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-PY-MAX-CONTENT-001",
                section=7,
                title="Лимит размера тела запроса в приложении",
                status="pass",
                severity="medium",
                evidence="В коде Flask найден MAX_CONTENT_LENGTH.",
                item_hint="MAX_CONTENT_LENGTH",
            )
        )
    else:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-PY-MAX-CONTENT-001",
                section=7,
                title="Лимит размера тела запроса в приложении",
                status="warn",
                severity="medium",
                evidence="Flask-приложение найдено, но MAX_CONTENT_LENGTH не задан.",
                recommendation="Задать app.config['MAX_CONTENT_LENGTH'] и согласовать с client_max_body_size в nginx.",
                item_hint="MAX_CONTENT_LENGTH",
            )
        )

    # --- Заголовки безопасности в приложении ---
    code_texts = [("\n".join(lines_by_file[r]), r) for r in lines_by_file if Path(r).suffix.lower() in CODE_EXTENSIONS]
    if not code_texts:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-HDR-APP-001",
                section=5,
                title="Заголовки безопасности ставятся в приложении",
                status="manual",
                severity="medium",
                evidence="Исходный код приложения не найден — проверить, что заголовки выставляются приложением, а не только nginx.",
                recommendation="Выставлять CSP, X-Content-Type-Options, X-Frame-Options/frame-ancestors, Referrer-Policy в приложении (after_request/middleware).",
                item_hint="Заголовки безопасности ставятся в приложении",
            )
        )
    else:
        combined = "\n".join(text for text, _ in code_texts)
        has_csp = bool(re.search(r"(?i)Content-Security-Policy", combined))
        has_xcto = bool(re.search(r"(?i)X-Content-Type-Options", combined))
        has_xfo = bool(re.search(r"(?i)(?:X-Frame-Options|frame-ancestors)", combined))
        found = [name for name, ok in (("CSP", has_csp), ("X-Content-Type-Options", has_xcto), ("X-Frame-Options/frame-ancestors", has_xfo)) if ok]
        if has_csp and has_xcto and has_xfo:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="SRC-HDR-APP-001",
                    section=5,
                    title="Заголовки безопасности ставятся в приложении",
                    status="pass",
                    severity="medium",
                    evidence="В коде приложения найдены CSP, X-Content-Type-Options и X-Frame-Options/frame-ancestors.",
                    item_hint="Заголовки безопасности ставятся в приложении",
                )
            )
        else:
            missing = [name for name, ok in (("CSP", has_csp), ("X-Content-Type-Options", has_xcto), ("X-Frame-Options/frame-ancestors", has_xfo)) if not ok]
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="SRC-HDR-APP-001",
                    section=5,
                    title="Заголовки безопасности ставятся в приложении",
                    status="warn",
                    severity="medium",
                    evidence="В коде приложения не найдены: " + ", ".join(missing) + ".",
                    recommendation="Выставлять заголовки централизованно в приложении (after_request/middleware), чтобы они работали и без nginx; не дублировать в nginx.",
                    item_hint="Заголовки безопасности ставятся в приложении",
                )
            )

    # --- Зависимости ---
    req_files = sorted(
        rel for rel in rel_files
        if re.fullmatch(r"(?i)requirements(?:[-_.][A-Za-z0-9]+)?\.txt", Path(rel).name)
    )
    manifest_files = [
        rel for rel in sorted(rel_files)
        if Path(rel).name.lower() in {"requirements.txt", "pyproject.toml", "package.json", "pipfile", "environment.yml"}
    ]
    if req_files:
        unpinned: list[str] = []
        checked_reqs = 0
        for rel in req_files:
            for raw in lines_by_file.get(rel, []):
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith(("-", "--")):
                    continue
                if "://" in line or line.startswith(("git+", "http")):
                    unpinned.append(_safe_requirement_url(line))
                    checked_reqs += 1
                    continue
                requirement = line.split(";", 1)[0].strip()
                name_match = re.match(r"([A-Za-z0-9_.\-\[\]]+)", requirement)
                name = name_match.group(1) if name_match else requirement[:40]
                checked_reqs += 1
                if "==" not in requirement or "*" in requirement:
                    unpinned.append(name)
        if unpinned:
            shown, total = _fmt_hits(unpinned)
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="SRC-REQ-PIN-001",
                    section=15,
                    title="Зависимости закреплены точными версиями",
                    status="warn",
                    severity="medium",
                    evidence=f"Без точной версии (==): {total} из {checked_reqs}: {shown}.",
                    recommendation="Закрепить версии (==) и использовать lock-файл с хешами; обновления — через Dependabot/Renovate.",
                    item_hint="Зависимости закреплены точными версиями",
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="SRC-REQ-PIN-001",
                    section=15,
                    title="Зависимости закреплены точными версиями",
                    status="pass",
                    severity="medium",
                    evidence=f"Все требования в {len(req_files)} requirements-файлах закреплены через == (проверено строк: {checked_reqs}).",
                    item_hint="Зависимости закреплены точными версиями",
                )
            )
    elif manifest_files:
        has_lock = any(Path(rel).name.lower() in LOCK_NAMES for rel in rel_files)
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-REQ-PIN-001",
                section=15,
                title="Зависимости закреплены точными версиями",
                status="pass" if has_lock else "manual",
                severity="medium",
                evidence=("Найден lock-файл зависимостей." if has_lock else f"Найдены манифесты ({', '.join(manifest_files[:5])}), но без requirements.txt/lock — проверить фиксацию версий вручную."),
                item_hint="Зависимости закреплены точными версиями",
            )
        )
    else:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-REQ-PIN-001",
                section=15,
                title="Зависимости закреплены точными версиями",
                status="manual",
                severity="medium",
                evidence="Файлы зависимостей (requirements.txt, package.json, lock-файлы) не найдены.",
                recommendation="Хранить зависимости и lock-файл в репозитории; закрепить версии.",
                item_hint="Зависимости закреплены точными версиями",
            )
        )

    # --- CI: actions pinned by SHA ---
    workflow_files = sorted(
        rel for rel in rel_files
        if re.match(r"(?i)^\.(?:github|gitverse)/workflows/[^/]+\.ya?ml$", rel)
    )
    if not workflow_files:
        checks.append(
            make_check(
                checklist=checklist,
                check_id="SRC-CI-PIN-001",
                section=15,
                title="Действия CI закреплены полным SHA",
                status="manual",
                severity="high",
                evidence="Workflow-файлы CI в каталоге исходников не найдены.",
                recommendation="Для каждого uses: в CI указывать полный 40-символьный SHA коммита, а не тег/ветку; токен workflow — с минимальными правами.",
                item_hint="Действия CI закреплены полным SHA",
            )
        )
    else:
        unpinned_refs: list[str] = []
        seen_uses: set[str] = set()
        for rel in workflow_files:
            for lineno, line in enumerate(lines_by_file.get(rel, []), start=1):
                m = re.search(r"(?i)\buses\s*:\s*['\"]?([^@\s'\"]+)@([^\s'\"]+)", line)
                if not m:
                    continue
                action, ref = m.group(1), m.group(2)
                if action.startswith("./"):
                    continue
                if not re.fullmatch(r"[0-9a-fA-F]{40}", ref):
                    key = f"{action}@{ref}"
                    if key not in seen_uses:
                        seen_uses.add(key)
                        unpinned_refs.append(f"{rel}:{lineno} ({action}@{ref[:24]})")
        if unpinned_refs:
            shown, total = _fmt_hits(unpinned_refs)
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="SRC-CI-PIN-001",
                    section=15,
                    title="Действия CI закреплены полным SHA",
                    status="warn",
                    severity="high",
                    evidence=f"Не закреплены полным SHA: {total}: {shown}.",
                    recommendation="Заменить тег/ветку на полный SHA коммита; включить Dependabot для обновления actions; ограничить permissions workflow.",
                    item_hint="Действия CI закреплены полным SHA",
                )
            )
        else:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id="SRC-CI-PIN-001",
                    section=15,
                    title="Действия CI закреплены полным SHA",
                    status="pass",
                    severity="high",
                    evidence=f"Проверено workflow-файлов: {len(workflow_files)}; все uses: с внешними действиями закреплены полным SHA.",
                    item_hint="Действия CI закреплены полным SHA",
                )
            )

    # --- nginx-конфиги ---
    nginx_files = sorted(
        rel for rel in lines_by_file
        if Path(rel).suffix.lower() == ".conf"
        or Path(rel).name.lower() in {"nginx.conf", "nginx.conf.template"}
        or ("nginx" in Path(rel).name.lower() and Path(rel).suffix.lower() in {".conf", ".template", ".cfg"})
    )
    nginx_files = [
        rel for rel in nginx_files
        if re.search(r"(?i)\b(?:server|location|http)\s*\{|\bserver_tokens\b|\bproxy_pass\b", "\n".join(lines_by_file[rel]))
    ]
    nginx_text = "\n".join("\n".join(lines_by_file[rel]) for rel in nginx_files)

    def nginx_check(
        check_id: str, title: str, hint: str, severity: str, ok: bool, found_msg: str,
        missing_msg: str, recommendation: str,
    ) -> None:
        if not nginx_files:
            checks.append(
                make_check(
                    checklist=checklist,
                    check_id=check_id,
                    section=11 if hint not in ("client_max_body_size", "MAX_CONTENT_LENGTH") else 7,
                    title=title,
                    status="manual",
                    severity=severity,
                    evidence="nginx-конфиг в каталоге исходников не найден — проверить на сервере.",
                    recommendation=recommendation,
                    item_hint=hint,
                )
            )
            return
        checks.append(
            make_check(
                checklist=checklist,
                check_id=check_id,
                section=11 if hint != "client_max_body_size" else 7,
                title=title,
                status="pass" if ok else ("fail" if check_id == "SRC-NGINX-AUTOINDEX-001" else "warn"),
                severity=severity,
                evidence=found_msg if ok else missing_msg,
                recommendation="" if ok else recommendation,
                item_hint=hint,
            )
        )

    nginx_check(
        "SRC-NGINX-TOKENS-001", "nginx скрывает версию (server_tokens off)", "server_tokens off", "low",
        bool(re.search(r"(?i)\bserver_tokens\s+off\s*;", nginx_text)),
        "В nginx-конфиге найден server_tokens off;",
        "В nginx-конфиге не найден server_tokens off;",
        "Добавить server_tokens off; в блок http/server.",
    )
    nginx_check(
        "SRC-NGINX-LIMITS-001", "nginx ограничивает частоту запросов (limit_req)", "limit_req", "low",
        bool(re.search(r"(?i)\blimit_req(?:_zone)?\b", nginx_text)),
        "В nginx-конфиге найден limit_req;",
        "В nginx-конфиге не найден limit_req;",
        "Настроить limit_req_zone и limit_req для чувствительных маршрутов (вход, регистрация, API).",
    )
    nginx_check(
        "SRC-NGINX-BODY-001", "nginx ограничивает размер тела запроса (client_max_body_size)", "client_max_body_size", "medium",
        bool(re.search(r"(?i)\bclient_max_body_size\b", nginx_text)),
        "В nginx-конфиге найден client_max_body_size;",
        "В nginx-конфиге не найден client_max_body_size;",
        "Задать client_max_body_size под реальные нужды загрузки и согласовать с MAX_CONTENT_LENGTH в приложении.",
    )
    autoindex_on = bool(re.search(r"(?i)\bautoindex\s+on\s*;", nginx_text))
    nginx_check(
        "SRC-NGINX-AUTOINDEX-001", "nginx не включает листинг каталогов", "запрещён листинг каталогов", "medium",
        not autoindex_on,
        "autoindex on не обнаружен;",
        "В nginx-конфиге включён autoindex on;",
        "Отключить autoindex; закрыть доступ к .git, .env, бэкапам и конфигам (location ~ /\\. { deny all; }).",
    )

    if progress:
        try:
            progress(len(checks))
        except Exception:
            pass

    file_types: dict[str, int] = {}
    for path in all_files:
        ext = path.suffix.lower() or "(без расширения)"
        file_types[ext] = file_types.get(ext, 0) + 1
    top_types = dict(sorted(file_types.items(), key=lambda kv: (-kv[1], kv[0]))[:8])

    meta = {
        "provided": True,
        "files_total": len(all_files),
        "files_scanned": files_scanned,
        "skipped_large": skipped_large,
        "skipped_binary": skipped_binary,
        "walk_truncated": walk_truncated,
        "bytes_scanned": bytes_scanned,
        "file_types": top_types,
        "has_code": has_code,
    }
    return checks, meta
