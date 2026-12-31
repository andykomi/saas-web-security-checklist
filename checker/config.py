"""Настройки локального сервиса проверки."""

from __future__ import annotations

import os
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
CHECKLIST_PATH = REPO_ROOT / "CHECKLIST.md"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
DEFAULT_TIMEOUT = 8.0
MIN_TIMEOUT = 3.0
MAX_TIMEOUT = 30.0

MAX_BODY_BYTES = 512 * 1024
MAX_REDIRECTS = 5
MAX_RESPONSE_SECONDS = 45.0

MAX_SOURCE_FILES = 2000
MAX_SOURCE_FILE_BYTES = 512 * 1024
MAX_FINDINGS_PER_RULE = 10

MAX_PENDING_JOBS = 8
MAX_WORKERS = 2

SENSITIVE_PATHS = ("/.env", "/.git/HEAD", "/server-status")

# Пути, которые нельзя читать даже локальному инструменту: метаданные облака.
BLOCKED_HOSTNAMES = {
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "metadata",
}


def default_data_dir() -> Path:
    value = os.environ.get("CHECKER_DATA_DIR")
    if value:
        return Path(value).expanduser().resolve()
    return REPO_ROOT / "checker_data"


def default_doh_url() -> str:
    return os.environ.get(
        "CHECKER_DOH_URL", "https://cloudflare-dns.com/dns-query"
    )
