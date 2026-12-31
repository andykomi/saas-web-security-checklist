"""Хранилище аудитов в SQLite (локальный сервис, один пользователь)."""

from __future__ import annotations

import json
import re
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

AUDIT_ID_RE = re.compile(r"^[0-9a-z-]{8,40}\Z")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    target_url TEXT NOT NULL,
    source_provided INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 0,
    authorized INTEGER NOT NULL DEFAULT 0,
    timeout REAL NOT NULL,
    status TEXT NOT NULL,
    progress INTEGER NOT NULL DEFAULT 0,
    progress_label TEXT NOT NULL DEFAULT '',
    result_json TEXT,
    summary_json TEXT,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_audits_created ON audits (created_at DESC);
"""


def new_audit_id() -> str:
    now = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    return f"{now}-{secrets.token_hex(4)}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _clean_error(text: Any, limit: int = 500) -> str:
    value = re.sub(r"\s+", " ", str(text or "")).strip()
    return value[:limit]


class AuditStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)
            conn.commit()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA foreign_keys=ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------ create

    def create_audit(
        self,
        audit_id: str,
        *,
        target_url: str,
        source_provided: bool,
        active: bool,
        authorized: bool,
        timeout: float,
    ) -> str:
        if not AUDIT_ID_RE.match(audit_id):
            raise ValueError("invalid audit id")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audits (id, created_at, target_url, source_provided, active, authorized,
                                    timeout, status, progress, progress_label)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'queued', 0, 'В очереди')
                """,
                (
                    audit_id,
                    _utc_now(),
                    target_url,
                    int(bool(source_provided)),
                    int(bool(active)),
                    int(bool(authorized)),
                    float(timeout),
                ),
            )
            conn.commit()
        return audit_id

    # ----------------------------------------------------------------- progress

    def set_progress(self, audit_id: str, progress: int, label: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE audits SET status='running', progress=?, progress_label=? WHERE id=? AND status IN ('queued','running')",
                (max(0, min(100, int(progress))), _clean_error(label, 120), audit_id),
            )
            conn.commit()

    def complete(self, audit_id: str, result: dict[str, Any]) -> None:
        summary = {
            "summary": result.get("summary"),
            "coverage": result.get("coverage"),
            "duration_ms": result.get("duration_ms"),
        }
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE audits
                SET status='done', progress=100, progress_label='Готово', result_json=?, summary_json=?, error=NULL
                WHERE id=?
                """,
                (
                    json.dumps(result, ensure_ascii=False),
                    json.dumps(summary, ensure_ascii=False),
                    audit_id,
                ),
            )
            conn.commit()

    def fail(self, audit_id: str, error: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE audits SET status='error', progress_label='Ошибка', error=? WHERE id=?",
                (_clean_error(error), audit_id),
            )
            conn.commit()

    def mark_stale(self) -> int:
        """Незавершённые задания после перезапуска сервиса помечаются ошибкой."""
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE audits
                SET status='error', progress_label='Прервано',
                    error='Проверка прервана перезапуском сервиса. Запустите аудит повторно.'
                WHERE status IN ('queued', 'running')
                """
            )
            conn.commit()
            return int(cur.rowcount or 0)

    # -------------------------------------------------------------------- read

    def _row_to_meta(self, row: sqlite3.Row) -> dict[str, Any]:
        summary = None
        if row["summary_json"]:
            try:
                summary = json.loads(row["summary_json"])
            except (ValueError, TypeError):
                summary = None
        return {
            "id": row["id"],
            "created_at": row["created_at"],
            "target_url": row["target_url"],
            "source_provided": bool(row["source_provided"]),
            "active": bool(row["active"]),
            "authorized": bool(row["authorized"]),
            "timeout": row["timeout"],
            "status": row["status"],
            "progress": row["progress"],
            "progress_label": row["progress_label"],
            "summary": summary.get("summary") if isinstance(summary, dict) else None,
            "coverage": summary.get("coverage") if isinstance(summary, dict) else None,
            "error": row["error"],
        }

    def get_audit(self, audit_id: str) -> dict[str, Any] | None:
        if not AUDIT_ID_RE.match(audit_id or ""):
            return None
        row = None
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM audits WHERE id=?", (audit_id,)).fetchone()
        if row is None:
            return None
        meta = self._row_to_meta(row)
        result = None
        if row["result_json"]:
            try:
                result = json.loads(row["result_json"])
            except (ValueError, TypeError):
                result = None
                if meta["status"] == "done":
                    meta["status"] = "error"
                    meta["error"] = "Сохранённый результат повреждён"
        meta["result"] = result
        return meta

    def list_audits(self, limit: int = 50) -> list[dict[str, Any]]:
        limit = max(1, min(200, int(limit)))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM audits ORDER BY created_at DESC, rowid DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_meta(row) for row in rows]
