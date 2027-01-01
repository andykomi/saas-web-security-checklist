"""Оркестрация аудита: веб-проверки, исходники, ручные пункты, покрытие."""

from __future__ import annotations

import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .automation import apply_automation
from .checklist import Checklist
from .checks_source import run_source_checks, validate_source_dir
from .checks_web import public_target_url, run_web_checks, validate_target_url
from .config import DEFAULT_TIMEOUT, MAX_TIMEOUT, MIN_TIMEOUT
from .models import make_check, summarize
from .remediation import apply_remediation
from .web_policy import clean_value

ProgressCallback = Callable[[int, str], None]

DISCLAIMER = (
    "Отчёт подготовлен локальным инструментом проверки по чек-листу SaaS Web Security Checklist "
    "и не является сертификацией, аудиторским заключением или гарантией отсутствия уязвимостей. "
    "Автоматические проверки покрывают только часть пунктов; оставшиеся пункты требуют ручной "
    "проверки и подтверждения доказательствами. Инструмент не эксплуатирует уязвимости. "
    "Активные проверки выполняются только при явном подтверждении авторизации владельца."
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _validate_timeout(timeout: Any) -> float:
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("Таймаут должен быть числом") from exc
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("Таймаут должен быть числом")
    if not (MIN_TIMEOUT <= value <= MAX_TIMEOUT):
        raise ValueError(
            f"Таймаут должен быть в диапазоне от {MIN_TIMEOUT:g} до {MAX_TIMEOUT:g} секунд"
        )
    return value


def _coverage(checklist: Checklist, checks: list[dict[str, Any]]) -> dict[str, Any]:
    checking_statuses = {"pass", "fail", "warn", "error"}
    automated_sections: set[int] = set()
    referenced: set[str] = set()
    automated_items: set[str] = set()
    for check in checks:
        sec = check.get("section")
        status = check.get("status")
        if sec and status in checking_statuses:
            automated_sections.add(int(sec))
        item_id = check.get("item_id")
        if not item_id:
            continue
        if status in checking_statuses:
            referenced.add(item_id)
            automated_items.add(item_id)
        elif status == "manual" and check.get("automated"):
            # Ручной результат автоматической проверки (например, нет cookie на главной)
            # указывает на конкретный пункт, но не считается автоматически закрытым.
            referenced.add(item_id)

    sections_total = len(checklist.sections)
    manual_only = [
        s.number for s in checklist.sections if s.number not in automated_sections
    ]
    total_items = checklist.total_items
    all_items = [item for section in checklist.sections for item in section.items]
    levels: dict[str, dict[str, Any]] = {}
    for key in ("MVP", "Growth", "unlabeled"):
        if key == "unlabeled":
            subset = [item for item in all_items if item.level not in ("MVP", "Growth")]
        else:
            subset = [item for item in all_items if item.level == key]
        level_total = len(subset)
        level_referenced = sum(1 for item in subset if item.id in referenced)
        level_automated = sum(1 for item in subset if item.id in automated_items)
        levels[key] = {
            "items_total": level_total,
            "items_referenced": level_referenced,
            "items_automated": level_automated,
            "manual_items_remaining": max(0, level_total - level_referenced),
            "items_covered_pct": (
                round(100.0 * level_referenced / level_total, 1) if level_total else 0.0
            ),
        }
    return {
        "items_total": total_items,
        "items_referenced": len(referenced),
        "items_automated": len(automated_items),
        "manual_items_remaining": max(0, total_items - len(referenced)),
        "items_covered_pct": round(100.0 * len(referenced) / total_items, 1) if total_items else 0.0,
        "levels": levels,
        "sections_total": sections_total,
        "sections_with_automated_results": sorted(automated_sections),
        "sections_automated_count": len(automated_sections),
        "sections_manual_only": manual_only,
        "sections_manual_only_count": len(manual_only),
    }


def run_audit(
    checklist: Checklist,
    target_url: str,
    *,
    source_dir: str | Path | None = None,
    active_checks: bool = False,
    authorized: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    progress: ProgressCallback | None = None,
) -> dict[str, Any]:
    """Выполняет аудит и возвращает сериализуемый результат (dict)."""
    if active_checks and not authorized:
        raise ValueError(
            "Активные проверки разрешены только при явном подтверждении авторизации (authorized=true)."
        )
    if authorized and not active_checks:
        # Разрешение есть, но активные проверки не запрошены — это нормально.
        pass
    timeout_value = _validate_timeout(timeout)
    normalized_url = validate_target_url(target_url)
    parsed = urllib.parse.urlsplit(normalized_url)
    public_url = public_target_url(normalized_url)
    host = (parsed.hostname or "").lower()

    source_path: Path | None = None
    if source_dir is not None and str(source_dir).strip():
        source_path = validate_source_dir(source_dir)

    started = time.monotonic()

    def report(percent: int, label: str) -> None:
        if progress is None:
            return
        try:
            progress(max(0, min(99, int(percent))), label)
        except Exception:
            pass

    checks: list[dict[str, Any]] = []
    report(3, "Проверка доступности и HTTP/TLS/заголовков")
    try:
        web_checks = run_web_checks(
            checklist,
            normalized_url,
            timeout=timeout_value,
            active_checks=active_checks,
            progress=lambda n: report(min(58, 5 + n // 2), "Веб-проверки и DNS"),
        )
    except Exception as exc:  # noqa: BLE001 - отчёт должен остаться пригодным
        # Вход уже провалидирован выше; внутренние ошибки не должны ронять аудит.
        web_checks = [
            make_check(
                checklist=checklist,
                check_id="WEB-RUNTIME-001",
                section=11,
                title="Веб-проверки выполнены",
                status="error",
                severity="high",
                evidence="Внутренняя ошибка веб-проверок: " + clean_value(type(exc).__name__ + ": " + str(exc), 200),
                recommendation="Повторить проверку; при повторении сообщить разработчику инструмента.",
                item_hint="HTTPS обязателен",
            )
        ]
    checks.extend(web_checks)

    source_meta: dict[str, Any] = {"provided": False}
    if source_path is not None:
        report(60, "Статические проверки исходников")
        try:
            source_checks, source_meta = run_source_checks(
                checklist,
                source_path,
                progress=lambda n: report(min(94, 60 + n), "Анализ исходников"),
            )
        except Exception as exc:  # noqa: BLE001
            source_checks = [
                make_check(
                    checklist=checklist,
                    check_id="SRC-RUNTIME-001",
                    section=15,
                    title="Статические проверки исходников выполнены",
                    status="error",
                    severity="medium",
                    evidence="Внутренняя ошибка статического анализа: " + clean_value(type(exc).__name__ + ": " + str(exc), 200),
                    recommendation="Повторить проверку с корректным каталогом исходников.",
                    item_hint="Зависимости закреплены точными версиями",
                )
            ]
        checks.extend(source_checks)
        source_meta = dict(source_meta)
        source_meta["provided"] = True

    # Разделы без автоматических проверок получают явный ручной пункт.
    present_sections = {int(c["section"]) for c in checks if c.get("section")}
    report(96, "Формирование покрытия и ручных пунктов")
    for section in checklist.sections:
        if section.number in present_sections:
            continue
        checks.append(
            make_check(
                checklist=checklist,
                check_id=f"MANUAL-S{section.number:02d}",
                section=section.number,
                title=f"Ручная проверка раздела {section.number}: {section.title}",
                status="manual",
                severity="info",
                evidence="Для раздела нет автоматических проверок; пункты проверяются вручную.",
                recommendation="Пройти по пунктам раздела CHECKLIST.md вручную и сохранить доказательства.",
            )
        )

    # Варианты исправления для замечаний/предупреждений и пояснения с
    # вариантами автоматизации для ручных пунктов.
    apply_remediation(checks)
    apply_automation(checks)

    summary = summarize(checks, checklist)
    coverage = _coverage(checklist, checks)
    duration_ms = int((time.monotonic() - started) * 1000)
    report(100, "Готово")

    result: dict[str, Any] = {
        "schema_version": 1,
        "tool": {"name": "SaaS Web Security Checklist local checker", "version": __version__},
        "created_at": _utc_now(),
        "duration_ms": duration_ms,
        "target": {
            "url": public_url,
            "host": host,
            "active_checks": bool(active_checks),
            "authorized": bool(authorized),
        },
        "source": source_meta,
        "options": {
            "timeout_seconds": timeout_value,
            "active_checks": bool(active_checks),
            "authorized": bool(authorized),
            "source_provided": bool(source_path is not None),
        },
        "checklist": checklist.summary(),
        "summary": summary,
        "coverage": coverage,
        "checks": checks,
        "disclaimer": DISCLAIMER,
    }
    return result
