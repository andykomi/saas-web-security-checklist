"""Общие модели результатов проверки."""

from __future__ import annotations

from typing import Any

from .checklist import Checklist

STATUSES = ("pass", "fail", "warn", "manual", "error")
SEVERITIES = ("critical", "high", "medium", "low", "info")
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

STATUS_LABELS = {
    "pass": "Пройдено",
    "fail": "Замечание",
    "warn": "Предупреждение",
    "manual": "Вручную",
    "error": "Ошибка проверки",
}
SEVERITY_LABELS = {
    "critical": "критично",
    "high": "высокий",
    "medium": "средний",
    "low": "низкий",
    "info": "информация",
}


def make_check(
    *,
    checklist: Checklist,
    check_id: str,
    section: int,
    title: str,
    status: str,
    severity: str = "info",
    evidence: str = "",
    recommendation: str = "",
    item_hint: str | None = None,
    item_id: str | None = None,
    reference: str = "",
) -> dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"unknown status: {status}")
    if severity not in SEVERITIES:
        raise ValueError(f"unknown severity: {severity}")

    sec = checklist.get_section(section)
    if item_id:
        item = checklist.get_item(item_id)
    else:
        item = checklist.find_item(section, item_hint) if item_hint else None
    return {
        "id": check_id,
        "section": section,
        "section_title": sec.title if sec else f"Раздел {section}",
        "item_id": item.id if item else None,
        "item_text": item.text if item else None,
        "item_level": item.level if item else None,
        "title": title,
        "status": status,
        "severity": severity,
        "automated": True,
        "evidence": evidence,
        "recommendation": recommendation,
        "reference": reference or f"CHECKLIST.md, раздел {section}",
    }


LEVEL_KEYS = ("MVP", "Growth", "unlabeled")


def _level_key(level: Any) -> str:
    return level if level in ("MVP", "Growth") else "unlabeled"


def _pass_rate(passed: int, graded: int) -> float | None:
    return round(100.0 * passed / graded, 1) if graded else None


def _level_summary(counts: dict[str, int]) -> dict[str, Any]:
    graded = counts["pass"] + counts["fail"] + counts["warn"]
    return {
        "total": sum(counts.values()),
        "pass": counts["pass"],
        "fail": counts["fail"],
        "warn": counts["warn"],
        "manual": counts["manual"],
        "error": counts["error"],
        "pass_rate_pct": _pass_rate(counts["pass"], graded),
    }


def summarize(checks: list[dict[str, Any]], checklist: Checklist) -> dict[str, Any]:
    counts = {status: 0 for status in STATUSES}
    by_severity = {sev: 0 for sev in SEVERITIES}
    by_level_counts = {
        key: {status: 0 for status in STATUSES} for key in LEVEL_KEYS
    }
    for check in checks:
        status = check["status"]
        counts[status] = counts.get(status, 0) + 1
        level_key = _level_key(check.get("item_level"))
        by_level_counts[level_key][status] = by_level_counts[level_key].get(status, 0) + 1
        if status in ("fail", "warn"):
            sev = check.get("severity", "info")
            by_severity[sev] = by_severity.get(sev, 0) + 1

    graded_checks = [c for c in checks if c["status"] in ("pass", "fail", "warn")]
    # Основная доля пройденных не учитывает пункты [Growth]: их относят к усилению,
    # а не к обязательному минимуму запуска.
    primary_graded = [c for c in graded_checks if _level_key(c.get("item_level")) != "Growth"]
    primary_passed = sum(1 for c in primary_graded if c["status"] == "pass")
    pass_rate = _pass_rate(primary_passed, len(primary_graded))
    pass_rate_all = _pass_rate(counts["pass"], len(graded_checks))
    return {
        "total": len(checks),
        "pass": counts["pass"],
        "fail": counts["fail"],
        "warn": counts["warn"],
        "manual": counts["manual"],
        "error": counts["error"],
        "by_severity": by_severity,
        "by_level": {
            key: _level_summary(by_level_counts[key]) for key in LEVEL_KEYS
        },
        "pass_rate_pct": pass_rate,
        "pass_rate_all_pct": pass_rate_all,
        "checklist_version": checklist.version,
        "checklist_items": checklist.total_items,
        "checklist_sections": len(checklist.sections),
    }
