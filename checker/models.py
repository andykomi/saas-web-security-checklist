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
        "title": title,
        "status": status,
        "severity": severity,
        "automated": True,
        "evidence": evidence,
        "recommendation": recommendation,
        "reference": reference or f"CHECKLIST.md, раздел {section}",
    }


def summarize(checks: list[dict[str, Any]], checklist: Checklist) -> dict[str, Any]:
    counts = {status: 0 for status in STATUSES}
    by_severity = {sev: 0 for sev in SEVERITIES}
    for check in checks:
        counts[check["status"]] = counts.get(check["status"], 0) + 1
        if check["status"] in ("fail", "warn"):
            sev = check.get("severity", "info")
            by_severity[sev] = by_severity.get(sev, 0) + 1

    graded = counts["pass"] + counts["fail"] + counts["warn"]
    pass_rate = round(100.0 * counts["pass"] / graded, 1) if graded else None
    return {
        "total": len(checks),
        "pass": counts["pass"],
        "fail": counts["fail"],
        "warn": counts["warn"],
        "manual": counts["manual"],
        "error": counts["error"],
        "by_severity": by_severity,
        "pass_rate_pct": pass_rate,
        "checklist_version": checklist.version,
        "checklist_items": checklist.total_items,
        "checklist_sections": len(checklist.sections),
    }
