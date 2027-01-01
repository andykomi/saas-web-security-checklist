"""Формирование отчётов: Markdown и JSON."""

from __future__ import annotations

import json
from typing import Any

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")
SEVERITY_LABELS = {
    "critical": "критично",
    "high": "высокий",
    "medium": "средний",
    "low": "низкий",
    "info": "информация",
}
STATUS_LABELS = {
    "pass": "пройдено",
    "fail": "замечание",
    "warn": "предупреждение",
    "manual": "вручную",
    "error": "ошибка проверки",
}


def _clean(value: Any, *, table: bool = False, limit: int = 2000) -> str:
    """Обезвреживает динамический текст для Markdown."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = " ".join(text.split())
    text = (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )
    # Экранируем Markdown-разметку, чтобы из заголовков/доказательств нельзя было
    # инъецировать ссылки, выделение или код.
    text = text.replace("\\", "\\\\")
    for char in ("`", "*", "_", "[", "]"):
        text = text.replace(char, "\\" + char)
    if table:
        text = text.replace("|", "\\|")
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


def _code(value: Any, *, table: bool = False, limit: int = 120) -> str:
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("`", "'")
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    if table:
        text = text.replace("|", "\\|")
    return f"`{text}`"


def _sorted_findings(checks: list[dict[str, Any]]) -> list[dict[str, Any]]:
    def key(check: dict[str, Any]) -> tuple[int, str]:
        sev = check.get("severity", "info")
        rank = SEVERITY_ORDER.index(sev) if sev in SEVERITY_ORDER else len(SEVERITY_ORDER)
        return (rank, str(check.get("id", "")))

    return sorted(
        (c for c in checks if c.get("status") in ("fail", "warn")), key=key
    )


LEVEL_BADGES = {"MVP": "`[MVP]`", "Growth": "`[Growth]`"}


def _level_badge(level: Any) -> str:
    return LEVEL_BADGES.get(level if isinstance(level, str) else "", "")


def _item_line(check: dict[str, Any]) -> str:
    item_id = check.get("item_id")
    item_text = check.get("item_text")
    badge = _level_badge(check.get("item_level"))
    prefix = f"{badge} " if badge else ""
    if item_id and item_text:
        return f"{prefix}{_clean(item_id)} — {_clean(item_text, limit=500)}"
    if item_id:
        return f"{prefix}{_clean(item_id)}"
    return "пункт не сопоставлен (проверить вручную)"


def build_markdown(result: dict[str, Any], *, report_id: str | None = None) -> str:
    tool = result.get("tool", {})
    target = result.get("target", {})
    options = result.get("options", {})
    checklist = result.get("checklist", {})
    summary = result.get("summary", {})
    coverage = result.get("coverage", {})
    source = result.get("source", {})
    checks: list[dict[str, Any]] = result.get("checks", [])

    lines: list[str] = []
    out = lines.append

    out("# Отчёт о проверке безопасности сайта")
    out("")
    if report_id:
        out(f"- **Идентификатор отчёта:** {_code(report_id)}")
    out(f"- **Цель:** {_code(target.get('url', ''), limit=300)}")
    out(f"- **Дата проверки (UTC):** {_clean(result.get('created_at', ''))}")
    out(
        f"- **Инструмент:** {_clean(tool.get('name', ''))} {_clean(tool.get('version', ''))}"
    )
    out(
        f"- **Чек-лист:** SaaS Web Security Checklist v{_clean(checklist.get('version', ''))} "
        f"({_clean(checklist.get('sections', ''))} разделов, {_clean(checklist.get('items', ''))} пунктов)"
    )
    out(f"- **Длительность:** {_clean(result.get('duration_ms', ''))} мс")
    out(
        "- **Режим:** "
        + ("активные проверки включены" if target.get("active_checks") else "только пассивные проверки")
        + ("; авторизация подтверждена" if target.get("authorized") else "; активные проверки не выполнялись")
    )
    if options.get("source_provided"):
        out(
            "- **Исходники:** просканировано файлов "
            f"{_clean(source.get('files_scanned', 0))} из {_clean(source.get('files_total', 0))}"
            + (f" (байт: {_clean(source.get('bytes_scanned', 0))})" if source.get("files_scanned") else "")
            + (
                " (достигнут лимит файлов: обход дерева остановлен, часть файлов не проверена)"
                if source.get("walk_truncated")
                else ""
            )
        )
    else:
        out("- **Исходники:** не переданы (проверялся только внешний периметр)")
    out("")
    out(f"> {_clean(result.get('disclaimer', ''), limit=1200)}")
    out("")

    # --- Сводка ---
    out("## Сводка")
    out("")
    out("| Показатель | Значение |")
    out("|---|---|")
    out(f"| Всего проверок | {_clean(summary.get('total', 0))} |")
    out(f"| Пройдено | {_clean(summary.get('pass', 0))} |")
    out(f"| Замечаний (fail) | {_clean(summary.get('fail', 0))} |")
    out(f"| Предупреждений (warn) | {_clean(summary.get('warn', 0))} |")
    out(f"| Требуют ручной проверки | {_clean(summary.get('manual', 0))} |")
    out(f"| Ошибок выполнения проверок | {_clean(summary.get('error', 0))} |")
    pass_rate = summary.get("pass_rate_pct")
    out(
        "| Доля пройденных среди автоматически оценённых (без `[Growth]`) | "
        + (f"{_clean(pass_rate)}% |" if pass_rate is not None else "н/д |")
    )
    pass_rate_all = summary.get("pass_rate_all_pct")
    if pass_rate_all is not None:
        out(
            "| Доля пройденных по всем автоматическим проверкам (включая `[Growth]`) | "
            f"{_clean(pass_rate_all)}% |"
        )
    out("")
    by_sev = summary.get("by_severity", {})
    if any(by_sev.get(s, 0) for s in SEVERITY_ORDER):
        out("Замечания и предупреждения по важности: " + ", ".join(
            f"{SEVERITY_LABELS[s]} — {by_sev.get(s, 0)}" for s in SEVERITY_ORDER
        ) + ".")
        out("")
    by_level = summary.get("by_level") or {}
    level_parts: list[str] = []
    for key, label in (("MVP", "[MVP]"), ("Growth", "[Growth]")):
        block = by_level.get(key)
        if not block or not block.get("total"):
            continue
        rate = block.get("pass_rate_pct")
        level_parts.append(
            f"`{label}` — проверок {_clean(block.get('total', 0))}, "
            f"пройдено {_clean(block.get('pass', 0))}, "
            f"доля {_clean(rate) if rate is not None else 'н/д'}%"
        )
    if level_parts:
        out("По уровням: " + "; ".join(level_parts) + ".")
        out("")
    out(
        "Показатель «доля пройденных» относится только к автоматическим проверкам, "
        "не учитывает пункты `[Growth]` и не является оценкой безопасности сайта."
    )
    out("")

    # --- Покрытие чек-листа ---
    out("## Покрытие чек-листа")
    out("")
    out(
        f"- Пунктов чек-листа: **{_clean(coverage.get('items_total', checklist.get('items', 0)))}**; "
        f"сопоставлено с проверками или ручными результатами: **{_clean(coverage.get('items_referenced', 0))}** "
        f"({_clean(coverage.get('items_covered_pct', 0))}%); "
        f"автоматически оценено: **{_clean(coverage.get('items_automated', 0))}**."
    )
    out(
        f"- Пунктов, оставшихся для ручной проверки: **{_clean(coverage.get('manual_items_remaining', 0))}**."
    )
    levels_coverage = coverage.get("levels") or {}
    level_parts = []
    for key, label in (("MVP", "[MVP]"), ("Growth", "[Growth]")):
        stats = levels_coverage.get(key)
        if not stats or not stats.get("items_total"):
            continue
        level_parts.append(
            f"`{label}` — сопоставлено {_clean(stats.get('items_referenced', 0))} "
            f"из {_clean(stats.get('items_total', 0))} "
            f"({_clean(stats.get('items_covered_pct', 0))}%), "
            f"вручную осталось {_clean(stats.get('manual_items_remaining', 0))}"
        )
    if level_parts:
        out("- По уровням: " + "; ".join(level_parts) + ".")
    out(
        f"- Разделов с автоматическими результатами: **{_clean(coverage.get('sections_automated_count', 0))}** "
        f"из {_clean(coverage.get('sections_total', checklist.get('sections', 0)))}."
    )
    manual_only = coverage.get("sections_manual_only") or []
    if manual_only:
        out(
            "- Разделы без автоматических проверок (только ручная проверка): "
            + ", ".join(_clean(n) for n in manual_only)
            + "."
        )
    out("")
    out("Автоматические проверки не закрывают пункты чек-листа целиком: они дают сигнал и доказательство для последующей ручной оценки.")
    out("")

    # --- Замечания ---
    findings = _sorted_findings(checks)
    out("## Замечания и предупреждения")
    out("")
    if not findings:
        out("Замечаний и предупреждений по автоматическим проверкам нет.")
        out("")
    else:
        for check in findings:
            status = check.get("status")
            sev = check.get("severity", "info")
            out(
                f"### [{SEVERITY_LABELS.get(sev, sev)}] {_clean(check.get('title', ''))} "
                f"({_code(check.get('id', ''))})"
            )
            out("")
            out(f"- **Статус:** {STATUS_LABELS.get(status, status)}; **источник:** {'автоматическая проверка' if check.get('automated') else 'вручную'}")
            out(
                f"- **Раздел:** {_clean(check.get('section', ''))}. {_clean(check.get('section_title', ''))}"
            )
            out(f"- **Пункт чек-листа:** {_item_line(check)}")
            out(f"- **Доказательство:** {_clean(check.get('evidence') or 'нет данных')}")
            if check.get("recommendation"):
                out(f"- **Рекомендация:** {_clean(check.get('recommendation'))}")
            if check.get("reference"):
                out(f"- **Ссылка:** {_clean(check.get('reference'))}")
            remediation = check.get("remediation") or []
            if remediation:
                out("")
                out("**Варианты исправления:**")
                out("")
                for index, option in enumerate(remediation, start=1):
                    title = _clean(option.get("title", ""), limit=300)
                    how = _clean(option.get("how", ""))
                    out(f"{index}. **{title}.** {how}")
            out("")

    # --- Ошибки ---
    errors = [c for c in checks if c.get("status") == "error"]
    out("## Ошибки выполнения проверок")
    out("")
    if not errors:
        out("Ошибок выполнения проверок нет.")
        out("")
    else:
        for check in errors:
            out(
                f"- {_code(check.get('id', ''))} — {_clean(check.get('title', ''))}: "
                f"{_clean(check.get('evidence') or 'нет данных')}"
            )
        out("")

    # --- Ручная проверка ---
    manual = [c for c in checks if c.get("status") == "manual"]
    out("## Требуют ручной проверки")
    out("")
    if not manual:
        out("Пунктов, требующих ручной проверки, нет.")
        out("")
    else:
        out(
            "Для каждого пункта ниже указано, почему проверка не выполнена автоматически, "
            "что сделать сейчас и как автоматизировать эту проверку."
        )
        out("")
        for check in manual:
            item = ""
            if check.get("item_id"):
                badge = _level_badge(check.get("item_level"))
                item = f" [{_clean(check.get('item_id'))}]"
                if badge:
                    item = f" {badge}{item}"
            line = f"- {_code(check.get('id', ''))}{item} — {_clean(check.get('title', ''))}"
            if check.get("evidence"):
                line += f": {_clean(check.get('evidence'))}"
            out(line)
            if check.get("manual_reason"):
                out(f"  - **Почему вручную:** {_clean(check.get('manual_reason'))}")
            else:
                out(
                    "  - **Почему вручную:** автоматическая проверка не смогла достоверно оценить пункт "
                    "по доступным данным."
                )
            if check.get("recommendation"):
                out(f"  - **Что сделать сейчас:** {_clean(check.get('recommendation'))}")
            automation = check.get("automation") or []
            if automation:
                out("  - **Как автоматизировать:**")
                for index, option in enumerate(automation, start=1):
                    title = _clean(option.get("title", ""), limit=300)
                    how = _clean(option.get("how", ""))
                    out(f"    {index}. **{title}.** {how}")
            else:
                out(
                    "  - **Как автоматизировать:** оформить проверку как автотест или CI-правило и "
                    "запускать в репозитории; для защищённых сценариев — на staging с тестовыми данными."
                )
        out("")

    # --- Пройденные ---
    passed = [c for c in checks if c.get("status") == "pass"]
    out("## Пройденные проверки")
    out("")
    if not passed:
        out("Пройденных автоматических проверок нет.")
        out("")
    else:
        out("| ID | Раздел | Проверка | Доказательство |")
        out("|---|---|---|---|")
        for check in passed:
            out(
                f"| {_code(check.get('id', ''), table=True)} "
                f"| {_clean(check.get('section', ''), table=True)}. {_clean(check.get('section_title', ''), table=True, limit=120)} "
                f"| {_clean(check.get('title', ''), table=True, limit=200)} "
                f"| {_clean(check.get('evidence', ''), table=True, limit=600)} |"
            )
        out("")
        out("Пройденная автоматическая проверка подтверждает только наблюдаемое в момент сканирования состояние и не гарантирует безопасность.")
        out("")

    out("---")
    out("")
    out(
        "Отчёт содержит результаты проверки конкретного сайта. Публиковать его без согласия владельца не следует; "
        "перед передачей третьим лицам удалите домены, IP-адреса и внутренние детали."
    )
    out("")
    return "\n".join(lines)


def build_json(result: dict[str, Any], *, report_id: str | None = None) -> str:
    payload = dict(result)
    if report_id:
        payload = {"report_id": report_id, **payload}
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
