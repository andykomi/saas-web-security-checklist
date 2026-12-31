"""Разбор CHECKLIST.md: разделы, пункты и версия."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import CHECKLIST_PATH

_SECTION_RE = re.compile(r"^##\s+(\d+)\.\s+(.+?)\s*$")
_ITEM_RE = re.compile(r"^-\s+\[ \]\s+(.*)$")
_VERSION_RE = re.compile(r"^-\s+Версия:\s*([0-9A-Za-z._-]+)\s*$")
_DATE_RE = re.compile(r"^-\s+Дата:\s*(.+?)\s*$")


@dataclass
class ChecklistItem:
    id: str
    text: str


@dataclass
class ChecklistSection:
    number: int
    title: str
    items: list[ChecklistItem] = field(default_factory=list)


@dataclass
class Checklist:
    path: Path
    version: str = "unknown"
    date: str = ""
    sections: list[ChecklistSection] = field(default_factory=list)
    _items: dict[str, ChecklistItem] = field(default_factory=dict, repr=False)

    @classmethod
    def load(cls, path: Path | str | None = None) -> "Checklist":
        path = Path(path) if path is not None else CHECKLIST_PATH
        text = path.read_text(encoding="utf-8")
        result = cls(path=path)

        current_section: ChecklistSection | None = None
        raw_items: list[tuple[ChecklistSection, list[str]]] = []
        current_raw: list[str] | None = None

        for raw in text.splitlines():
            line = raw.rstrip()
            if not result.version or result.version == "unknown":
                m = _VERSION_RE.match(line)
                if m:
                    result.version = m.group(1)
            if not result.date:
                m = _DATE_RE.match(line)
                if m:
                    result.date = m.group(1)

            if line.startswith("## "):
                current_raw = None
                m = _SECTION_RE.match(line)
                if m:
                    current_section = ChecklistSection(
                        number=int(m.group(1)), title=m.group(2).strip()
                    )
                    result.sections.append(current_section)
                else:
                    current_section = None
                continue

            if current_section is None:
                continue

            m = _ITEM_RE.match(line)
            if m:
                current_raw = [m.group(1).strip()]
                raw_items.append((current_section, current_raw))
                continue

            if current_raw is not None:
                if raw.startswith((" ", "\t")) and line.strip():
                    if not line.lstrip().startswith(("- ", "* ", "#")):
                        current_raw.append(line.strip())
                        continue
                current_raw = None

        counters: dict[int, int] = {}
        for section, parts in raw_items:
            idx = counters.get(section.number, 0) + 1
            counters[section.number] = idx
            item = ChecklistItem(
                id=f"S{section.number}-I{idx:02d}",
                text=" ".join(parts).strip(),
            )
            section.items.append(item)
            result._items[item.id] = item

        return result

    @property
    def total_items(self) -> int:
        return sum(len(s.items) for s in self.sections)

    def get_section(self, number: int) -> ChecklistSection | None:
        for section in self.sections:
            if section.number == number:
                return section
        return None

    def get_item(self, item_id: str) -> ChecklistItem | None:
        return self._items.get(item_id)

    def find_item(self, section_number: int, hint: str) -> ChecklistItem | None:
        section = self.get_section(section_number)
        if section is None or not hint:
            return None
        needle = hint.lower().replace("ё", "е")
        for item in section.items:
            if needle in item.text.lower().replace("ё", "е"):
                return item
        return None

    def summary(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "date": self.date,
            "sections": len(self.sections),
            "items": self.total_items,
            "source": self.path.name,
        }

    def sections_meta(self) -> list[dict[str, Any]]:
        return [
            {
                "number": s.number,
                "title": s.title,
                "items": len(s.items),
            }
            for s in self.sections
        ]
