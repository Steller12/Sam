"""Sam's memory of what the team taught it (kept on the sam-memory branch).

This module only holds the data and what it means for a review. Working it
out from feedback, and reading or writing the branch, is in `learning.py`.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from .filters import glob_match

VERSION = 1
LESSON_CHARS = 300


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _one_line(text: str, limit: int = LESSON_CHARS) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def folder_of(path: str) -> str:
    """The folder a wrong mark is grouped by: the first two levels, or the first."""
    parts = path.split("/")[:-1]
    return "/".join(parts[:2])


@dataclass
class Memory:
    data: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def empty(cls) -> Memory:
        return cls({"version": VERSION, "updated_at": "", "rules": {}, "turned_off": [], "demoted": [],
                    "lessons": [], "history": []})

    @classmethod
    def from_json(cls, text: str | None) -> Memory:
        if not text:
            return cls.empty()
        try:
            data = json.loads(text)
        except ValueError:
            return cls.empty()
        if not isinstance(data, dict) or data.get("version") != VERSION:
            return cls.empty()
        mem = cls.empty()
        mem.data.update(data)
        return mem

    def to_json(self) -> str:
        return json.dumps(self.data, indent=1, sort_keys=True) + "\n"

    # ------------------------------------------------------------ what it means
    def turned_off(self) -> list[dict[str, str]]:
        """[{rule, path}] where path is "" for everywhere or a glob like "tests/**"."""
        out = []
        for item in self.data.get("turned_off") or []:
            if isinstance(item, dict) and isinstance(item.get("rule"), str):
                out.append({"rule": item["rule"], "path": str(item.get("path") or "")})
        return out

    def disabled_rules(self) -> list[str]:
        return [t["rule"] for t in self.turned_off() if not t["path"]]

    def demoted_rules(self) -> set[str]:
        return {r for r in self.data.get("demoted") or [] if isinstance(r, str)}

    def is_off(self, rule_id: str, path: str) -> bool:
        for t in self.turned_off():
            if t["rule"] == rule_id and (not t["path"] or glob_match(t["path"], path)):
                return True
        return False

    def lessons(self) -> list[dict[str, Any]]:
        return [x for x in self.data.get("lessons") or [] if isinstance(x, dict) and x.get("text")]

    def lessons_text(self, limit_chars: int = 8000) -> str:
        lines: list[str] = []
        used = 0
        for x in self.lessons():
            line = f"- {x['text']}"
            if used + len(line) > limit_chars:
                break
            lines.append(line)
            used += len(line) + 1
        return "\n".join(lines)

    def stale(self, hours: int, now: datetime | None = None) -> bool:
        when = self.data.get("updated_at") or ""
        if not when:
            return True
        try:
            t = datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        except ValueError:
            return True
        return (now or _now()) - t >= timedelta(hours=hours)

    def recent_changes(self, days: int = 7, now: datetime | None = None) -> list[str]:
        cutoff = _iso((now or _now()) - timedelta(days=days))
        return [h["change"] for h in self.data.get("history") or [] if isinstance(h, dict) and h.get("at", "") >= cutoff]


