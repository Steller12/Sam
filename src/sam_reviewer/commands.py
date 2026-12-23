"""Parse `@sam ...` commands from pull request comments."""

from __future__ import annotations

import re
from dataclasses import dataclass

KNOWN = {
    "review": "review",
    "full review": "full_review",
    "full-review": "full_review",
    "summary": "summary",
    "summarize": "summary",
    "pause": "pause",
    "resume": "resume",
    "help": "help",
    "config": "config",
    "configuration": "config",
    "ignore": "ignore",
}


@dataclass
class Command:
    name: str  # review | full_review | summary | pause | resume | help | config | ignore | missed | ask
    argument: str = ""


def _strip_quotes(text: str) -> str:
    """Drop quoted reply lines and code so a quoted '@sam' is not a new command."""
    text = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    text = re.sub(r"`[^`\n]*`", "", text)
    return "\n".join(line for line in text.splitlines() if not line.lstrip().startswith(">"))


def mentions(text: str, trigger: str) -> bool:
    pattern = re.compile(rf"(?<![\w@]){re.escape(trigger)}(?![\w-])", re.IGNORECASE)
    return bool(pattern.search(_strip_quotes(text or "")))


def parse(text: str, trigger: str) -> Command | None:
    """Return the command in `text`, or None when Sam is not mentioned."""
    clean = _strip_quotes(text or "")
    pattern = re.compile(rf"(?<![\w@]){re.escape(trigger)}(?![\w-])", re.IGNORECASE)
    m = pattern.search(clean)
    if not m:
        return None
    after = clean[m.end() :].strip()
    before = clean[: m.start()].strip()
    first_line = after.split("\n", 1)[0].strip().rstrip(".!").lower()
    words = first_line.split()
    for n in (2, 1):
        key = " ".join(words[:n])
        if key in KNOWN and len(words) == n:
            return Command(KNOWN[key])
    if words and words[0].rstrip(":,-") == "missed":
        # "@sam missed: <what>" reports a problem Sam should have flagged. `sam feedback` collects these.
        parts = after.split(None, 1)
        note = parts[1].lstrip(":,- ").strip() if len(parts) > 1 else ""
        return Command("missed", note)
    if words and words[0] in ("ask", "explain"):
        question = after.split(None, 1)[1] if len(after.split(None, 1)) > 1 else ""
        if words[0] == "explain":
            question = after
        return Command("ask", question.strip())
    question = after or before
    if not question:
        return Command("help")
    return Command("ask", (before + "\n" + after).strip() if before and after else question)
