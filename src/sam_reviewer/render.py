"""Markdown rendering for GitHub comments and local reports."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from .config import Config
from .review import Finding, ReviewResult, Summary

SUMMARY_MARKER = "<!-- sam:summary -->"
STATE_RE = re.compile(r"<!-- sam:state (\{.*?\}) -->", re.DOTALL)
FP_RE = re.compile(r"<!-- sam:fp=([0-9a-f]{6,40}) -->")
INLINE_MARKER = "<!-- sam:inline -->"
CHAT_MARKER = "<!-- sam:chat -->"
DESC_START = "<!-- sam:description:start -->"
DESC_END = "<!-- sam:description:end -->"

SEVERITY_LABEL = {
    "critical": "🔴 Critical",
    "major": "🟠 Major",
    "minor": "🟡 Minor",
    "nitpick": "🧹 Nitpick",
}
EFFORT_LABEL = {1: "Trivial", 2: "Simple", 3: "Moderate", 4: "Complex", 5: "Very complex"}


@dataclass
class State:
    last_reviewed_sha: str = ""
    paused: bool = False

    def to_marker(self) -> str:
        data = {"v": 1, "last_reviewed_sha": self.last_reviewed_sha, "paused": self.paused}
        return f"<!-- sam:state {json.dumps(data, separators=(',', ':'))} -->"

    @classmethod
    def parse(cls, body: str | None) -> "State":
        if not body:
            return cls()
        m = STATE_RE.search(body)
        if not m:
            return cls()
        try:
            data = json.loads(m.group(1))
        except json.JSONDecodeError:
            return cls()
        sha = str(data.get("last_reviewed_sha", ""))
        if not re.fullmatch(r"[0-9a-f]{7,64}|", sha):
            sha = ""
        return cls(last_reviewed_sha=sha, paused=bool(data.get("paused", False)))


def _title_case(s: str) -> str:
    return s[:1].upper() + s[1:]


def finding_heading(f: Finding) -> str:
    return f"{SEVERITY_LABEL.get(f.severity, f.severity)} · {_title_case(f.category)}"


def inline_comment_body(f: Finding) -> str:
    parts = [f"**{finding_heading(f)}**: {f.title}"]
    if f.body:
        parts.append(f.body)
    if f.suggestion.strip():
        fence = "````" if "```" in f.suggestion else "```"
        parts.append(f"{fence}suggestion\n{f.suggestion}\n{fence}")
    parts.append(f"{INLINE_MARKER}\n<!-- sam:fp={f.fingerprint()} -->")
    return "\n\n".join(parts)


def _finding_list(findings: list[Finding]) -> str:
    lines = []
    for f in findings:
        loc = f"`{f.path}` line {f.end_line}" if f.start_line == f.end_line else f"`{f.path}` lines {f.start_line}-{f.end_line}"
        body = f.body.replace("\n", " ")
        lines.append(f"- **{finding_heading(f)}** {loc}: {f.title}. {body}".rstrip())
        lines.append(f"  <!-- sam:fp={f.fingerprint()} -->")
    return "\n".join(lines)


def review_body(result: ReviewResult, *, incremental_range: str = "") -> str:
    parts = [f"**Actionable comments posted: {len(result.inline)}**"]
    if incremental_range:
        parts.append(f"Reviewed the new commits {incremental_range}.")
    if result.outside_diff:
        parts.append(
            f"<details>\n<summary>Comments on lines outside the diff ({len(result.outside_diff)})</summary>\n\n"
            f"{_finding_list(result.outside_diff)}\n\n</details>"
        )
    if result.overflow:
        parts.append(
            f"<details>\n<summary>More findings, over the comment limit ({len(result.overflow)})</summary>\n\n"
            f"{_finding_list(result.overflow)}\n\n</details>"
        )
    if result.errors:
        parts.append("> [!WARNING]\n> " + "\n> ".join(result.errors))
    return "\n\n".join(parts)


def _summary_sections(summary: Summary, config: Config) -> list[str]:
    r = config.reviews
    out: list[str] = []
    if summary.bullets:
        out.append("### Summary\n\n" + "\n".join(f"- {b}" for b in summary.bullets))
    if r["walkthrough"] and summary.walkthrough:
        out.append("### Walkthrough\n\n" + summary.walkthrough)
    if r["changes_table"] and summary.changes:
        rows = ["| Files | Change |", "| --- | --- |"]
        for c in summary.changes:
            files = "<br>".join(f"`{p}`" for p in c.get("files", [])[:20])
            text = str(c.get("summary", "")).replace("|", "\\|").replace("\n", " ")
            rows.append(f"| {files} | {text} |")
        out.append("### Changes\n\n" + "\n".join(rows))
    if r["sequence_diagrams"] and summary.sequence_diagram:
        diagram = summary.sequence_diagram.strip().removeprefix("```mermaid").removesuffix("```").strip()
        out.append(
            "<details>\n<summary>Sequence diagram</summary>\n\n```mermaid\n" + diagram + "\n```\n\n</details>"
        )
    if r["estimate_effort"]:
        out.append(
            f"### Estimated review effort\n\n{summary.effort_score} ({EFFORT_LABEL[summary.effort_score]}) · "
            f"about {summary.effort_minutes} minutes"
        )
    if r["poem"] and summary.poem:
        out.append("> " + "\n> ".join(summary.poem.splitlines()))
    return out


def paused_notice(config: Config) -> str:
    return (
        f"> [!NOTE]\n> Automatic reviews are paused on this pull request. Comment `{config.trigger} resume` "
        "to turn them back on."
    )


MISSED_ACK = (
    "Thanks, I've noted this as something I missed. `sam feedback` collects these reports so they can be "
    "added to my tests."
)


def commands_help(config: Config) -> str:
    t = config.trigger
    return "\n".join(
        [
            f"- `{t} review`: review the commits pushed since the last review.",
            f"- `{t} full review`: review the whole pull request again from scratch.",
            f"- `{t} summary`: rewrite this summary.",
            f"- `{t} pause` / `{t} resume`: stop or restart automatic reviews on this pull request.",
            f"- `{t} ask <question>` (or just `{t} <question>`): ask about this pull request.",
            f"- `{t} config`: show the settings Sam is using.",
            f"- `{t} missed <what>`: report a problem Sam should have flagged, so it can be added to Sam's tests.",
            f"- `{t} help`: show this list.",
            f"- Reply to any of Sam's review comments with `{t} ...` to discuss that comment.",
            f"- Put `{t} ignore` in the pull request description to skip automatic reviews.",
        ]
    )


def summary_comment(
    config: Config,
    state: State,
    *,
    summary: Summary | None,
    result: ReviewResult | None = None,
    note: str = "",
    previous_body: str | None = None,
    learned: str = "",
) -> str:
    parts = [SUMMARY_MARKER, "## Sam review"]
    if state.paused:
        parts.append(paused_notice(config))
    if note:
        parts.append(note)
    if summary is not None:
        parts.extend(_summary_sections(summary, config))
    elif previous_body:
        # Keep the earlier overview when this run did not rewrite it.
        kept = _extract_overview(previous_body)
        if kept:
            parts.append(kept)
    if result is not None:
        status = [f"- Files reviewed: {len(result.reviewed_files)}"]
        counts = ", ".join(
            f"{result.count(s)} {s}" for s in ("critical", "major", "minor", "nitpick") if result.count(s)
        )
        status.append(f"- Findings: {counts or 'none'}")
        if state.last_reviewed_sha:
            status.append(f"- Last reviewed commit: {state.last_reviewed_sha[:7]}")
        if result.duplicates:
            status.append(f"- Already raised earlier, not repeated: {result.duplicates}")
        if result.dropped:
            status.append(f"- Dropped after a second look at the code: {len(result.dropped)}")
        if result.skipped:
            skipped = "\n".join(f"  - `{p}`: {why}" for p, why in result.skipped[:50])
            more = f"\n  - and {len(result.skipped) - 50} more" if len(result.skipped) > 50 else ""
            status.append(f"- Files skipped: {len(result.skipped)}\n{skipped}{more}")
        if result.errors:
            status.append("- Problems:\n" + "\n".join(f"  - {e}" for e in result.errors))
        parts.append("<details>\n<summary>Review status</summary>\n\n" + "\n".join(status) + "\n\n</details>")
    if learned:
        parts.append("<details>\n<summary>What Sam learned from your team</summary>\n\n" + learned + "\n\n</details>")
    parts.append("<details>\n<summary>Commands</summary>\n\n" + commands_help(config) + "\n\n</details>")
    parts.append(state.to_marker())
    return "\n\n".join(parts)


_OVERVIEW_RE = re.compile(r"(### Summary.*?)(?=\n\n<details>\n<summary>Review status|\n\n<details>\n<summary>Commands)", re.DOTALL)


def _extract_overview(body: str) -> str:
    m = _OVERVIEW_RE.search(body)
    return m.group(1).strip() if m else ""


def description_block(summary: Summary) -> str:
    bullets = "\n".join(f"- {b}" for b in summary.bullets)
    return f"{DESC_START}\n## Summary by Sam\n\n{bullets}\n{DESC_END}"


def update_description(body: str | None, summary: Summary) -> str:
    body = body or ""
    block = description_block(summary)
    pattern = re.compile(re.escape(DESC_START) + r".*?" + re.escape(DESC_END), re.DOTALL)
    if pattern.search(body):
        return pattern.sub(lambda _m: block, body)
    return (body.rstrip() + "\n\n" + block).lstrip()


def local_report(result: ReviewResult, config: Config) -> str:
    """Markdown report for the command line."""
    parts = ["# Sam review"]
    if result.summary:
        parts.extend(_summary_sections(result.summary, config))
    findings = result.inline + result.overflow + result.outside_diff
    if findings:
        parts.append(f"## Findings ({len(findings)})")
        for f in findings:
            loc = f"{f.path}:{f.end_line}" if f.start_line == f.end_line else f"{f.path}:{f.start_line}-{f.end_line}"
            block = [f"### {finding_heading(f)}: {f.title}", f"`{loc}`", f.body]
            if f.suggestion.strip():
                block.append(f"Suggested change:\n\n```\n{f.suggestion}\n```")
            parts.append("\n\n".join(x for x in block if x))
    else:
        parts.append("No issues found in the reviewed changes.")
    if result.skipped:
        parts.append("Skipped: " + ", ".join(f"{p} ({why})" for p, why in result.skipped))
    if result.errors:
        parts.append("Problems:\n" + "\n".join(f"- {e}" for e in result.errors))
    return "\n\n".join(parts) + "\n"


def existing_fingerprints(bodies: list[str]) -> set[str]:
    out: set[str] = set()
    for b in bodies:
        out.update(FP_RE.findall(b or ""))
    return out
