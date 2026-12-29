"""`sam feedback`: what the team thought of Sam's review comments.

Reads a repository's pull request comments from GitHub and finds:

* Sam's inline review comments, with the reactions and human replies they got and
  whether the code under them changed afterwards, and
* `@sam missed ...` reports, where someone points out a problem Sam didn't flag.

It only reads GitHub. Nothing is sent to a model.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from . import commands, render
from .github.client import GitHubClient

POSITIVE = ("+1", "heart", "hooray", "rocket")
NEGATIVE = ("-1", "confused")

# Words in a reply that say the comment was wrong or not worth making.
WRONG_RE = re.compile(
    r"false (positive|alarm)|not (a |an )?(bug|issue|problem|real|valid|applicable|relevant)|"
    r"\bwrong\b|incorrect|doesn'?t apply|does not apply|not true|irrelevant|\bnoise\b|\bnoisy\b|"
    r"intentional|by design|on purpose|already (handled|checked|validated|sanitized|escaped)|"
    r"won'?t fix|\bwontfix\b|\bignore (this|it)\b|\bnot needed\b|\bunnecessary\b|\bnitpick",
    re.IGNORECASE,
)
# Words that say it helped.
USEFUL_RE = re.compile(
    r"good catch|nice catch|great catch|\bfixed\b|\bdone\b|\bthanks?\b|thank you|\bagreed?\b|"
    r"good point|will fix|\bupdated\b|\baddressed\b|you'?re right",
    re.IGNORECASE,
)
HEADING_RE = re.compile(r"^\*\*(?P<severity>[^·*]+?)\s*·\s*(?P<category>[^*]+?)\*\*:\s*(?P<title>.+)$", re.MULTILINE)
RULE_RE = re.compile(r"rule `([\w.-]+)`")
PR_NUMBER_RE = re.compile(r"/(?:pulls|issues)/(\d+)$")


@dataclass
class SamComment:
    id: int
    pr: int
    url: str
    path: str
    line: int | None
    commit: str
    severity: str
    category: str
    title: str
    rule: str
    source: str  # security-scan | model
    created_at: str
    reactions: dict[str, int] = field(default_factory=dict)
    replies: list[dict[str, str]] = field(default_factory=list)
    code_changed: bool = False
    verdict: str = "no response"  # useful | wrong | mixed | code changed | no response


@dataclass
class MissedReport:
    pr: int
    url: str
    author: str
    note: str
    created_at: str
    path: str = ""
    line: int | None = None
    commit: str = ""
    association: str = ""  # the author's GitHub association with the repository (OWNER, MEMBER, ...)


TRUSTED = ("OWNER", "MEMBER", "COLLABORATOR")


@dataclass
class FeedbackReport:
    repo: str
    since: str
    comments: list[SamComment]
    missed: list[MissedReport]
    # People who commented in the window as an owner, member or collaborator.
    team: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for c in self.comments:
            out[c.verdict] = out.get(c.verdict, 0) + 1
        return out

    def to_json(self) -> str:
        return json.dumps(
            {
                "repo": self.repo,
                "since": self.since,
                "counts": self.counts(),
                "comments": [asdict(c) for c in self.comments],
                "missed": [asdict(m) for m in self.missed],
            },
            indent=1,
        )

    def cases(self) -> dict[str, Any]:
        """Material for new test cases: comments the team called wrong, and missed problems."""
        wrong = [c for c in self.comments if c.verdict in ("wrong", "mixed")]
        return {
            "repo": self.repo,
            "false_alarms": [
                {
                    "pr": c.pr, "commit": c.commit, "path": c.path, "line": c.line, "rule": c.rule,
                    "source": c.source, "title": c.title, "why": [r["body"] for r in c.replies][:3], "url": c.url,
                }
                for c in wrong
            ],
            "missed": [asdict(m) for m in self.missed],
        }


def _is_bot(user: dict[str, Any] | None) -> bool:
    user = user or {}
    return user.get("type") == "Bot" or str(user.get("login", "")).endswith("[bot]")


def _pr_number(comment: dict[str, Any]) -> int:
    url = comment.get("pull_request_url") or comment.get("issue_url") or ""
    m = PR_NUMBER_RE.search(url)
    return int(m.group(1)) if m else 0


def parse_sam_comment(c: dict[str, Any]) -> SamComment | None:
    body = c.get("body") or ""
    if render.INLINE_MARKER not in body:
        return None
    m = HEADING_RE.search(body)
    rule = RULE_RE.search(body)
    reactions = {k: int(v) for k, v in (c.get("reactions") or {}).items() if k in POSITIVE + NEGATIVE + ("eyes", "laugh") and v}
    return SamComment(
        id=c["id"],
        pr=_pr_number(c),
        url=c.get("html_url", ""),
        path=c.get("path", ""),
        line=c.get("original_line") or c.get("line"),
        commit=c.get("original_commit_id") or c.get("commit_id") or "",
        severity=(m.group("severity").strip().lower() if m else ""),
        category=(m.group("category").strip().lower() if m else ""),
        title=(m.group("title").strip() if m else body.split("\n", 1)[0][:200]),
        rule=rule.group(1) if rule else "",
        source="security-scan" if rule else "model",
        created_at=c.get("created_at", ""),
        reactions=reactions,
        # GitHub drops `line` (keeping `original_line`) once the code under the comment changes.
        code_changed=c.get("line") is None and c.get("original_line") is not None,
    )


def verdict(c: SamComment) -> str:
    up = sum(c.reactions.get(k, 0) for k in POSITIVE)
    down = sum(c.reactions.get(k, 0) for k in NEGATIVE)
    for r in c.replies:
        if WRONG_RE.search(r["body"]):
            down += 1
        elif USEFUL_RE.search(r["body"]):
            up += 1
    if up and down:
        return "mixed"
    if down:
        return "wrong"
    if up:
        return "useful"
    if c.code_changed:
        return "code changed"
    return "no response"


def _clean_reply(body: str) -> str:
    text = "\n".join(ln for ln in body.splitlines() if not ln.lstrip().startswith(">"))
    return " ".join(text.split())[:500]


def collect(gh: GitHubClient, *, days: int = 30, trigger: str = "@sam", now: datetime | None = None) -> FeedbackReport:
    now = now or datetime.now(timezone.utc)
    since = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    review_comments = gh.paginate(f"/repos/{gh.repo}/pulls/comments", since=since, sort="created", direction="asc", limit=20000)
    issue_comments = gh.paginate(f"/repos/{gh.repo}/issues/comments", since=since, sort="created", direction="asc", limit=20000)

    sam: dict[int, SamComment] = {}
    for c in review_comments:
        if (c.get("created_at") or "") < since:
            continue  # `since` filters on updates; keep comments made in the window
        s = parse_sam_comment(c)
        if s:
            sam[s.id] = s

    missed: list[MissedReport] = []
    for c in review_comments:
        body = c.get("body") or ""
        if _is_bot(c.get("user")) or render.INLINE_MARKER in body or render.CHAT_MARKER in body:
            continue
        root = c.get("in_reply_to_id")
        if root in sam:
            sam[root].replies.append({
                "author": (c.get("user") or {}).get("login", ""),
                "body": _clean_reply(body),
                "association": c.get("author_association", ""),
            })
        cmd = commands.parse(body, trigger)
        if cmd and cmd.name == "missed" and (c.get("created_at") or "") >= since:
            missed.append(MissedReport(
                pr=_pr_number(c), url=c.get("html_url", ""), author=(c.get("user") or {}).get("login", ""),
                note=cmd.argument, created_at=c.get("created_at", ""), path=c.get("path", ""),
                line=c.get("original_line") or c.get("line"), commit=c.get("original_commit_id") or "",
                association=c.get("author_association", ""),
            ))
    for c in issue_comments:
        if _is_bot(c.get("user")) or (c.get("created_at") or "") < since:
            continue
        cmd = commands.parse(c.get("body") or "", trigger)
        if cmd and cmd.name == "missed":
            missed.append(MissedReport(
                pr=_pr_number(c), url=c.get("html_url", ""), author=(c.get("user") or {}).get("login", ""),
                note=cmd.argument, created_at=c.get("created_at", ""),
                association=c.get("author_association", ""),
            ))

    team = sorted({
        (c.get("user") or {}).get("login", "")
        for c in [*review_comments, *issue_comments]
        if c.get("author_association") in TRUSTED and not _is_bot(c.get("user"))
    } - {""})
    comments = sorted(sam.values(), key=lambda s: s.created_at)
    for s in comments:
        s.verdict = verdict(s)
    return FeedbackReport(repo=gh.repo, since=since[:10], comments=comments, missed=missed, team=team)


def _rate(n: int, d: int) -> str:
    return f"{n / d:.0%}" if d else "n/a"


def to_markdown(rep: FeedbackReport) -> str:
    n = len(rep.comments)
    k = rep.counts()
    useful, wrong, mixed = k.get("useful", 0), k.get("wrong", 0), k.get("mixed", 0)
    changed, silent = k.get("code changed", 0), k.get("no response", 0)
    lines = [f"## Feedback on Sam in {rep.repo} since {rep.since}", ""]
    if not n and not rep.missed:
        lines.append("No review comments from Sam and no `@sam missed` reports in this period.")
        return "\n".join(lines) + "\n"
    lines += [
        f"Sam made {n} review comments.",
        "",
        "| Response | Comments |",
        "|---|---|",
        f"| Useful (👍 or a thankful reply) | {useful} |",
        f"| Code changed under the comment, no reaction | {changed} |",
        f"| Wrong (👎, 😕 or a reply pushing back) | {wrong} |",
        f"| Mixed | {mixed} |",
        f"| No response | {silent} |",
        "",
        f"Of the comments that got a response or a code change, {_rate(useful + changed, useful + changed + wrong + mixed)} "
        f"were useful or led to a change, and {_rate(wrong, useful + changed + wrong + mixed)} were called wrong.",
    ]
    groups: dict[str, list[int]] = {}
    for c in rep.comments:
        key = f"rule `{c.rule}`" if c.rule else f"model · {c.category or 'other'}"
        g = groups.setdefault(key, [0, 0, 0])
        g[0] += 1
        g[1] += c.verdict in ("useful", "code changed")
        g[2] += c.verdict in ("wrong", "mixed")
    noisy = sorted(((k2, v) for k2, v in groups.items() if v[2]), key=lambda kv: (-kv[1][2], -kv[1][0]))
    if noisy:
        lines += ["", "### Where the wrong comments came from", "", "| Source | Comments | Useful | Wrong |", "|---|---|---|---|"]
        lines += [f"| {k2} | {v[0]} | {v[1]} | {v[2]} |" for k2, v in noisy[:15]]
    wrong_list = [c for c in rep.comments if c.verdict in ("wrong", "mixed")]
    if wrong_list:
        lines += ["", "### Comments the team called wrong", ""]
        for c in wrong_list[:30]:
            why = c.replies[0]["body"][:160] if c.replies else ", ".join(f"{k2} {v}" for k2, v in c.reactions.items())
            lines.append(f"- [#{c.pr} `{c.path}` line {c.line}]({c.url}): {c.title}. Why: {why}")
    if rep.missed:
        lines += ["", f"### Problems Sam missed ({len(rep.missed)})", ""]
        for m in rep.missed[:30]:
            where = f" `{m.path}` line {m.line}" if m.path else ""
            lines.append(f"- [#{m.pr}{where}]({m.url}) from {m.author}: {m.note or '(no description)'}")
    return "\n".join(lines) + "\n"
