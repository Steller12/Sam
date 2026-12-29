"""Sam's memory: what it learned from the team's reactions, with no one in the loop.

On its own, from time to time (at most every `learning.refresh_hours`, and on a
schedule if the workflow has one), Sam reads the team's 👍, 👎 and replies on
its earlier comments and the `@sam missed` reports (see `feedback.py`), and
works out:

* **Checks to turn off.** A pattern check that the team marked wrong at least
  `learning.min_wrong` times, and wrong in most of the times anyone reacted,
  is turned off. When the wrong marks all sit in one folder, it is turned off
  only there. Critical checks are never turned off: they stop posting on their
  own and become hints the model has to confirm instead.
* **Lessons.** Comments the team called wrong, with what they said, and
  problems they said Sam missed. The model reads these before every review.

Only feedback from the repository's owners, members and collaborators counts,
so outsiders can't teach Sam to stay quiet. Everything is worked out again from
the comments each time (nothing is counted twice) and kept on a branch of its
own, `sam-memory`, as `memory.json`, with a history of every change. Deleting
that branch makes Sam start fresh; `learning.keep_rules` protects a check from
ever being turned off.
"""

from __future__ import annotations

import base64
from datetime import datetime
from typing import Any

from .config import Config
from .feedback import (
    NEGATIVE,
    POSITIVE,
    TRUSTED,
    USEFUL_RE,
    WRONG_RE,
    FeedbackReport,
    SamComment,
    collect,
)
from .github.client import GitHubClient, GitHubError
from .memory import LESSON_CHARS, Memory, _iso, _now, _one_line, folder_of
from .security.rules import RULES_BY_ID

MEMORY_BRANCH = "sam-memory"
MEMORY_PATH = "memory.json"
MAX_LESSONS = 40
MAX_HISTORY = 200


# ------------------------------------------------------------------ learning
def trusted_verdict(c: SamComment, team: set[str], reactors: dict[str, list[str]] | None) -> str:
    """The comment's verdict counting only the team's reactions and replies."""
    up = down = 0
    if reactors is not None:
        for content, users in reactors.items():
            n = sum(1 for u in users if u in team)
            if content in POSITIVE:
                up += n
            elif content in NEGATIVE:
                down += n
    for r in c.replies:
        if r.get("association") not in TRUSTED:
            continue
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


def fetch_reactors(gh: GitHubClient, comment_id: int) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for r in gh.paginate(f"/repos/{gh.repo}/pulls/comments/{comment_id}/reactions", limit=300):
        out.setdefault(r.get("content", ""), []).append((r.get("user") or {}).get("login", ""))
    return out


def learn(
    report: FeedbackReport,
    previous: Memory,
    config: Config,
    *,
    reactors: dict[int, dict[str, list[str]]] | None = None,
    now: datetime | None = None,
) -> Memory:
    """Work out the memory from the team's feedback. Pure: no network."""
    now = now or _now()
    opts = config.learning
    min_wrong = opts["min_wrong"]
    keep = set(opts["keep_rules"])
    team = set(report.team)
    reactors = reactors or {}

    verdicts: dict[int, str] = {}
    for c in report.comments:
        # Without the list of who reacted, count no reactions: an outsider's 👎 must not count.
        verdicts[c.id] = trusted_verdict(c, team, reactors.get(c.id, {} if c.reactions else None))

    stats: dict[str, dict[str, Any]] = {}
    for c in report.comments:
        if not c.rule:
            continue
        s = stats.setdefault(c.rule, {"useful": 0, "wrong": 0, "mixed": 0, "silent": 0, "wrong_in": {}, "useful_in": {}})
        v = verdicts[c.id]
        folder = folder_of(c.path)
        if v in ("useful", "code changed"):
            s["useful"] += 1
            s["useful_in"][folder] = s["useful_in"].get(folder, 0) + 1
        elif v == "wrong":
            s["wrong"] += 1
            s["wrong_in"][folder] = s["wrong_in"].get(folder, 0) + 1
        elif v == "mixed":
            s["mixed"] += 1
        else:
            s["silent"] += 1

    turned_off: list[dict[str, str]] = []
    demoted: list[str] = []
    reasons: dict[str, str] = {}
    for rid, s in sorted(stats.items()):
        if rid in keep:
            continue
        rule = RULES_BY_ID.get(rid)
        responded = s["useful"] + s["wrong"] + s["mixed"]
        if s["wrong"] >= min_wrong and s["wrong"] >= 0.6 * responded:
            why = f"{s['wrong']} of {responded} reactions said it was wrong"
            if rule is not None and rule.severity == "critical":
                demoted.append(rid)
                reasons[f"demote:{rid}"] = why
            else:
                turned_off.append({"rule": rid, "path": ""})
                reasons[f"off:{rid}:"] = why
            continue
        for folder, n in sorted(s["wrong_in"].items()):
            if folder and n >= max(2, min_wrong - 1) and not s["useful_in"].get(folder):
                if rule is not None and rule.severity == "critical":
                    continue
                glob = f"{folder}/**"
                turned_off.append({"rule": rid, "path": glob})
                reasons[f"off:{rid}:{glob}"] = f"{n} wrong marks in {folder}/ and none useful there"

    lessons: list[dict[str, Any]] = []
    for c in sorted(report.comments, key=lambda c: c.created_at, reverse=True):
        if verdicts[c.id] not in ("wrong", "mixed"):
            continue
        said = [r["body"] for r in c.replies if r.get("association") in TRUSTED and r["body"]]
        where = f"`{c.path}`" if c.path else "a file"
        text = f"The team marked your comment \"{_one_line(c.title, 120)}\" on {where} as wrong"
        if said:
            text += f"; they said: \"{_one_line(said[0], 200)}\""
        lessons.append({"kind": "wrong", "text": _one_line(text, LESSON_CHARS + 120), "url": c.url, "at": c.created_at})
    for m in sorted(report.missed, key=lambda m: m.created_at, reverse=True):
        if m.association not in TRUSTED or not m.note.strip():
            continue
        where = f" in `{m.path}`" if m.path else ""
        lessons.append({
            "kind": "missed",
            "text": _one_line(f"The team said you missed this{where}: \"{_one_line(m.note, 250)}\"", LESSON_CHARS + 120),
            "url": m.url,
            "at": m.created_at,
        })
    lessons.sort(key=lambda x: x["at"], reverse=True)
    lessons = lessons[:MAX_LESSONS]

    mem = Memory.empty()
    mem.data.update({
        "updated_at": _iso(now),
        "window_days": opts["days"],
        "feedback_counted": sum(1 for v in verdicts.values() if v != "no response") + len(
            [m for m in report.missed if m.association in TRUSTED]),
        "rules": {rid: {k: v for k, v in s.items() if k in ("useful", "wrong", "mixed", "silent")} for rid, s in stats.items()},
        "turned_off": turned_off,
        "demoted": demoted,
        "lessons": lessons,
        "history": list(previous.data.get("history") or []),
    })
    _record_changes(previous, mem, reasons, now)
    return mem


def _record_changes(old: Memory, new: Memory, reasons: dict[str, str], now: datetime) -> None:
    hist = new.data["history"]
    at = _iso(now)
    before = {(t["rule"], t["path"]) for t in old.turned_off()}
    after = {(t["rule"], t["path"]) for t in new.turned_off()}
    for rule, path in sorted(after - before):
        where = f" in `{path}`" if path else ""
        hist.append({"at": at, "change": f"Turned off check `{rule}`{where}: {reasons.get(f'off:{rule}:{path}', '')}".rstrip(": ")})
    for rule, path in sorted(before - after):
        where = f" in `{path}`" if path else ""
        hist.append({"at": at, "change": f"Turned check `{rule}`{where} back on: the feedback against it is no longer recent"})
    for rule in sorted(new.demoted_rules() - old.demoted_rules()):
        hist.append({"at": at, "change": f"Check `{rule}` now only gives hints for the model to confirm: {reasons.get(f'demote:{rule}', '')}"})
    for rule in sorted(old.demoted_rules() - new.demoted_rules()):
        hist.append({"at": at, "change": f"Check `{rule}` posts on its own again"})
    old_lessons = {x.get("url") for x in old.lessons()}
    added = [x for x in new.lessons() if x.get("url") not in old_lessons]
    if added:
        hist.append({"at": at, "change": f"Learned {len(added)} new lesson{'s' if len(added) != 1 else ''} from the team's feedback"})
    new.data["history"] = hist[-MAX_HISTORY:]


# ------------------------------------------------------------------- storage
def load_memory(gh: GitHubClient) -> tuple[Memory, str | None]:
    """The stored memory and the file's blob sha (None when there is none yet)."""
    try:
        data = gh.get(f"/repos/{gh.repo}/contents/{MEMORY_PATH}", ref=MEMORY_BRANCH)
    except GitHubError as exc:
        if exc.status == 404:
            return Memory.empty(), None
        raise
    if not isinstance(data, dict) or data.get("encoding") != "base64":
        return Memory.empty(), None
    text = base64.b64decode(data.get("content", "")).decode("utf-8", "replace")
    return Memory.from_json(text), data.get("sha")


def save_memory(gh: GitHubClient, mem: Memory, sha: str | None) -> None:
    """Write memory.json to the sam-memory branch, creating the branch (with no
    shared history) the first time. Needs the `contents: write` permission."""
    content = mem.to_json()
    message = "Update Sam's memory from team feedback"
    if sha is None:
        try:
            gh.get(f"/repos/{gh.repo}/git/ref/heads/{MEMORY_BRANCH}")
            exists = True
        except GitHubError as exc:
            if exc.status != 404:
                raise
            exists = False
        if not exists:
            blob = gh.request("POST", f"/repos/{gh.repo}/git/blobs", json={"content": content, "encoding": "utf-8"}).json()
            readme = (
                "# Sam's memory\n\nSam keeps what it learns from your team's feedback here, in `memory.json`.\n"
                "Nothing on this branch is code. Delete the branch to make Sam start fresh.\n"
            )
            rblob = gh.request("POST", f"/repos/{gh.repo}/git/blobs", json={"content": readme, "encoding": "utf-8"}).json()
            tree = gh.request("POST", f"/repos/{gh.repo}/git/trees", json={"tree": [
                {"path": MEMORY_PATH, "mode": "100644", "type": "blob", "sha": blob["sha"]},
                {"path": "README.md", "mode": "100644", "type": "blob", "sha": rblob["sha"]},
            ]}).json()
            commit = gh.request("POST", f"/repos/{gh.repo}/git/commits", json={
                "message": message, "tree": tree["sha"], "parents": []}).json()
            gh.request("POST", f"/repos/{gh.repo}/git/refs", json={"ref": f"refs/heads/{MEMORY_BRANCH}", "sha": commit["sha"]})
            return
    body: dict[str, Any] = {
        "message": message,
        "content": base64.b64encode(content.encode("utf-8")).decode("ascii"),
        "branch": MEMORY_BRANCH,
    }
    if sha:
        body["sha"] = sha
    gh.request("PUT", f"/repos/{gh.repo}/contents/{MEMORY_PATH}", json=body)


def refresh(
    gh: GitHubClient,
    config: Config,
    *,
    force: bool = False,
    save: bool = True,
    now: datetime | None = None,
) -> tuple[Memory, list[str]]:
    """Load the memory, and learn again when it is stale. Returns (memory, notes).
    Never raises for GitHub problems: a failure leaves the last memory in use."""
    notes: list[str] = []
    try:
        mem, sha = load_memory(gh)
    except GitHubError as exc:
        return Memory.empty(), [f"could not read Sam's memory ({exc.status})"]
    opts = config.learning
    if not opts["enabled"]:
        return Memory.empty(), ["learning is turned off"]
    if not force and not mem.stale(opts["refresh_hours"], now):
        return mem, notes
    try:
        report = collect(gh, days=opts["days"], trigger=config.trigger, now=now)
        team = set(report.team)
        reactors: dict[int, dict[str, list[str]]] = {}
        for c in report.comments:
            if c.reactions and any(k in POSITIVE + NEGATIVE for k in c.reactions) and team:
                reactors[c.id] = fetch_reactors(gh, c.id)
        new = learn(report, mem, config, reactors=reactors, now=now)
    except GitHubError as exc:
        notes.append(f"could not read feedback to learn from ({exc.status})")
        return mem, notes
    if save:
        try:
            save_memory(gh, new, sha)
            notes.append("updated Sam's memory")
        except GitHubError as exc:
            notes.append(
                f"learned for this run but could not save Sam's memory ({exc.status}); "
                "give the workflow `contents: write` so Sam can keep it"
            )
    return new, notes


def lessons_prompt(mem: Memory) -> str:
    return mem.lessons_text()


def describe(mem: Memory) -> str:
    """A short Markdown account of what Sam has learned, for the summary comment and `sam memory`."""
    off = mem.turned_off()
    demoted = sorted(mem.demoted_rules())
    lessons = mem.lessons()
    if not (off or demoted or lessons):
        return ""
    lines: list[str] = []
    for t in off:
        where = f" in `{t['path']}`" if t["path"] else ""
        lines.append(f"- Check `{t['rule']}` is turned off{where}, because your team marked it wrong.")
    for r in demoted:
        lines.append(f"- Check `{r}` only gives hints for the AI to confirm, because your team marked it wrong.")
    if lessons:
        n_missed = sum(1 for x in lessons if x.get("kind") == "missed")
        n_wrong = len(lessons) - n_missed
        lines.append(f"- {len(lessons)} lessons from your team's feedback ({n_wrong} wrong comments, {n_missed} missed problems) go into every review.")
    lines.append(
        f"\nThis is kept in `{MEMORY_PATH}` on the `{MEMORY_BRANCH}` branch. To keep a check on, list it under "
        "`learning.keep_rules` in `.sam.yaml`. To make Sam start fresh, delete the branch."
    )
    return "\n".join(lines)


