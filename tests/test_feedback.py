"""`sam feedback`, against a scripted GitHub API."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import httpx

from sam_reviewer import cli, render
from sam_reviewer.feedback import collect, to_markdown
from sam_reviewer.github.client import GitHubClient

BOT = {"login": "github-actions[bot]", "type": "Bot"}
ALICE = {"login": "alice", "type": "User"}
NOW = datetime(2026, 12, 23, tzinfo=timezone.utc)


def sam_comment(cid, title, *, line=10, rule="", reactions=None, created="2026-12-20T10:00:00Z", category="Security"):
    body = f"**Major · {category}**: {title}\n\nExplanation."
    if rule:
        body += f"\n\n<sub>CWE · rule `{rule}`</sub>"
    body += f"\n\n{render.INLINE_MARKER}\n<!-- sam:fp=abcdef123456 -->"
    return {
        "id": cid, "body": body, "user": BOT, "path": "app/db.py", "line": line, "original_line": 10,
        "original_commit_id": "c0ffee", "created_at": created, "html_url": f"https://github.com/o/r/pull/3#r{cid}",
        "pull_request_url": "https://api.github.com/repos/o/r/pulls/3",
        "reactions": {"+1": 0, "-1": 0, "heart": 0, "confused": 0, **(reactions or {})},
    }


def human(cid, body, *, reply_to=None, created="2026-12-21T10:00:00Z", path="app/db.py"):
    c = {"id": cid, "body": body, "user": ALICE, "created_at": created, "path": path, "original_line": 20,
         "html_url": f"https://github.com/o/r/pull/3#r{cid}", "pull_request_url": "https://api.github.com/repos/o/r/pulls/3"}
    if reply_to:
        c["in_reply_to_id"] = reply_to
    return c


def client(review_comments, issue_comments=()):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url)
        if request.url.path == "/repos/o/r/pulls/comments":
            return httpx.Response(200, json=list(review_comments))
        if request.url.path == "/repos/o/r/issues/comments":
            return httpx.Response(200, json=list(issue_comments))
        return httpx.Response(404, json={"message": "Not Found"})

    gh = GitHubClient("t", "o/r", http=httpx.Client(transport=httpx.MockTransport(handler)))
    return gh, seen


def test_verdicts_from_reactions_replies_and_code_changes():
    gh, seen = client([
        sam_comment(1, "SQL injection through name", reactions={"+1": 1}),
        sam_comment(2, "Possible open redirect", rule="py-open-redirect"),
        human(3, "> Possible open redirect\n\nFalse positive, the URL is checked in middleware.", reply_to=2),
        sam_comment(4, "Cursor is never closed", line=None),  # code changed under it
        sam_comment(5, "Nitpick about naming", category="Style"),
        sam_comment(6, "Old comment", created="2026-10-01T10:00:00Z"),
        human(7, "@sam missed: no rate limit on the login endpoint", path="app/auth.py"),
    ], [human(8, "@sam missed the token is logged in plain text")])
    rep = collect(gh, days=30, now=NOW)
    assert "since=2026-11-23T00%3A00%3A00Z" in str(seen[0])
    v = {c.id: c.verdict for c in rep.comments}
    assert v == {1: "useful", 2: "wrong", 4: "code changed", 5: "no response"}
    wrong = next(c for c in rep.comments if c.id == 2)
    assert wrong.rule == "py-open-redirect" and wrong.source == "security-scan" and wrong.replies[0]["body"].startswith("False positive")
    assert [m.note for m in rep.missed] == ["no rate limit on the login endpoint", "the token is logged in plain text"]
    assert rep.missed[0].path == "app/auth.py"

    md = to_markdown(rep)
    assert "Sam made 4 review comments." in md
    assert "rule `py-open-redirect`" in md and "Problems Sam missed (2)" in md
    assert "67%" in md  # 2 of 3 responses were useful or led to a change

    cases = rep.cases()
    assert [c["rule"] for c in cases["false_alarms"]] == ["py-open-redirect"] and len(cases["missed"]) == 2


def test_nothing_to_report():
    gh, _ = client([])
    assert "No review comments from Sam" in to_markdown(collect(gh, now=NOW))


def test_cli_needs_a_repo_and_a_token(monkeypatch, capsys):
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    assert cli.main(["feedback"]) == 2
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)
    assert cli.main(["feedback", "--repo", "o/r"]) == 2
    assert "GITHUB_TOKEN" in capsys.readouterr().err


def test_cli_writes_report_and_cases(monkeypatch, tmp_path):
    gh, _ = client([sam_comment(1, "Bad", reactions={"-1": 2})])
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    monkeypatch.setattr("sam_reviewer.github.client.GitHubClient", lambda token, repo, **kw: gh)
    out, cases = tmp_path / "r.md", tmp_path / "c.json"
    assert cli.main(["feedback", "--repo", "o/r", "--out", str(out), "--cases", str(cases), "--trigger", "@sam"]) == 0
    assert "Comments the team called wrong" in out.read_text()
    assert json.loads(cases.read_text())["false_alarms"][0]["title"] == "Bad"
