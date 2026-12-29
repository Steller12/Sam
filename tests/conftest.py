from __future__ import annotations

import base64
import json
import re
from typing import Any, Callable

import httpx
import pytest

from sam_reviewer import prompts
from sam_reviewer.github.client import GitHubClient

SAMPLE_PATCH = """@@ -1,4 +1,6 @@
 import os
-def load(path):
+def load(path, mode="r"):
+    f = open(path, mode)
+    return f.read()

 def other():"""

SECOND_PATCH = """@@ -10,3 +10,4 @@ class Thing:
     def a(self):
         return 1
+    # TODO: remove
     def b(self):"""


class FakeLLM:
    """Scripted stand-in for a model provider."""

    name = "fake"

    def __init__(
        self,
        review: Callable[[str], dict] | dict | None = None,
        summary: dict | None = None,
        text: str = "Here is my answer.",
        verify: Callable[[str], dict] | dict | None = None,
    ) -> None:
        self.verify = verify if verify is not None else {"verdicts": []}
        self.review = review if review is not None else {"file_summaries": [], "comments": []}
        self.summary = summary or {
            "summary": ["**Bug Fix**: Files are now opened with an explicit mode."],
            "walkthrough": "The loader gains a mode argument.",
            "changes": [{"files": ["app/loader.py"], "summary": "Adds a mode argument to load."}],
            "sequence_diagram": "",
            "effort_score": 2,
            "effort_minutes": 5,
            "poem": "",
        }
        self.text = text
        self.calls: list[dict[str, Any]] = []

    def complete_json(self, system: str, user: str, schema: dict) -> dict:
        kind = {id(prompts.REVIEW_SCHEMA): "review", id(prompts.VERIFY_SCHEMA): "verify"}.get(id(schema), "summary")
        self.calls.append({"kind": kind, "system": system, "user": user})
        if kind == "verify":
            return self.verify(user) if callable(self.verify) else json.loads(json.dumps(self.verify))
        if kind == "review":
            return self.review(user) if callable(self.review) else json.loads(json.dumps(self.review))
        return dict(self.summary)

    def complete_text(self, system: str, user: str) -> str:
        self.calls.append({"kind": "text", "system": system, "user": user})
        return self.text


def comment(path: str, start: int, end: int, severity: str = "major", title: str = "Problem", **kw: Any) -> dict:
    return {
        "path": path,
        "start_line": start,
        "end_line": end,
        "severity": severity,
        "category": kw.get("category", "bug"),
        "title": title,
        "body": kw.get("body", "Explanation."),
        "suggestion": kw.get("suggestion", ""),
    }


class FakeGitHub:
    """An in-memory GitHub REST API served through httpx.MockTransport."""

    BOT = {"login": "github-actions[bot]", "type": "Bot"}

    def __init__(self) -> None:
        self.pulls: dict[int, dict] = {}
        self.files: dict[int, list[dict]] = {}
        self.compares: dict[tuple[str, str], dict] = {}
        self.contents: dict[tuple[str, str], str] = {}
        self.tarballs: dict[str, bytes] = {}
        self.issue_comments: list[dict] = []
        self.review_comments: list[dict] = []
        self.reviews: list[dict] = []
        self.reactions: list[tuple[int, str]] = []
        self.reject_inline_once = False
        self._next_id = 1000
        self.requests: list[tuple[str, str]] = []

    def _id(self) -> int:
        self._next_id += 1
        return self._next_id

    def add_pr(self, number: int = 7, **overrides: Any) -> dict:
        pr = {
            "number": number,
            "title": "Add mode argument to load",
            "body": "Lets callers choose the file mode.",
            "draft": False,
            "user": {"login": "alice", "type": "User"},
            "labels": [],
            "base": {"ref": "main", "sha": "base000", "repo": {"default_branch": "main"}},
            "head": {"ref": "feature", "sha": "aaa1111"},
        }
        pr.update(overrides)
        self.pulls[number] = pr
        self.files[number] = [
            {"filename": "app/loader.py", "status": "modified", "patch": SAMPLE_PATCH, "additions": 3, "deletions": 1}
        ]
        return pr

    def handler(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        self.requests.append((method, path))
        body = json.loads(request.content) if request.content else {}

        if m := re.fullmatch(r"/repos/o/r/pulls/(\d+)", path):
            n = int(m.group(1))
            if method == "PATCH":
                self.pulls[n]["body"] = body["body"]
            return httpx.Response(200, json=self.pulls[n])
        if m := re.fullmatch(r"/repos/o/r/pulls/(\d+)/files", path):
            return httpx.Response(200, json=self.files[int(m.group(1))])
        if m := re.fullmatch(r"/repos/o/r/tarball/(.+)", path):
            if m.group(1) not in self.tarballs:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, content=self.tarballs[m.group(1)])
        if m := re.fullmatch(r"/repos/o/r/compare/(.+)\.\.\.(.+)", path):
            key = (m.group(1), m.group(2))
            if key not in self.compares:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json=self.compares[key])
        if m := re.fullmatch(r"/repos/o/r/contents/(.+)", path):
            key = (m.group(1), request.url.params.get("ref", ""))
            if key not in self.contents:
                return httpx.Response(404, json={"message": "Not Found"})
            data = base64.b64encode(self.contents[key].encode()).decode()
            return httpx.Response(200, json={"type": "file", "encoding": "base64", "content": data})
        if m := re.fullmatch(r"/repos/o/r/issues/(\d+)/comments", path):
            if method == "POST":
                c = {"id": self._id(), "body": body["body"], "user": self.BOT, "issue": int(m.group(1))}
                self.issue_comments.append(c)
                return httpx.Response(201, json=c)
            return httpx.Response(200, json=[c for c in self.issue_comments if c.get("issue") == int(m.group(1))])
        if m := re.fullmatch(r"/repos/o/r/issues/comments/(\d+)", path):
            c = next(c for c in self.issue_comments if c["id"] == int(m.group(1)))
            c["body"] = body["body"]
            return httpx.Response(200, json=c)
        if m := re.fullmatch(r"/repos/o/r/issues/comments/(\d+)/reactions", path):
            self.reactions.append((int(m.group(1)), body["content"]))
            return httpx.Response(201, json={})
        if m := re.fullmatch(r"/repos/o/r/pulls/(\d+)/comments", path):
            return httpx.Response(200, json=self.review_comments)
        if m := re.fullmatch(r"/repos/o/r/pulls/comments/(\d+)", path):
            c = next((c for c in self.review_comments if c["id"] == int(m.group(1))), None)
            return httpx.Response(200, json=c) if c else httpx.Response(404, json={"message": "Not Found"})
        if m := re.fullmatch(r"/repos/o/r/pulls/(\d+)/comments/(\d+)/replies", path):
            c = {
                "id": self._id(),
                "body": body["body"],
                "user": self.BOT,
                "in_reply_to_id": int(m.group(2)),
                "created_at": "2026-12-20T12:00:00Z",
            }
            self.review_comments.append(c)
            return httpx.Response(201, json=c)
        if m := re.fullmatch(r"/repos/o/r/pulls/(\d+)/reviews", path):
            if self.reject_inline_once and body.get("comments"):
                self.reject_inline_once = False
                return httpx.Response(422, json={"message": "Line could not be resolved"})
            review = {"id": self._id(), **body}
            self.reviews.append(review)
            for c in body.get("comments", []):
                self.review_comments.append(
                    {"id": self._id(), "user": self.BOT, "created_at": "2026-12-20T11:00:00Z", **c}
                )
            return httpx.Response(200, json=review)
        return httpx.Response(404, json={"message": f"unhandled {method} {path}"})

    def client(self) -> GitHubClient:
        http = httpx.Client(transport=httpx.MockTransport(self.handler))
        return GitHubClient("t0ken", "o/r", http=http)

    def summary_comments(self) -> list[dict]:
        return [c for c in self.issue_comments if "<!-- sam:summary -->" in c["body"]]


@pytest.fixture
def fake_github() -> FakeGitHub:
    return FakeGitHub()
