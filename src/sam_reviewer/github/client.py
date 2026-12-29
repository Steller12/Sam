"""A small GitHub REST client with only what Sam needs."""

from __future__ import annotations

import base64
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx


class GitHubError(RuntimeError):
    def __init__(self, status: int, message: str) -> None:
        super().__init__(f"GitHub API error {status}: {message}")
        self.status = status


class GitHubClient:
    def __init__(
        self,
        token: str,
        repo: str,
        *,
        api_url: str = "https://api.github.com",
        http: httpx.Client | None = None,
    ) -> None:
        self.repo = repo
        self.api_url = api_url.rstrip("/")
        self.http = http or httpx.Client(timeout=60)
        self.headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "sam-reviewer",
        }

    # ------------------------------------------------------------ transport
    def _url(self, path: str) -> str:
        return path if path.startswith("http") else f"{self.api_url}{path}"

    def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        url = self._url(path)
        for attempt in range(4):
            resp = self.http.request(method, url, headers=self.headers, **kwargs)
            retry_after = resp.headers.get("retry-after")
            limited = resp.status_code == 429 or (
                resp.status_code == 403 and resp.headers.get("x-ratelimit-remaining") == "0"
            )
            if resp.status_code >= 500 or limited:
                if attempt < 3:
                    wait = int(retry_after) if retry_after and retry_after.isdigit() else 2**attempt
                    time.sleep(min(wait, 30))
                    continue
            break
        if resp.status_code >= 400:
            try:
                message = resp.json().get("message", resp.text)
            except ValueError:
                message = resp.text
            raise GitHubError(resp.status_code, str(message)[:500])
        return resp

    def download_source(self, sha: str, dest: Path) -> bool:
        """Unpack the repository's source files at `sha` into `dest` (read as text only).
        GitHub answers with a redirect to a short-lived download link; the token is not
        sent to that other host."""
        from ..related import download_tarball

        return download_tarball(self._url(f"/repos/{self.repo}/tarball/{sha}"), dest, headers=self.headers, client=self.http)

    def get(self, path: str, **params: Any) -> Any:
        return self.request("GET", path, params=params or None).json()

    def paginate(self, path: str, *, limit: int = 3000, **params: Any) -> list[Any]:
        params = {"per_page": 100, **params}
        out: list[Any] = []
        url: str | None = path
        first = True
        while url and len(out) < limit:
            resp = self.request("GET", url, params=params if first else None)
            first = False
            data = resp.json()
            if isinstance(data, dict) and "files" in data:
                data = data["files"]
            out.extend(data)
            url = resp.links.get("next", {}).get("url")
        return out[:limit]

    # ------------------------------------------------------------- repository
    @property
    def _r(self) -> str:
        return f"/repos/{self.repo}"

    def get_pull(self, number: int) -> dict[str, Any]:
        return self.get(f"{self._r}/pulls/{number}")

    def list_pull_files(self, number: int) -> list[dict[str, Any]]:
        return self.paginate(f"{self._r}/pulls/{number}/files")

    def compare(self, base: str, head: str) -> dict[str, Any]:
        return self.get(f"{self._r}/compare/{quote(base, safe='')}...{quote(head, safe='')}")

    def get_file_text(self, path: str, ref: str) -> str | None:
        try:
            data = self.get(f"{self._r}/contents/{quote(path)}", ref=ref)
        except GitHubError as exc:
            if exc.status == 404:
                return None
            raise
        if not isinstance(data, dict) or data.get("type") != "file":
            return None
        if data.get("encoding") == "base64":
            return base64.b64decode(data.get("content", "")).decode("utf-8", errors="replace")
        return data.get("content")

    # --------------------------------------------------------------- comments
    def list_issue_comments(self, number: int) -> list[dict[str, Any]]:
        return self.paginate(f"{self._r}/issues/{number}/comments")

    def create_issue_comment(self, number: int, body: str) -> dict[str, Any]:
        return self.request("POST", f"{self._r}/issues/{number}/comments", json={"body": body}).json()

    def update_issue_comment(self, comment_id: int, body: str) -> dict[str, Any]:
        return self.request("PATCH", f"{self._r}/issues/comments/{comment_id}", json={"body": body}).json()

    def list_review_comments(self, number: int) -> list[dict[str, Any]]:
        return self.paginate(f"{self._r}/pulls/{number}/comments")

    def get_review_comment(self, comment_id: int) -> dict[str, Any]:
        return self.get(f"{self._r}/pulls/comments/{comment_id}")

    def reply_to_review_comment(self, number: int, comment_id: int, body: str) -> dict[str, Any]:
        return self.request(
            "POST", f"{self._r}/pulls/{number}/comments/{comment_id}/replies", json={"body": body}
        ).json()

    def create_review(
        self,
        number: int,
        *,
        commit_id: str,
        body: str,
        event: str,
        comments: list[dict[str, Any]],
    ) -> dict[str, Any]:
        payload = {"commit_id": commit_id, "body": body, "event": event, "comments": comments}
        return self.request("POST", f"{self._r}/pulls/{number}/reviews", json=payload).json()

    def update_pull_body(self, number: int, body: str) -> dict[str, Any]:
        return self.request("PATCH", f"{self._r}/pulls/{number}", json={"body": body}).json()

    def add_reaction(self, comment_id: int, content: str, *, review_comment: bool = False) -> None:
        kind = "pulls/comments" if review_comment else "issues/comments"
        try:
            self.request("POST", f"{self._r}/{kind}/{comment_id}/reactions", json={"content": content})
        except GitHubError:
            pass  # A missing reaction is never worth failing the run.
