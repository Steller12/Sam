"""Run Sam inside GitHub Actions: react to pull request events and @sam comments."""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .. import commands, learning, prompts, render
from ..config import Config, ConfigError, load_config_text
from ..diff import FilePatch, attach_full_text, file_patch_from_github
from ..filters import is_path_included
from ..llm import LLMError, LLMProvider, make_provider
from ..memory import Memory
from ..related import RepoIndex
from ..render import State
from ..review import Finding, PRInfo, Reviewer, ReviewResult
from ..security.flow import wants_full_text
from .client import GitHubClient, GitHubError

log = logging.getLogger(__name__)

PR_ACTIONS = {"opened", "reopened", "synchronize", "ready_for_review"}
TRUSTED_ASSOCIATIONS = {"OWNER", "MEMBER", "COLLABORATOR"}
MAX_CHAT_CONTEXT_CHARS = 150_000


class ActionRunner:
    def __init__(
        self,
        gh: GitHubClient,
        event_name: str,
        event: dict[str, Any],
        *,
        config_path: str = ".sam.yaml",
        llm_factory: Callable[[Config], LLMProvider] = make_provider,
        dry_run: bool = False,
    ) -> None:
        self.gh = gh
        self.event_name = event_name
        self.event = event
        self.config_path = config_path
        self.llm_factory = llm_factory
        self.dry_run = dry_run
        self.config: Config = Config()
        self.config_note = ""
        self._llm: LLMProvider | None = None
        self.actions: list[str] = []  # What this run did, for logs and tests.
        self.memory: Memory = Memory.empty()

    # ----------------------------------------------------------------- helpers
    @property
    def llm(self) -> LLMProvider:
        if self._llm is None:
            if self.config.model.get("provider") == "anthropic":
                from ..llm.auth import describe

                print(f"sam: signing in to Claude with {describe()}")
            self._llm = self.llm_factory(self.config)
        return self._llm

    def _note(self, msg: str) -> None:
        log.info(msg)
        self.actions.append(msg)

    def load_config(self, base_sha: str) -> None:
        try:
            text = self.gh.get_file_text(self.config_path, base_sha)
        except GitHubError as exc:
            text = None
            self._note(f"could not read config: {exc}")
        try:
            self.config = load_config_text(text)
        except ConfigError as exc:
            self.config = Config()
            self.config_note = (
                f"> [!WARNING]\n> `{self.config_path}` on the base branch is invalid, so Sam used its defaults: {exc}"
            )
            self._note(f"config error: {exc}")

    def load_config_default_branch(self) -> None:
        repo = self.event.get("repository") or {}
        branch = repo.get("default_branch")
        if not branch:
            try:
                branch = self.gh.get(f"/repos/{self.gh.repo}").get("default_branch", "main")
            except GitHubError:
                branch = "main"
        self.load_config(branch)

    def load_guidelines(self, base_sha: str) -> str:
        k = self.config.knowledge
        limit = k["max_guideline_chars"]
        out: list[str] = []
        used = 0
        for path in k["guideline_files"]:
            try:
                text = self.gh.get_file_text(path, base_sha)
            except GitHubError:
                text = None
            if not text:
                continue
            chunk = f"### {path}\n{text.strip()}"
            if used + len(chunk) > limit:
                chunk = chunk[: max(0, limit - used)]
            if chunk:
                out.append(chunk)
                used += len(chunk)
            if used >= limit:
                break
        return "\n\n".join(out)

    def refresh_memory(self, *, force: bool = False) -> Memory:
        """What Sam has learned from the team, learning again when it is due."""
        if not self.config.learning["enabled"]:
            self.memory = Memory.empty()
            return self.memory
        mem, notes = learning.refresh(self.gh, self.config, force=force, save=not self.dry_run)
        for n in notes:
            self._note(n)
        self.memory = mem
        return mem

    MAX_FULL_FILES = 40
    MAX_FULL_BYTES = 300_000

    def _attach_full_text(self, files: list[FilePatch], head_sha: str) -> None:
        """Fetch whole files so the security checks can follow values across lines.
        Bounded, and any failure just leaves the diff-only view."""
        used = fetched = 0
        for fp in files:
            if fetched >= self.MAX_FULL_FILES or used >= self.MAX_FULL_BYTES:
                break
            if fp.binary or fp.status == "removed" or not fp.added_lines or not wants_full_text(fp.path):
                continue
            try:
                text = self.gh.get_file_text(fp.path, head_sha)
            except GitHubError:
                continue
            fetched += 1
            if text and used + len(text) <= self.MAX_FULL_BYTES and attach_full_text(fp, text):
                used += len(text)

    def _download_base(self, base_sha: str) -> Path | None:
        """The target branch's source files, so the model can see where changed functions
        are called. Only the base (already merged) code is read, never run. Any failure
        just means no callers are shown."""
        if not self.config.reviews["related_code"]:
            return None
        dest = Path(tempfile.mkdtemp(prefix="sam-src-"))
        if self.gh.download_source(base_sha, dest):
            return dest
        shutil.rmtree(dest, ignore_errors=True)
        self._note("could not download the base branch, so callers of changed code are not shown")
        return None

    @staticmethod
    def _is_bot(user: dict[str, Any] | None) -> bool:
        return bool(user) and (user.get("type") == "Bot" or str(user.get("login", "")).endswith("[bot]"))

    def find_summary_comment(self, number: int) -> dict[str, Any] | None:
        for c in self.gh.list_issue_comments(number):
            if self._is_bot(c.get("user")) and render.SUMMARY_MARKER in (c.get("body") or ""):
                return c
        return None

    def _write_summary(self, number: int, existing: dict[str, Any] | None, body: str) -> None:
        if self.dry_run:
            self._note("dry-run: would write summary comment")
            print(body)
            return
        if existing:
            self.gh.update_issue_comment(existing["id"], body)
            self._note("updated summary comment")
        else:
            self.gh.create_issue_comment(number, body)
            self._note("created summary comment")

    def _post_comment(self, number: int, body: str) -> None:
        if self.dry_run:
            self._note("dry-run: would post comment")
            print(body)
            return
        self.gh.create_issue_comment(number, body)
        self._note("posted comment")

    @staticmethod
    def pr_info(pr: dict[str, Any]) -> PRInfo:
        return PRInfo(
            title=pr.get("title") or "",
            description=pr.get("body") or "",
            author=(pr.get("user") or {}).get("login", ""),
            base_ref=(pr.get("base") or {}).get("ref", ""),
            head_ref=(pr.get("head") or {}).get("ref", ""),
            number=pr.get("number"),
        )

    # ------------------------------------------------------------------- entry
    def run(self) -> int:
        sender = self.event.get("sender") or {}
        if self.event_name in ("pull_request", "pull_request_target"):
            return self.handle_pull_request()
        if self._is_bot(sender):
            self._note("ignored: event sent by a bot")
            return 0
        if self.event_name == "issue_comment":
            return self.handle_issue_comment()
        if self.event_name == "pull_request_review_comment":
            return self.handle_review_comment()
        if self.event_name == "schedule":
            # A scheduled run only learns from the team's feedback; it reviews nothing.
            self.load_config_default_branch()
            self.refresh_memory(force=True)
            return 0
        if self.event_name == "workflow_dispatch":
            number = os.environ.get("SAM_PR_NUMBER") or (self.event.get("inputs") or {}).get("pr_number")
            if not number or not str(number).isdigit():
                self._note("workflow_dispatch needs a pr_number input")
                return 1
            pr = self.gh.get_pull(int(number))
            self.load_config(pr["base"]["sha"])
            self.do_review(pr, mode="full")
            return 0
        self._note(f"ignored: unsupported event {self.event_name}")
        return 0

    # -------------------------------------------------------- pull_request
    def skip_reason(self, pr: dict[str, Any], state: State) -> str:
        a = self.config.auto_review
        if not a["enabled"]:
            return "automatic reviews are turned off in the config"
        if state.paused:
            return "reviews are paused on this pull request"
        if pr.get("draft") and not a["drafts"]:
            return "the pull request is a draft"
        if commands.mentions(pr.get("body") or "", self.config.trigger) and re.search(
            rf"{re.escape(self.config.trigger)}\s+ignore\b", pr.get("body") or "", re.IGNORECASE
        ):
            return "the description asks Sam to ignore this pull request"
        title = (pr.get("title") or "").lower()
        for kw in a["ignore_title_keywords"]:
            if kw and str(kw).lower() in title:
                return f"the title contains '{kw}'"
        author = (pr.get("user") or {}).get("login", "")
        if author in a["ignore_usernames"]:
            return f"pull requests by {author} are ignored"
        base = (pr.get("base") or {}).get("ref", "")
        default_branch = ((pr.get("base") or {}).get("repo") or {}).get("default_branch", "")
        if a["base_branches"] and base != default_branch:
            if not any(re.fullmatch(str(p), base) for p in a["base_branches"]):
                return f"base branch {base} is not in auto_review.base_branches"
        labels = {lbl.get("name", "") for lbl in pr.get("labels") or []}
        wanted = [lbl for lbl in a["labels"] if not str(lbl).startswith("!")]
        blocked = [str(lbl)[1:] for lbl in a["labels"] if str(lbl).startswith("!")]
        if any(b in labels for b in blocked):
            return "the pull request has an excluded label"
        if wanted and not any(w in labels for w in wanted):
            return "the pull request has none of the labels in auto_review.labels"
        return ""

    def handle_pull_request(self) -> int:
        action = self.event.get("action")
        if action not in PR_ACTIONS:
            self._note(f"ignored: pull_request action {action}")
            return 0
        number = self.event["pull_request"]["number"]
        pr = self.gh.get_pull(number)
        self.load_config(pr["base"]["sha"])
        summary_comment = self.find_summary_comment(number)
        state = State.parse((summary_comment or {}).get("body"))
        reason = self.skip_reason(pr, state)
        if reason:
            self._note(f"skipped: {reason}")
            return 0
        incremental = action == "synchronize" and self.config.auto_review["incremental"] and bool(state.last_reviewed_sha)
        self.do_review(pr, mode="incremental" if incremental else "full", summary_comment=summary_comment, state=state)
        return 0

    # ----------------------------------------------------------- reviewing
    def _pr_files(self, number: int) -> list[FilePatch]:
        return [file_patch_from_github(f) for f in self.gh.list_pull_files(number)]

    def _existing_fingerprints(self, number: int) -> set[str]:
        bodies = [c.get("body") or "" for c in self.gh.list_review_comments(number) if self._is_bot(c.get("user"))]
        return render.existing_fingerprints(bodies)

    def do_review(
        self,
        pr: dict[str, Any],
        *,
        mode: str,
        summary_comment: dict[str, Any] | None = None,
        state: State | None = None,
        review: bool = True,
    ) -> ReviewResult:
        number = pr["number"]
        head_sha = pr["head"]["sha"]
        if summary_comment is None:
            summary_comment = self.find_summary_comment(number)
        if state is None:
            state = State.parse((summary_comment or {}).get("body"))

        pr_files = self._pr_files(number)
        files_to_review = pr_files
        incremental_range = ""
        if review and mode == "incremental" and state.last_reviewed_sha:
            if state.last_reviewed_sha == head_sha:
                self._note("nothing new since the last review")
                files_to_review = []
            else:
                try:
                    cmp = self.gh.compare(state.last_reviewed_sha, head_sha)
                    if cmp.get("status") in ("ahead",):
                        in_pr = {f.path for f in pr_files}
                        files_to_review = [
                            file_patch_from_github(f) for f in cmp.get("files", []) if f.get("filename") in in_pr
                        ]
                        incremental_range = f"{state.last_reviewed_sha[:7]}..{head_sha[:7]}"
                    else:
                        self._note("history was rewritten; doing a full review")
                except GitHubError as exc:
                    self._note(f"compare failed ({exc.status}); doing a full review")

        self._attach_full_text(files_to_review, head_sha)
        memory = self.refresh_memory() if review else self.memory
        source_dir = self._download_base(pr["base"]["sha"]) if review and files_to_review else None
        try:
            reviewer = Reviewer(
                self.config,
                self.llm,
                self.load_guidelines(pr["base"]["sha"]),
                memory,
                repo=RepoIndex(source_dir) if source_dir else None,
            )
            result = reviewer.review(
                self.pr_info(pr),
                files_to_review,
                summary_files=pr_files,
                existing_fingerprints=self._existing_fingerprints(number) if review else set(),
                do_review=review,
            )
        finally:
            if source_dir:
                shutil.rmtree(source_dir, ignore_errors=True)

        # Comments must sit on lines of the pull request's own diff.
        pr_map = {f.path: f for f in pr_files}
        still_inline: list[Finding] = []
        for f in result.inline:
            fp = pr_map.get(f.path)
            if fp and f.end_line in fp.commentable_lines:
                if f.start_line not in fp.commentable_lines or fp.hunk_of(f.start_line) != fp.hunk_of(f.end_line):
                    f.start_line = f.end_line
                    f.suggestion = ""
                still_inline.append(f)
            else:
                f.suggestion = ""
                result.outside_diff.append(f)
        result.inline = still_inline

        if review:
            self._post_review(number, head_sha, result, incremental_range)
            state.last_reviewed_sha = head_sha

        previous = (summary_comment or {}).get("body")
        body = render.summary_comment(
            self.config,
            state,
            summary=result.summary,
            result=result if review else None,
            note=self.config_note,
            previous_body=previous,
            learned=learning.describe(self.memory),
        )
        self._write_summary(number, summary_comment, body)

        if result.summary and self.config.reviews["summary_in_description"]:
            new_body = render.update_description(pr.get("body"), result.summary)
            if new_body != (pr.get("body") or ""):
                if self.dry_run:
                    self._note("dry-run: would update description")
                else:
                    self.gh.update_pull_body(number, new_body)
                    self._note("updated description")
        return result

    def _post_review(self, number: int, head_sha: str, result: ReviewResult, incremental_range: str) -> None:
        if not (result.inline or result.outside_diff or result.overflow or result.errors):
            self._note("no findings to post")
            return
        comments = []
        for f in result.inline:
            c: dict[str, Any] = {"path": f.path, "body": render.inline_comment_body(f), "line": f.end_line, "side": "RIGHT"}
            if f.start_line < f.end_line:
                c["start_line"] = f.start_line
                c["start_side"] = "RIGHT"
            comments.append(c)
        event = "COMMENT"
        if self.config.reviews["request_changes_workflow"] and result.has_blocking:
            event = "REQUEST_CHANGES"
        body = render.review_body(result, incremental_range=incremental_range)
        if self.dry_run:
            self._note(f"dry-run: would post review ({event}) with {len(comments)} inline comments")
            print(json.dumps({"event": event, "body": body, "comments": comments}, indent=2))
            return
        try:
            self.gh.create_review(number, commit_id=head_sha, body=body, event=event, comments=comments)
            self._note(f"posted review ({event}) with {len(comments)} inline comments")
        except GitHubError as exc:
            if exc.status != 422 or not comments:
                raise
            # GitHub refused a line position; post everything in the review body instead.
            result.outside_diff = result.inline + result.outside_diff
            result.inline = []
            body = render.review_body(result, incremental_range=incremental_range)
            self.gh.create_review(number, commit_id=head_sha, body=body, event=event, comments=[])
            self._note("posted review without inline comments after GitHub refused a line position")

    # ------------------------------------------------------- issue comments
    def _allowed(self, comment: dict[str, Any]) -> bool:
        if self.config.chat["allow_non_members"]:
            return True
        return comment.get("author_association") in TRUSTED_ASSOCIATIONS

    def handle_issue_comment(self) -> int:
        if self.event.get("action") != "created":
            return 0
        issue = self.event.get("issue") or {}
        if not issue.get("pull_request"):
            self._note("ignored: comment is not on a pull request")
            return 0
        comment = self.event["comment"]
        number = issue["number"]
        pr = self.gh.get_pull(number)
        self.load_config(pr["base"]["sha"])
        cmd = commands.parse(comment.get("body") or "", self.config.trigger)
        if cmd is None:
            self._note("ignored: Sam was not mentioned")
            return 0
        if not self._allowed(comment):
            self._note("ignored: commenter is not a member or collaborator")
            return 0
        if not self.dry_run:
            self.gh.add_reaction(comment["id"], "eyes")
        return self.execute(cmd, pr, comment)

    def execute(self, cmd: commands.Command, pr: dict[str, Any], comment: dict[str, Any]) -> int:
        number = pr["number"]
        trigger = self.config.trigger
        if cmd.name in ("review", "full_review"):
            summary_comment = self.find_summary_comment(number)
            state = State.parse((summary_comment or {}).get("body"))
            mode = "incremental" if cmd.name == "review" and state.last_reviewed_sha else "full"
            self.do_review(pr, mode=mode, summary_comment=summary_comment, state=state)
        elif cmd.name == "summary":
            self.do_review(pr, mode="full", review=False)
        elif cmd.name in ("pause", "resume", "ignore"):
            paused = cmd.name != "resume"
            summary_comment = self.find_summary_comment(number)
            state = State.parse((summary_comment or {}).get("body"))
            state.paused = paused
            previous = (summary_comment or {}).get("body")
            if previous:
                # Keep the overview and review status from the earlier run.
                body = _replace_state_and_notice(previous, state, self.config)
            else:
                body = render.summary_comment(self.config, state, summary=None)
            self._write_summary(number, summary_comment, body)
            word = "paused" if paused else "resumed"
            self._post_comment(
                number,
                f"Automatic reviews are {word} on this pull request."
                + (f" Comment `{trigger} resume` to turn them back on." if paused else "")
                + f"\n\n{render.CHAT_MARKER}",
            )
        elif cmd.name == "help":
            self._post_comment(number, "Here is what I can do:\n\n" + render.commands_help(self.config) + f"\n\n{render.CHAT_MARKER}")
        elif cmd.name == "config":
            note = f"\n\n{self.config_note}" if self.config_note else ""
            self._post_comment(
                number,
                f"Settings in use (from `{self.config_path}` on the base branch, plus defaults):{note}\n\n"
                f"```yaml\n{self.config.to_yaml()}```\n\n{render.CHAT_MARKER}",
            )
        elif cmd.name == "missed":
            self._post_comment(number, render.MISSED_ACK + f"\n\n{render.CHAT_MARKER}")
        elif cmd.name == "ask":
            if not self.config.chat["enabled"]:
                self._note("ignored: chat is turned off")
                return 0
            self.answer_question(pr, cmd.argument, comment)
        return 0

    def _diff_context(self, number: int) -> str:
        files = self._pr_files(number)
        out: list[str] = []
        used = 0
        for fp in files:
            ok, _ = is_path_included(fp.path, self.config)
            if not ok or fp.status == "removed":
                continue
            text = fp.annotated()
            if used + len(text) > MAX_CHAT_CONTEXT_CHARS:
                out.append(f"## File: {fp.path} (diff omitted for length)")
                continue
            out.append(text)
            used += len(text)
        return "\n\n".join(out)

    def answer_question(self, pr: dict[str, Any], question: str, comment: dict[str, Any]) -> None:
        number = pr["number"]
        info = self.pr_info(pr)
        history = []
        for c in self.gh.list_issue_comments(number)[-15:]:
            if c.get("id") == comment.get("id"):
                continue
            body = (c.get("body") or "")
            if render.SUMMARY_MARKER in body:
                continue
            history.append(f"{(c.get('user') or {}).get('login', 'someone')}: {body[:2000]}")
        user = "\n\n".join(
            [
                prompts.wrap(
                    "pull_request",
                    f"Title: {info.title}\nAuthor: {info.author}\nBranches: {info.head_ref} -> {info.base_ref}\n"
                    f"Description:\n{info.description[:8000] or '(no description)'}",
                ),
                prompts.wrap("diff", self._diff_context(number)),
                prompts.wrap("conversation", "\n\n".join(history) or "(no earlier comments)"),
                f"Question from {(comment.get('user') or {}).get('login', 'a developer')}:\n"
                + prompts.wrap("conversation", question or "(no question given)"),
            ]
        )
        try:
            answer = self.llm.complete_text(prompts.chat_system_prompt(self.config), user)
        except LLMError as exc:
            answer = f"Sorry, I could not answer that just now: {exc}"
        quoted = "\n".join("> " + ln for ln in (question or "").strip().splitlines()[:6])
        body = (f"{quoted}\n\n" if quoted else "") + answer + f"\n\n{render.CHAT_MARKER}"
        self._post_comment(number, body)

    # ------------------------------------------------- review comment threads
    def handle_review_comment(self) -> int:
        if self.event.get("action") != "created":
            return 0
        comment = self.event["comment"]
        number = self.event["pull_request"]["number"]
        pr = self.gh.get_pull(number)
        self.load_config(pr["base"]["sha"])
        if not self.config.chat["enabled"]:
            return 0
        body = comment.get("body") or ""
        root_id = comment.get("in_reply_to_id")
        root: dict[str, Any] | None = None
        if root_id:
            try:
                root = self.gh.get_review_comment(root_id)
            except GitHubError:
                root = None
        on_sam_thread = bool(root) and self._is_bot(root.get("user")) and render.INLINE_MARKER in (root.get("body") or "")
        if not (on_sam_thread or commands.mentions(body, self.config.trigger)):
            self._note("ignored: review comment is not for Sam")
            return 0
        if not self._allowed(comment):
            self._note("ignored: commenter is not a member or collaborator")
            return 0
        thread_root_id = root_id or comment["id"]
        cmd = commands.parse(body, self.config.trigger)
        if cmd is not None and cmd.name == "missed":
            # A report for `sam feedback`; no model call needed.
            reply = render.MISSED_ACK + f"\n\n{render.CHAT_MARKER}"
            if self.dry_run:
                self._note("dry-run: would acknowledge a missed-issue report")
                print(reply)
            else:
                self.gh.reply_to_review_comment(number, thread_root_id, reply)
                self._note("acknowledged a missed-issue report")
            return 0
        thread = [
            c
            for c in self.gh.list_review_comments(number)
            if c.get("id") == thread_root_id or c.get("in_reply_to_id") == thread_root_id
        ]
        thread.sort(key=lambda c: c.get("created_at", ""))
        convo = "\n\n".join(
            f"{(c.get('user') or {}).get('login', 'someone')}: {(c.get('body') or '')[:4000]}" for c in thread
        )
        info = self.pr_info(pr)
        user = "\n\n".join(
            [
                prompts.wrap("pull_request", f"Title: {info.title}\nAuthor: {info.author}"),
                f"File: {comment.get('path', '')}",
                prompts.wrap("diff", comment.get("diff_hunk") or ""),
                prompts.wrap("conversation", convo or body),
                "Reply to the latest message in this review thread. If the developer pushes back on a finding and "
                "they are right, say so plainly.",
            ]
        )
        try:
            answer = self.llm.complete_text(prompts.chat_system_prompt(self.config), user)
        except LLMError as exc:
            answer = f"Sorry, I could not answer that just now: {exc}"
        reply = answer + f"\n\n{render.CHAT_MARKER}"
        if self.dry_run:
            self._note("dry-run: would reply in review thread")
            print(reply)
        else:
            self.gh.reply_to_review_comment(number, thread_root_id, reply)
            self._note("replied in review thread")
        return 0


def _replace_state_and_notice(previous: str, state: State, config: Config) -> str:
    notice = render.paused_notice(config)
    body = previous.replace("\n\n" + notice, "")
    if render.STATE_RE.search(body):
        body = render.STATE_RE.sub(lambda _m: state.to_marker(), body)
    else:
        body = body.rstrip() + "\n\n" + state.to_marker()
    if state.paused:
        body = body.replace("## Sam review", "## Sam review\n\n" + notice, 1)
    return body


def run_from_env(env: dict[str, str] | None = None, *, dry_run: bool = False) -> int:
    env = dict(os.environ if env is None else env)
    token = env.get("GITHUB_TOKEN") or env.get("INPUT_GITHUB_TOKEN")
    repo = env.get("GITHUB_REPOSITORY")
    event_name = env.get("GITHUB_EVENT_NAME")
    event_path = env.get("GITHUB_EVENT_PATH")
    missing = [n for n, v in (("GITHUB_TOKEN", token), ("GITHUB_REPOSITORY", repo), ("GITHUB_EVENT_NAME", event_name), ("GITHUB_EVENT_PATH", event_path)) if not v]
    if missing:
        print(f"sam: missing environment variables: {', '.join(missing)}. Run this inside GitHub Actions.")
        return 2
    with open(event_path, encoding="utf-8") as fh:  # type: ignore[arg-type]
        event = json.load(fh)
    gh = GitHubClient(token, repo, api_url=env.get("GITHUB_API_URL", "https://api.github.com"))  # type: ignore[arg-type]
    runner = ActionRunner(
        gh,
        event_name,  # type: ignore[arg-type]
        event,
        config_path=env.get("SAM_CONFIG_PATH") or ".sam.yaml",
        dry_run=dry_run or env.get("SAM_DRY_RUN", "").lower() in ("1", "true", "yes"),
    )
    try:
        code = runner.run()
    except LLMError as exc:
        print(f"::error::Sam could not finish: {exc}")
        return 1
    except GitHubError as exc:
        print(f"::error::Sam could not finish: {exc}")
        return 1
    for line in runner.actions:
        print(f"sam: {line}")
    return code
