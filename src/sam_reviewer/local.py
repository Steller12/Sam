"""Review a local git diff from the command line."""

from __future__ import annotations

import os
import subprocess

from .config import Config
from .diff import FilePatch, parse_git_diff
from .review import PRInfo


class GitError(RuntimeError):
    pass


def _git(*args: str, cwd: str | None = None) -> str:
    try:
        out = subprocess.run(
            ["git", *args], cwd=cwd, check=True, capture_output=True, text=True, encoding="utf-8", errors="replace"
        )
    except FileNotFoundError as exc:
        raise GitError("git is not installed") from exc
    except subprocess.CalledProcessError as exc:
        raise GitError(exc.stderr.strip() or f"git {' '.join(args)} failed") from exc
    return out.stdout


def repo_root(cwd: str | None = None) -> str:
    return _git("rev-parse", "--show-toplevel", cwd=cwd).strip()


def guess_base(cwd: str | None = None) -> str:
    for ref in ("origin/HEAD", "origin/main", "origin/master", "main", "master"):
        try:
            _git("rev-parse", "--verify", "--quiet", ref, cwd=cwd)
            return ref
        except GitError:
            continue
    raise GitError("Could not find a base branch. Pass --base <branch>.")


def local_diff(
    *, base: str | None = None, staged: bool = False, uncommitted: bool = False, cwd: str | None = None
) -> tuple[list[FilePatch], PRInfo]:
    common = ["diff", "--no-color", "--no-ext-diff", "-M", "--unified=3"]
    branch = _git("rev-parse", "--abbrev-ref", "HEAD", cwd=cwd).strip()
    if staged:
        text = _git(*common, "--cached", cwd=cwd)
        info = PRInfo(title=f"Staged changes on {branch}", head_ref=branch, base_ref="HEAD")
    elif uncommitted:
        text = _git(*common, "HEAD", cwd=cwd)
        info = PRInfo(title=f"Uncommitted changes on {branch}", head_ref=branch, base_ref="HEAD")
    else:
        base = base or guess_base(cwd)
        text = _git(*common, f"{base}...HEAD", cwd=cwd)
        log_lines = _git("log", "--format=- %s", f"{base}..HEAD", cwd=cwd).strip()
        info = PRInfo(
            title=f"Changes on {branch} compared with {base}",
            description=("Commits:\n" + log_lines) if log_lines else "",
            head_ref=branch,
            base_ref=base,
        )
    return parse_git_diff(text), info


def read_guidelines(config: Config, root: str) -> str:
    k = config.knowledge
    limit = k["max_guideline_chars"]
    out: list[str] = []
    used = 0
    for rel in k["guideline_files"]:
        path = os.path.join(root, rel)
        if not os.path.isfile(path):
            continue
        with open(path, encoding="utf-8", errors="replace") as fh:
            chunk = f"### {rel}\n{fh.read().strip()}"
        chunk = chunk[: max(0, limit - used)]
        if chunk:
            out.append(chunk)
            used += len(chunk)
        if used >= limit:
            break
    return "\n\n".join(out)
