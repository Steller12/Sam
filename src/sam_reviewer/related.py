"""Code around a change that the diff alone does not show.

Two kinds, both found without a model call and kept small:

- the start of the function each change sits in (its signature and the checks
  above the change), taken from the whole new file when Sam has it;
- where the functions the change defines or edits are called elsewhere in the
  repository, so the model can see what callers pass in and expect back.

The repository is read as plain text and nothing in it is run.
"""

from __future__ import annotations

import os
import re
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Iterable

if TYPE_CHECKING:
    import httpx

from .diff import FilePatch
from .filters import glob_match
from .security.rules import CODE, is_test_path

# Lines that declare a function or method, per language.
_PY = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(")
_RB = re.compile(r"^\s*def\s+(?:self\.)?([A-Za-z_]\w*[?!]?)")
_GO = re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*[(\[]")
_RS = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+\S+\s+)?fn\s+([A-Za-z_]\w*)")
_JS = re.compile(
    r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\("
    r"|^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?"
    r"(?:function\b|\([^()]*\)\s*(?::\s*[^=]+)?=>|[A-Za-z_$][\w$]*\s*=>)"
    r"|^\s*(?:(?:public|private|protected|static|async|readonly|override|get|set)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*\([^()]*\)\s*(?::\s*[^={;]+)?\{\s*$"
)
_PHP = re.compile(r"^\s*(?:(?:public|private|protected|static|final|abstract)\s+)*function\s+&?([A-Za-z_]\w*)\s*\(")
_CLIKE = re.compile(
    r"^\s*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|override|virtual|async|"
    r"extern|inline|unsafe|sealed|partial|suspend|open|fun)\s+)*(?:[\w<>\[\],.?*&:]+\s+)+([A-Za-z_]\w*)\s*\([^;]*$"
)
_BY_EXT = {
    ".py": (_PY,), ".rb": (_RB,), ".go": (_GO,), ".rs": (_RS,), ".php": (_PHP,),
    ".js": (_JS,), ".jsx": (_JS,), ".mjs": (_JS,), ".cjs": (_JS,), ".ts": (_JS,), ".tsx": (_JS,),
    ".java": (_CLIKE,), ".kt": (_CLIKE,), ".cs": (_CLIKE,), ".c": (_CLIKE,), ".h": (_CLIKE,),
    ".cc": (_CLIKE,), ".cpp": (_CLIKE,), ".hpp": (_CLIKE,), ".scala": (_CLIKE,), ".swift": (_CLIKE,),
}
_ALL = (_PY, _GO, _RS, _JS, _PHP)
NOT_NAMES = {"if", "for", "while", "switch", "catch", "return", "new", "else", "elif", "with", "throw", "await",
             "in", "of", "do", "try", "until", "unless", "foreach", "using", "lock", "fixed", "sizeof", "typeof"}
COMMON = {
    "main", "init", "__init__", "setup", "teardown", "test", "get", "set", "run", "call", "close", "open", "read",
    "write", "update", "create", "delete", "remove", "handle", "render", "start", "stop", "load", "save", "parse",
    "build", "apply", "execute", "process", "tostring", "equals", "hashcode", "constructor", "index", "show",
    "next", "reset", "clear", "add", "send", "list", "find", "fetch", "check", "validate", "default", "value",
}

MAX_SYMBOLS = 8  # functions looked up per review
CALLERS_PER_SYMBOL = 3
GENERIC_CALLS = 25  # a name called this often is too common to point at the right function
ABOVE_LINES = 40  # most lines shown above a change, back to the start of its function
MAX_REPO_FILES = 20_000
MAX_FILE_BYTES = 400_000
MAX_TARBALL_BYTES = 80_000_000


def declared_name(line: str, path: str = "") -> str | None:
    """The name of the function this line declares, if it declares one."""
    ext = os.path.splitext(path)[1].lower()
    for pattern in _BY_EXT.get(ext, _ALL):
        m = pattern.match(line)
        if m:
            name = next((g for g in m.groups() if g), None)
            if name and name not in NOT_NAMES and not line.lstrip().startswith(tuple(f"{k} " for k in NOT_NAMES)):
                return name
    return None


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def changed_symbols(files: Iterable[FilePatch], limit: int = MAX_SYMBOLS) -> list[str]:
    """Functions the change defines, or edits the body of, worth looking up callers for."""
    out: list[str] = []

    def add(name: str | None) -> None:
        if (
            name and len(name) >= 4 and name.lower() not in COMMON and not name.lower().startswith("test")
            and name not in out
        ):
            out.append(name)

    for fp in files:
        if is_test_path(fp.path):
            continue
        for h in fp.hunks:
            for ln in h.lines:
                if ln.kind == "+":
                    add(declared_name(ln.text, fp.path))
            if any(ln.kind != " " for ln in h.lines):
                add(declared_name(h.section, fp.path))
    return out[:limit]


def function_start(fp: FilePatch) -> list[tuple[int, int, int]]:
    """For each hunk: (from, to, change) lines of the new file above the hunk, back to
    the line that starts the enclosing function. Empty without the whole file."""
    if fp.full_text is None:
        return []
    lines = fp.full_text.splitlines()
    out: list[tuple[int, int, int]] = []
    starts: set[int] = set()
    for h in fp.hunks:
        first = next((ln.new_no for ln in h.lines if ln.kind == "+" and ln.new_no), None)
        if first is None or h.new_start <= 1:
            continue
        top = h.new_start - 1  # last line above the hunk
        ref_indent = _indent(lines[first - 1]) if first <= len(lines) else 0
        start = None
        for n in range(top, max(0, top - ABOVE_LINES * 3), -1):
            text = lines[n - 1]
            if text.strip() and _indent(text) < ref_indent and declared_name(text, fp.path):
                start = n
                break
        if start is None or start in starts:
            continue  # the same function was already shown for an earlier hunk
        starts.add(start)
        if top - start + 1 > ABOVE_LINES:
            start_shown = start  # keep the signature, then the lines just above the change
            out.append((start_shown, start_shown, first))
            out.append((top - ABOVE_LINES + 2, top, first))
        else:
            out.append((start, top, first))
    return out


@dataclass
class Caller:
    path: str
    line: int
    text: str


class RepoIndex:
    """Plain-text search over a folder of source files (a checkout or an unpacked tarball)."""

    def __init__(self, root: Path, files: list[tuple[str, Path]] | None = None) -> None:
        self.root = root
        self._files = files

    def files(self) -> list[tuple[str, Path]]:
        if self._files is None:
            found: list[tuple[str, Path]] = []
            for dirpath, dirnames, filenames in os.walk(self.root):
                dirnames[:] = [d for d in dirnames if not d.startswith(".") and d not in ("node_modules", "vendor", "dist", "build", "target", "__pycache__")]
                for name in filenames:
                    if any(glob_match(p, name) for p in CODE):
                        full = Path(dirpath) / name
                        if full.is_symlink():
                            continue
                        found.append((full.relative_to(self.root).as_posix(), full))
                        if len(found) >= MAX_REPO_FILES:
                            break
                if len(found) >= MAX_REPO_FILES:
                    break
            self._files = sorted(found)
        return self._files

    def callers(self, names: list[str], exclude: set[str], per_name: int = CALLERS_PER_SYMBOL) -> dict[str, list[Caller]]:
        """Lines that call each name, outside the excluded files. Code before tests."""
        if not names:
            return {}
        pattern = re.compile(r"(?<![\w$.])(?:[\w$]+\.)?(" + "|".join(re.escape(n) for n in names) + r")\s*\(")
        found: dict[str, list[Caller]] = {n: [] for n in names}
        tests: dict[str, list[Caller]] = {n: [] for n in names}
        counts = dict.fromkeys(names, 0)
        for rel, path in self.files():
            if rel in exclude:
                continue
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if not any(n in text for n in names):
                continue
            bucket = tests if is_test_path(rel) else found
            for i, line in enumerate(text.splitlines(), 1):
                for m in pattern.finditer(line):
                    name = m.group(1)
                    if declared_name(line, rel) == name:
                        continue
                    counts[name] += 1
                    if len(bucket[name]) < per_name:
                        bucket[name].append(Caller(rel, i, line.strip()[:200]))
        return {
            n: (found[n] + tests[n])[:per_name]
            for n in names
            if (found[n] or tests[n]) and counts[n] <= GENERIC_CALLS
        }


def build_context(files: list[FilePatch], repo: RepoIndex | None, *, budget: int = 20_000) -> dict[str, str]:
    """Text for each changed file: the start of the functions it changes, and callers of the
    functions it defines or edits. Bounded by `budget` characters in all."""
    per_file: dict[str, list[str]] = {}
    used = 0
    for fp in files:
        if fp.full_text is None:
            continue
        lines = fp.full_text.splitlines()
        for start, end, change in function_start(fp):
            block = "\n".join(f"{n:>5}   {lines[n - 1]}" for n in range(start, end + 1))
            text = f"Start of the function around the change at line {change} (lines {start}-{end}):\n{block}"
            if used + len(text) > budget:
                break
            per_file.setdefault(fp.path, []).append(text)
            used += len(text)
    if repo is not None:
        owners: dict[str, str] = {}
        for fp in files:
            for name in changed_symbols([fp]):
                owners.setdefault(name, fp.path)
        names = list(owners)[:MAX_SYMBOLS]
        try:
            calls = repo.callers(names, exclude={fp.path for fp in files})
        except Exception:  # noqa: BLE001 - extra context must never stop a review
            calls = {}
        for name, hits in calls.items():
            body = "\n".join(f"- {c.path}:{c.line}: {c.text}" for c in hits)
            text = f"Where `{name}` is called elsewhere in the repository:\n{body}"
            if used + len(text) > budget:
                break
            per_file.setdefault(owners[name], []).append(text)
            used += len(text)
    return {path: "\n\n".join(parts) for path, parts in per_file.items()}


def download_tarball(url: str, dest: Path, *, headers: dict[str, str] | None = None, client: "httpx.Client | None" = None,
                     max_bytes: int = MAX_TARBALL_BYTES, timeout: float = 120) -> bool:
    """Download a .tar.gz and unpack only regular source files under `dest`.
    Links, odd paths and big files are skipped. Returns False on any failure."""
    import httpx

    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryFile() as tmp:
        try:
            with (client or httpx).stream("GET", url, headers=headers or {}, timeout=timeout, follow_redirects=True) as r:
                if r.status_code != 200:
                    return False
                size = 0
                for chunk in r.iter_bytes():
                    size += len(chunk)
                    if size > max_bytes:
                        return False
                    tmp.write(chunk)
        except httpx.HTTPError:
            return False
        tmp.seek(0)
        try:
            with tarfile.open(fileobj=tmp, mode="r:gz") as tar:
                for m in tar:
                    if not m.isfile() or m.size > MAX_FILE_BYTES:
                        continue
                    parts = m.name.split("/")[1:]  # drop the top folder GitHub adds
                    if not parts or any(p in ("", ".", "..") for p in parts):
                        continue
                    if not any(glob_match(p, parts[-1]) for p in CODE):
                        continue
                    target = dest.joinpath(*parts)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src = tar.extractfile(m)
                    if src is not None:
                        target.write_bytes(src.read())
        except (tarfile.TarError, OSError, EOFError):
            return False
    return True
