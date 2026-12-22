"""Unified diff parsing.

Sam works from unified diffs: the `patch` field GitHub returns for each file of a
pull request, or the output of `git diff` for local reviews. The parser keeps
track of new-file line numbers so that inline comments land on lines GitHub
will accept, and renders an annotated view for the model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@ ?(.*)$")


@dataclass
class DiffLine:
    kind: str  # "+", "-" or " "
    text: str
    old_no: int | None
    new_no: int | None


@dataclass
class Hunk:
    old_start: int
    old_count: int
    new_start: int
    new_count: int
    section: str
    lines: list[DiffLine] = field(default_factory=list)

    @property
    def header(self) -> str:
        sec = f" {self.section}" if self.section else ""
        return f"@@ -{self.old_start},{self.old_count} +{self.new_start},{self.new_count} @@{sec}"


@dataclass
class FilePatch:
    path: str
    status: str = "modified"  # added | modified | removed | renamed
    old_path: str | None = None
    hunks: list[Hunk] = field(default_factory=list)
    binary: bool = False
    patch_missing: bool = False
    full_text: str | None = None  # the whole new file, when known (lets checks follow values across lines)

    @property
    def additions(self) -> int:
        return sum(1 for h in self.hunks for ln in h.lines if ln.kind == "+")

    @property
    def deletions(self) -> int:
        return sum(1 for h in self.hunks for ln in h.lines if ln.kind == "-")

    @property
    def line_count(self) -> int:
        return sum(len(h.lines) for h in self.hunks)

    @property
    def added_lines(self) -> set[int]:
        return {ln.new_no for h in self.hunks for ln in h.lines if ln.kind == "+" and ln.new_no}

    @property
    def commentable_lines(self) -> set[int]:
        """New-file lines GitHub accepts review comments on (RIGHT side)."""
        return {ln.new_no for h in self.hunks for ln in h.lines if ln.kind != "-" and ln.new_no}

    def hunk_of(self, new_line: int) -> int | None:
        for idx, h in enumerate(self.hunks):
            for ln in h.lines:
                if ln.kind != "-" and ln.new_no == new_line:
                    return idx
        return None

    def added_text(self) -> list[tuple[int, str]]:
        return [(ln.new_no, ln.text) for h in self.hunks for ln in h.lines if ln.kind == "+" and ln.new_no]

    def annotated(self) -> str:
        """Render the patch with new-file line numbers, for the model.

        Context and added lines carry their new line number; removed lines carry
        none, because comments can only be placed on the new version.
        """
        title = self.path
        if self.status == "renamed" and self.old_path:
            title = f"{self.old_path} -> {self.path}"
        out = [f"## File: {title} ({self.status})"]
        if self.binary:
            out.append("(binary file, not shown)")
            return "\n".join(out)
        if self.patch_missing:
            out.append("(diff not available: file too large or binary)")
            return "\n".join(out)
        for h in self.hunks:
            out.append(h.header)
            for ln in h.lines:
                num = f"{ln.new_no:>5}" if ln.new_no and ln.kind != "-" else "     "
                out.append(f"{num} {ln.kind} {ln.text}")
        return "\n".join(out)


def parse_hunks(patch: str) -> list[Hunk]:
    hunks: list[Hunk] = []
    current: Hunk | None = None
    old_no = new_no = 0
    for raw in patch.splitlines():
        m = HUNK_RE.match(raw)
        if m:
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            current = Hunk(old_start, old_count, new_start, new_count, m.group(5).strip())
            hunks.append(current)
            old_no, new_no = old_start, new_start
            continue
        if current is None:
            continue
        if raw.startswith("\\"):
            # "\ No newline at end of file"
            continue
        kind = raw[:1] if raw[:1] in ("+", "-", " ") else " "
        text = raw[1:] if raw[:1] in ("+", "-", " ") else raw
        if kind == "+":
            current.lines.append(DiffLine("+", text, None, new_no))
            new_no += 1
        elif kind == "-":
            current.lines.append(DiffLine("-", text, old_no, None))
            old_no += 1
        else:
            current.lines.append(DiffLine(" ", text, old_no, new_no))
            old_no += 1
            new_no += 1
    return hunks


def file_patch_from_github(entry: dict) -> FilePatch:
    """Build a FilePatch from one item of GitHub's pull request files API."""
    status = entry.get("status", "modified")
    if status == "changed":
        status = "modified"
    patch = entry.get("patch")
    fp = FilePatch(
        path=entry["filename"],
        status=status,
        old_path=entry.get("previous_filename"),
    )
    if patch is None:
        fp.patch_missing = status != "removed"
    else:
        fp.hunks = parse_hunks(patch)
    return fp


def _strip_prefix(p: str) -> str:
    p = p.strip()
    if p.startswith('"') and p.endswith('"'):
        p = p[1:-1]
    for prefix in ("a/", "b/"):
        if p.startswith(prefix):
            return p[len(prefix) :]
    return p


def parse_git_diff(text: str) -> list[FilePatch]:
    """Parse the output of `git diff` (possibly many files)."""
    files: list[FilePatch] = []
    blocks = re.split(r"^(?=diff --git )", text, flags=re.MULTILINE)
    for block in blocks:
        if not block.startswith("diff --git "):
            # A bare unified diff with only ---/+++ headers.
            if block.strip() and ("\n+++ " in block or block.startswith("--- ")):
                fp = _parse_block(block, header=None)
                if fp:
                    files.append(fp)
            continue
        first, _, rest = block.partition("\n")
        fp = _parse_block(rest, header=first)
        if fp:
            files.append(fp)
    return files


def _parse_block(body: str, header: str | None) -> FilePatch | None:
    old_path = new_path = None
    status = "modified"
    binary = False
    if header:
        m = re.match(r"^diff --git (\"?a/.+?\"?) (\"?b/.+\"?)$", header)
        if m:
            old_path, new_path = _strip_prefix(m.group(1)), _strip_prefix(m.group(2))
    lines = body.splitlines()
    patch_start = None
    for i, line in enumerate(lines):
        if line.startswith("new file mode"):
            status = "added"
        elif line.startswith("deleted file mode"):
            status = "removed"
        elif line.startswith("rename from "):
            old_path = line[len("rename from ") :]
            status = "renamed"
        elif line.startswith("rename to "):
            new_path = line[len("rename to ") :]
            status = "renamed"
        elif line.startswith("Binary files ") or line.startswith("GIT binary patch"):
            binary = True
        elif line.startswith("--- "):
            src = line[4:].split("\t")[0]
            if src != "/dev/null":
                old_path = _strip_prefix(src)
            else:
                status = "added"
        elif line.startswith("+++ "):
            dst = line[4:].split("\t")[0]
            if dst != "/dev/null":
                new_path = _strip_prefix(dst)
            else:
                status = "removed"
        elif line.startswith("@@"):
            patch_start = i
            break
    path = new_path if status != "removed" else (old_path or new_path)
    if not path:
        return None
    fp = FilePatch(path=path, status=status, old_path=old_path if status == "renamed" else None, binary=binary)
    if patch_start is not None:
        fp.hunks = parse_hunks("\n".join(lines[patch_start:]))
    return fp


def whole_file_patch(path: str, text: str) -> FilePatch:
    """A patch that adds every line of `text`, for scanning a file as a whole."""
    lines = text.splitlines()
    hunk = Hunk(old_start=0, old_count=0, new_start=1, new_count=len(lines), section="")
    hunk.lines = [DiffLine("+", t, None, i) for i, t in enumerate(lines, 1)]
    return FilePatch(path=path, status="added", hunks=[hunk] if lines else [], full_text=text)


def attach_full_text(fp: FilePatch, text: str | None) -> bool:
    """Give `fp` the whole new file, but only if it agrees with every line the diff adds,
    so line numbers can't drift. Returns whether it was attached."""
    if text is None:
        return False
    lines = text.splitlines()
    for h in fp.hunks:
        for ln in h.lines:
            if ln.kind == "+" and ln.new_no and (ln.new_no > len(lines) or lines[ln.new_no - 1] != ln.text):
                return False
    fp.full_text = text
    return True
