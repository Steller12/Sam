"""`sam scan` and `sam rules`: the offline checks, with no model and no cost."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys

from .config import SEVERITIES, Config, ConfigError, severity_rank
from .diff import FilePatch, parse_git_diff, whole_file_patch
from .filters import is_path_included
from .local import GitError, local_diff, repo_root
from .secrets_scan import scan as secret_scan
from .security import DEP_RULES, FLOW_RULES, RULES, run_security_scan

MAX_FILE_BYTES = 1_000_000
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".tox", ".mypy_cache"}


def _git_root(p: str) -> str | None:
    try:
        out = subprocess.run(["git", "-C", p, "rev-parse", "--show-toplevel"], check=True, capture_output=True, text=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return out.stdout.strip() or None


def _list_files(paths: list[str]) -> list[tuple[str, str]]:
    """(file on disk, path to report) pairs. Paths are relative to the repository root
    when the folder is in a git repository, so rules for `.github/workflows` still apply."""
    out: list[tuple[str, str]] = []
    for p in paths:
        start = p if os.path.isdir(p) else (os.path.dirname(p) or ".")
        root = _git_root(start)
        base = root or os.getcwd()

        def rel(full: str, base: str = base) -> str:
            return os.path.relpath(os.path.abspath(full), base).replace(os.sep, "/")

        if os.path.isfile(p):
            out.append((p, rel(p)))
            continue
        if root:
            try:
                listed = subprocess.run(
                    ["git", "-C", p, "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                    check=True,
                    capture_output=True,
                ).stdout.decode("utf-8", "replace")
                out.extend((os.path.join(p, f), rel(os.path.join(p, f))) for f in listed.split("\0") if f)
                continue
            except (OSError, subprocess.CalledProcessError):
                pass
        for dirpath, dirs, names in os.walk(p):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            out.extend((os.path.join(dirpath, n), rel(os.path.join(dirpath, n))) for n in names)
    return out


def _read_whole_files(paths: list[str], config: Config) -> tuple[list[FilePatch], int]:
    patches: list[FilePatch] = []
    skipped = 0
    for full, rel in _list_files(paths):
        ok, _ = is_path_included(rel, config)
        if not ok or not os.path.isfile(full) or os.path.getsize(full) > MAX_FILE_BYTES:
            skipped += 1
            continue
        with open(full, "rb") as fh:
            data = fh.read()
        if b"\0" in data[:8000]:
            skipped += 1
            continue
        patches.append(whole_file_patch(rel, data.decode("utf-8", "replace")))
    return patches, skipped


def cmd_scan(args: argparse.Namespace, load_config) -> int:
    try:
        if args.all is not None:
            root = os.getcwd()
            config = load_config(args.config, root)
            files, skipped = _read_whole_files(args.all or ["."], config)
        else:
            if args.diff_file:
                root = os.getcwd()
                text = sys.stdin.read() if args.diff_file == "-" else open(args.diff_file, encoding="utf-8").read()
                files = parse_git_diff(text)
            else:
                root = repo_root()
                files, _ = local_diff(base=args.base, staged=args.staged, uncommitted=args.uncommitted)
            config = load_config(args.config, root)
            files = [f for f in files if is_path_included(f.path, config)[0]]
            skipped = 0
    except (GitError, ConfigError, OSError) as exc:
        print(f"sam: {exc}", file=sys.stderr)
        return 2

    r = config.reviews
    sec = run_security_scan(
        files,
        code_rules=r["security_scan"],
        dependencies=r["dependency_check"],
        advisory_lookup=r["advisory_lookup"] and not args.no_lookup,
        disabled_rules=r["disabled_security_rules"],
            ignore_paths=r["security_ignore_paths"],
    )
    rows = [
        {
            "path": h.path,
            "line": h.line,
            "severity": h.severity,
            "confidence": h.rule.confidence,
            "rule": h.rule.id,
            "title": h.rule.title,
            "cwe": h.rule.cwe,
            "owasp": h.rule.owasp,
            "note": h.note,
            "fix": h.rule.fix,
            "code": h.text[:200],
        }
        for h in sec.hits
    ]
    if r["secret_scan"]:
        for s in secret_scan(files):
            rows.append(
                {
                    "path": s.path,
                    "line": s.line,
                    "severity": "critical",
                    "confidence": "high",
                    "rule": "secret",
                    "title": f"Possible {s.kind} committed",
                    "cwe": "CWE-798",
                    "owasp": "A07:2025 Authentication Failures",
                    "note": "",
                    "fix": "Revoke or rotate the credential, then load it from a secret store or environment variable.",
                    "code": s.masked,
                }
            )
    floor = severity_rank(args.min_severity)
    rows = [x for x in rows if severity_rank(x["severity"]) <= floor]
    if args.high_confidence:
        rows = [x for x in rows if x["confidence"] == "high"]
    rows.sort(key=lambda x: (severity_rank(x["severity"]), x["path"], x["line"]))

    if args.format == "json":
        print(json.dumps({"findings": rows, "files_scanned": len(files), "problems": sec.problems}, indent=2))
    else:
        for x in rows:
            conf = "" if x["confidence"] == "high" else " (check)"
            print(f"{x['path']}:{x['line']}: {x['severity']}{conf} [{x['rule']}] {x['title']}")
            if x["note"]:
                print(f"    {x['note']}")
            print(f"    fix: {x['fix']}")
        counts = {s: sum(1 for x in rows if x["severity"] == s) for s in SEVERITIES}
        summary = ", ".join(f"{n} {s}" for s, n in counts.items() if n) or "no findings"
        extra = f", {skipped} skipped" if skipped else ""
        print(f"\nScanned {len(files)} files{extra}: {summary}.")
        if rows and any(x["confidence"] != "high" for x in rows):
            print("Findings marked (check) are patterns that are often, but not always, a problem.")
        for p in sec.problems:
            print(f"note: {p}", file=sys.stderr)

    if args.fail_on != "never":
        limit = severity_rank(args.fail_on)
        if any(severity_rank(x["severity"]) <= limit for x in rows):
            return 1
    return 0


def cmd_rules(args: argparse.Namespace) -> int:
    rules = [*RULES, *FLOW_RULES.values(), *DEP_RULES]
    if args.format == "json":
        print(
            json.dumps(
                [
                    {
                        "id": r.id,
                        "title": r.title,
                        "severity": r.severity,
                        "confidence": r.confidence,
                        "cwe": r.cwe,
                        "owasp": r.owasp,
                        "files": list(r.files),
                        "risk": r.risk,
                        "fix": r.fix,
                    }
                    for r in rules
                ],
                indent=2,
            )
        )
        return 0
    if args.format == "markdown":
        print("| Rule | What it finds | Severity | Confidence | CWE |")
        print("| --- | --- | --- | --- | --- |")
        for r in rules:
            print(f"| `{r.id}` | {r.title} | {r.severity} | {r.confidence} | {r.cwe} |")
        return 0
    width = max(len(r.id) for r in rules)
    for r in rules:
        print(f"{r.id.ljust(width)}  {r.severity:<8} {r.confidence:<6} {r.cwe:<9} {r.title}")
    return 0


def add_parsers(sub) -> None:
    s = sub.add_parser("scan", help="run the security checks only (no model, no cost)")
    src = s.add_mutually_exclusive_group()
    src.add_argument("--base", help="scan changes compared with this ref (default: origin/main or main)")
    src.add_argument("--staged", action="store_true", help="scan staged changes")
    src.add_argument("--uncommitted", action="store_true", help="scan all uncommitted changes")
    src.add_argument("--diff-file", help="scan a unified diff from a file, or - for stdin")
    src.add_argument("--all", nargs="*", metavar="PATH", help="scan whole files or folders, not just a diff")
    s.add_argument("--config", help="path to a .sam.yaml file")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("--min-severity", choices=list(SEVERITIES), default="minor")
    s.add_argument("--high-confidence", action="store_true", help="hide findings that need a human check")
    s.add_argument("--no-lookup", action="store_true", help="skip the known-vulnerability lookup")
    s.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        default="never",
        help="exit with code 1 when a finding at this severity or worse is found",
    )
    rl = sub.add_parser("rules", help="list the security rules")
    rl.add_argument("--format", choices=["text", "markdown", "json"], default="text")
