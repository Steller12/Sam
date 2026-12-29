"""Command line entry point: `sam`."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import sys
from collections.abc import Callable
from dataclasses import asdict
from pathlib import Path

from . import __version__
from .config import (
    SEVERITIES,
    Config,
    ConfigError,
    load_config_file,
    load_config_text,
    severity_rank,
)
from .diff import attach_full_text, parse_git_diff
from .llm import LLMError, LLMProvider, make_provider
from .local import GitError, local_diff, read_guidelines, repo_root
from .render import local_report
from .related import RepoIndex
from .review import PRInfo, Reviewer
from .scan_cli import add_parsers as add_scan_parsers
from .scan_cli import cmd_rules, cmd_scan

EXAMPLE_CONFIG = os.path.join(os.path.dirname(__file__), "example_config.yaml")


def _load_config(path: str | None, root: str | None) -> Config:
    if path:
        return load_config_file(path)
    if root and os.path.isfile(os.path.join(root, ".sam.yaml")):
        return load_config_file(os.path.join(root, ".sam.yaml"))
    return load_config_text(None)


def _attach_working_tree(files, root: str | None) -> None:
    """Let the security checks read whole changed files from disk. A file whose
    lines don't match the diff (say, a staged-only review) keeps the diff-only view."""
    if not root:
        return
    for fp in files:
        if fp.binary or fp.status == "removed" or not fp.added_lines:
            continue
        full = os.path.join(root, fp.path)
        try:
            if os.path.getsize(full) > 1_000_000:
                continue
            with open(full, encoding="utf-8", errors="replace") as fh:
                attach_full_text(fp, fh.read())
        except OSError:
            continue


def cmd_review(args: argparse.Namespace, provider_factory: Callable[[Config], LLMProvider]) -> int:
    try:
        if args.diff_file:
            root = None
            text = sys.stdin.read() if args.diff_file == "-" else open(args.diff_file, encoding="utf-8").read()
            files = parse_git_diff(text)
            info = PRInfo(title=args.title or "Local diff", description=args.description or "")
        else:
            root = repo_root()
            files, info = local_diff(base=args.base, staged=args.staged, uncommitted=args.uncommitted)
            _attach_working_tree(files, root)
            if args.title:
                info.title = args.title
            if args.description:
                info.description = args.description
        config = _load_config(args.config, root if not args.diff_file else os.getcwd())
    except (GitError, ConfigError, OSError) as exc:
        print(f"sam: {exc}", file=sys.stderr)
        return 2

    if args.model:
        config.model["name"] = args.model
    if args.profile:
        config.reviews["profile"] = args.profile
    if not files:
        print("sam: no changes to review.")
        return 0

    try:
        llm = provider_factory(config)
    except (LLMError, ImportError) as exc:
        print(f"sam: {exc}", file=sys.stderr)
        return 2
    guidelines = read_guidelines(config, root or os.getcwd())
    # In a checkout, the working tree is where callers of changed functions are looked up.
    repo = RepoIndex(Path(root)) if root and config.reviews["related_code"] else None
    reviewer = Reviewer(config, llm, guidelines, repo=repo)
    result = reviewer.review(info, files, do_summary=not args.no_summary)

    if args.format == "json":
        payload = {
            "findings": [asdict(f) for f in result.inline + result.overflow + result.outside_diff],
            "summary": asdict(result.summary) if result.summary else None,
            "reviewed_files": result.reviewed_files,
            "skipped": [{"path": p, "reason": r} for p, r in result.skipped],
            "errors": result.errors,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(local_report(result, config), end="")

    if result.errors and not result.all_findings and not result.summary:
        return 2
    if args.fail_on != "never":
        limit = severity_rank(args.fail_on)
        if any(severity_rank(f.severity) <= limit for f in result.all_findings):
            return 1
    return 0


def cmd_action(args: argparse.Namespace) -> int:
    from .github.action import run_from_env

    return run_from_env(dry_run=args.dry_run)


def cmd_config(args: argparse.Namespace) -> int:
    if args.config_command == "init":
        target = args.path or ".sam.yaml"
        if os.path.exists(target) and not args.force:
            print(f"sam: {target} already exists (use --force to overwrite).", file=sys.stderr)
            return 2
        with open(EXAMPLE_CONFIG, encoding="utf-8") as src, open(target, "w", encoding="utf-8") as dst:
            dst.write(src.read())
        print(f"Wrote {target}")
        return 0
    path = args.path or ".sam.yaml"
    try:
        config = load_config_file(path) if os.path.exists(path) else load_config_text(None)
    except ConfigError as exc:
        print(f"sam: {path} is invalid: {exc}", file=sys.stderr)
        return 1
    if args.config_command == "validate":
        print(f"{path} is valid." if os.path.exists(path) else f"{path} not found; defaults are valid.")
        return 0
    print(config.to_yaml(), end="")
    return 0


def cmd_feedback(args: argparse.Namespace) -> int:
    from .feedback import collect, to_markdown
    from .github.client import GitHubClient, GitHubError

    repo = args.repo or os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo or ""):
        print("sam feedback: give the repository as --repo OWNER/REPO.", file=sys.stderr)
        return 2
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        print("sam feedback: set GITHUB_TOKEN or GH_TOKEN to a token that can read the repository.", file=sys.stderr)
        return 2
    trigger = args.trigger
    if not trigger:
        try:
            trigger = _load_config(args.config, os.getcwd()).trigger
        except Exception:
            trigger = "@sam"
    gh = GitHubClient(token, repo, api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    try:
        report = collect(gh, days=args.days, trigger=trigger)
    except GitHubError as exc:
        print(f"sam feedback: GitHub said {exc}", file=sys.stderr)
        return 1
    text = report.to_json() if args.format == "json" else to_markdown(report)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        print(text, end="")
    if args.cases:
        with open(args.cases, "w", encoding="utf-8") as fh:
            json.dump(report.cases(), fh, indent=1)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary and args.format != "json":
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 0


def cmd_learn(args: argparse.Namespace) -> int:
    from . import learning
    from .github.client import GitHubClient

    repo = args.repo or os.environ.get("GITHUB_REPOSITORY", "")
    if not re.fullmatch(r"[\w.-]+/[\w.-]+", repo or ""):
        print("sam learn: give the repository as --repo OWNER/REPO.", file=sys.stderr)
        return 2
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if not token:
        print("sam learn: set GITHUB_TOKEN or GH_TOKEN to a token that can read the repository.", file=sys.stderr)
        return 2
    try:
        config = _load_config(args.config, os.getcwd())
    except ConfigError as exc:
        print(f"sam learn: {exc}", file=sys.stderr)
        return 2
    gh = GitHubClient(token, repo, api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"))
    if args.show:
        mem, _ = learning.load_memory(gh)
    else:
        mem, notes = learning.refresh(gh, config, force=True, save=not args.dry_run)
        for n in notes:
            print(f"sam learn: {n}", file=sys.stderr)
    text = learning.describe(mem) or "Sam hasn't learned anything from this repository's feedback yet."
    print(text)
    history = mem.data.get("history") or []
    if history:
        print("\nRecent changes:")
        for h in history[-10:]:
            print(f"- {h.get('at', '')[:10]}: {h.get('change', '')}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sam", description="Sam, an AI code reviewer.")
    p.add_argument("--verbose", action="store_true", help="print debug logs")
    sub = p.add_subparsers(dest="command", required=True)

    r = sub.add_parser("review", help="review local changes")
    src = r.add_mutually_exclusive_group()
    src.add_argument("--base", help="compare the current branch with this ref (default: origin/main or main)")
    src.add_argument("--staged", action="store_true", help="review staged changes")
    src.add_argument("--uncommitted", action="store_true", help="review all uncommitted changes")
    src.add_argument("--diff-file", help="review a unified diff from a file, or - for stdin")
    r.add_argument("--config", help="path to a .sam.yaml file")
    r.add_argument("--model", help="override model.name")
    r.add_argument("--profile", choices=["chill", "assertive"], help="override reviews.profile")
    r.add_argument("--title", help="title to give the change")
    r.add_argument("--description", help="description to give the change")
    r.add_argument("--format", choices=["markdown", "json"], default="markdown")
    r.add_argument("--no-summary", action="store_true", help="skip the overview")
    r.add_argument(
        "--fail-on",
        choices=[*SEVERITIES, "never"],
        default="never",
        help="exit with code 1 when a finding at this severity or worse is found",
    )

    add_scan_parsers(sub)

    a = sub.add_parser("action", help="run as a GitHub Action (reads GITHUB_* variables)")
    a.add_argument("--dry-run", action="store_true", help="print what would be posted instead of posting")

    c = sub.add_parser("config", help="work with .sam.yaml")
    csub = c.add_subparsers(dest="config_command", required=True)
    for name, helptext in (
        ("validate", "check a config file"),
        ("show", "print the effective settings"),
        ("init", "write a commented example .sam.yaml"),
    ):
        cp = csub.add_parser(name, help=helptext)
        cp.add_argument("path", nargs="?")
        if name == "init":
            cp.add_argument("--force", action="store_true")

    fb = sub.add_parser("feedback", help="collect the team's reactions and replies to Sam's comments")
    fb.add_argument("--repo", help="OWNER/REPO (default: GITHUB_REPOSITORY)")
    fb.add_argument("--days", type=int, default=30, help="how far back to look (default: 30)")
    fb.add_argument("--format", choices=["markdown", "json"], default="markdown")
    fb.add_argument("--out", help="write the report to this file instead of printing it")
    fb.add_argument("--cases", help="also write false alarms and missed reports to this JSON file")
    fb.add_argument("--config", help="path to a .sam.yaml file, for a custom @ trigger")
    fb.add_argument("--trigger", help="the @ name Sam answers to (default: from the config, else @sam)")

    lp = sub.add_parser("learn", help="learn from the team's feedback now and show what Sam has learned")
    lp.add_argument("--repo", help="OWNER/REPO (default: GITHUB_REPOSITORY)")
    lp.add_argument("--config", help="path to a .sam.yaml file")
    lp.add_argument("--dry-run", action="store_true", help="learn but don't save Sam's memory")
    lp.add_argument("--show", action="store_true", help="only show what is stored, don't learn")

    ev = sub.add_parser("evolve", help="test Sam on new security advisories and add checks that pass")
    ev.add_argument("--days", type=int, default=8, help="advisories published in the last N days (default 8)")
    ev.add_argument("--limit", type=int, default=300, help="read at most this many advisories")
    ev.add_argument("--max-cases", type=int, default=80, help="test at most this many new cases")
    ev.add_argument("--max-drafts", type=int, default=10, help="ask the model for at most this many checks")
    ev.add_argument("--advisory-db", help="read advisories from a local copy of github/advisory-database")
    ev.add_argument("--cases-file", default="eval/evolve/cases.jsonl", help="where test cases are recorded")
    ev.add_argument("--pack", help="rule pack to add checks to (default: Sam's evolved.yaml)")
    ev.add_argument("--cache", default=".sam-evolve-cache", help="folder for downloads")
    ev.add_argument("--model", help="model for drafting checks (default from Sam's config)")
    ev.add_argument("--free-only", action="store_true", help="don't use a model; only record cases")
    ev.add_argument("--dry-run", action="store_true", help="write nothing")

    sub.add_parser("version", help="print the version")
    return p


def main(argv: list[str] | None = None, provider_factory: Callable[[Config], LLMProvider] = make_provider) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.WARNING, format="%(levelname)s %(message)s")
    if args.command == "review":
        return cmd_review(args, provider_factory)
    if args.command == "scan":
        return cmd_scan(args, _load_config)
    if args.command == "rules":
        return cmd_rules(args)
    if args.command == "action":
        return cmd_action(args)
    if args.command == "config":
        return cmd_config(args)
    if args.command == "feedback":
        return cmd_feedback(args)
    if args.command == "learn":
        return cmd_learn(args)
    if args.command == "evolve":
        from .evolve import run_cli

        return run_cli(args)
    if args.command == "version":
        print(__version__)
        return 0
    return 2
