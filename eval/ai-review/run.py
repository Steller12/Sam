"""Measure how well Sam's review catches known security bugs.

Each case in cases.json is a public advisory: the commit just before the fix, the files
the fix changed and the lines it touched. The test fetches those files from GitHub,
shows them to Sam as a pull request that adds them, and checks whether Sam comments on
the bug, with the right kind of problem, within a few lines of the fixed code.

It runs twice on every case:

* free checks only (Sam's own rules, no model, no cost), and
* the full review with the model, which spends your Claude credit.

Usage:

    python eval/ai-review/run.py                 # all cases, free checks and model
    python eval/ai-review/run.py --free-only     # no model, no cost
    python eval/ai-review/run.py --cases 5       # the first 5 cases
    python eval/ai-review/run.py --model claude-sonnet-5-5 --effort medium

The model signs in the way Sam always does: `ant auth login` on your machine, or
Workload Identity Federation or an ANTHROPIC_API_KEY secret in GitHub Actions.
The fetched files are only read, never run.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from sam_reviewer.bench import (  # noqa: F401  (re-exported for the tests)
    FAMILY,
    KIND_WORDS,
    NEAR,
    RULE_CWE,
    at_bug,
    case_files,
    family,
    fetch_file,
    right_kind,
    score_case,
)
from sam_reviewer.config import Config, load_config_text
from sam_reviewer.diff import FilePatch
from sam_reviewer.review import Finding, PRInfo, Reviewer

HERE = Path(__file__).resolve().parent

# Price per million tokens (input, output, cache read, cache write), from Anthropic's
# price list. Used only to print what the run cost.
PRICES = {
    "claude-opus-5-5": (4.0, 20.0, 0.20, 5.0),
    "claude-sonnet-5-5": (2.0, 10.0, 0.10, 2.5),
    "claude-haiku-5-5": (0.10, 0.50, 0.01, 0.125),
    "claude-fable-5-2": (8.0, 40.0, 0.20, 10.0),
}


# ----------------------------------------------------------------------------- running

def eval_config(model: str | None, effort: str | None) -> Config:
    lines = [
        "reviews:",
        "  max_patch_lines: 6000",  # whole files stand in for the diff here
        "  advisory_lookup: false",  # no network lookups for dependency advisories
    ]
    if model or effort:
        lines.append("model:")
        if model:
            lines.append(f"  name: {model}")
        if effort:
            lines.append(f"  effort: {effort}")
    return load_config_text("\n".join(lines) + "\n")


def review_case(reviewer: Reviewer, files: list[FilePatch]) -> tuple[list[Finding], list[str]]:
    # A neutral title: the test must not hint at the bug.
    info = PRInfo(title=f"Add {len(files)} file{'s' if len(files) != 1 else ''}", description="")
    result = reviewer.review(info, files, do_summary=False)
    return list(result.all_findings), list(result.errors)


def run(cases: list[dict[str, Any]], cache: Path, *, llm: Any = None, config: Config | None = None,
        workers: int = 4, get: Callable[[str], str] | None = None) -> dict[str, Any]:
    config = config or eval_config(None, None)
    free = Reviewer(config, None)
    full = Reviewer(config, llm) if llm is not None else None

    def one(case: dict[str, Any]) -> dict[str, Any]:
        files = case_files(case, cache, get)
        row: dict[str, Any] = {"id": case["id"], "kind": case["kind"], "repo": case["repo"], "fetched": len(files)}
        if not files:
            row["error"] = "could not fetch the files"
            return row
        findings, _ = review_case(free, files)
        row["free"] = score_case(case, findings)
        if full is not None:
            findings, errors = review_case(full, files)
            row["model"] = score_case(case, findings)
            row["errors"] = errors
            row["findings"] = [asdict(f) for f in findings]
        return row

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        rows = list(pool.map(one, cases))
    return {"rows": rows, "totals": totals(rows)}


def totals(rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for mode in ("free", "model"):
        rs = [r[mode] for r in rows if mode in r]
        if not rs:
            continue
        n = len(rs)
        out[mode] = {
            "cases": n,
            "at_bug": sum(r["at_bug"] for r in rs),
            "right_kind": sum(r["right_kind"] for r in rs),
            "anything": sum(r["anything"] for r in rs),
            "other_comments_per_case": round(sum(r["other_comments"] for r in rs) / n, 1),
            "other_serious_per_case": round(sum(r["other_serious"] for r in rs) / n, 1),
        }
        if mode == "model":
            out[mode]["at_bug_by_model"] = sum(r["at_bug_by_model"] for r in rs)
            out[mode]["cases_with_errors"] = sum(1 for r in rows if r.get("errors"))
    return out


def cost(model: str, usage: dict[str, int]) -> float | None:
    p = PRICES.get(model)
    if not p:
        return None
    return (usage.get("input_tokens", 0) * p[0] + usage.get("output_tokens", 0) * p[1]
            + usage.get("cache_read_input_tokens", 0) * p[2]
            + usage.get("cache_creation_input_tokens", 0) * p[3]) / 1e6


def report(result: dict[str, Any], model: str | None = None, usage: dict[str, int] | None = None) -> str:
    t = result["totals"]
    lines = ["## Sam on known security bugs", ""]
    lines.append("| Review | Cases | At the bug | Right kind in the file | Other comments per case |")
    lines.append("|---|---|---|---|---|")
    names = {"free": "Free checks only", "model": f"With the model ({model})" if model else "With the model"}
    for mode in ("free", "model"):
        if mode in t:
            x = t[mode]
            n = x["cases"]
            lines.append(f"| {names[mode]} | {n} | {x['at_bug']} ({x['at_bug'] / n:.0%}) | "
                         f"{x['right_kind']} ({x['right_kind'] / n:.0%}) | {x['other_comments_per_case']} |")
    if "model" in t:
        x = t["model"]
        lines += ["", f"The model's own comment was the catch in {x['at_bug_by_model']} cases. "
                      f"{x['cases_with_errors']} cases had a model error."]
    if usage:
        c = cost(model or "", usage)
        lines += ["", f"Tokens: {usage.get('input_tokens', 0):,} in, {usage.get('output_tokens', 0):,} out, "
                      f"{usage.get('requests', 0)} requests." + (f" About ${c:.2f}." if c is not None else "")]
    by_kind: dict[str, list[int]] = {}
    for r in result["rows"]:
        if "model" in r:
            k = by_kind.setdefault(r["kind"], [0, 0, 0])
            k[0] += 1
            k[1] += r["free"]["at_bug"]
            k[2] += r["model"]["at_bug"]
    if by_kind:
        lines += ["", "| Kind | Cases | Free checks at the bug | With the model at the bug |", "|---|---|---|---|"]
        for k, (n, a, b) in sorted(by_kind.items()):
            lines.append(f"| {k} | {n} | {a} | {b} |")
    failed = [r["id"] for r in result["rows"] if r.get("error")]
    if failed:
        lines += ["", "Could not fetch: " + ", ".join(failed)]
    return "\n".join(lines) + "\n"


def load_cases(path: Path) -> list[dict[str, Any]]:
    """Cases from cases.json ({"cases": [...]}) or from a .jsonl file such as
    eval/evolve/cases.jsonl, one case per line."""
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonl":
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    return json.loads(text)["cases"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cases-file", default=str(HERE / "cases.json"))
    ap.add_argument("--cases", type=int, default=0, help="only the first N cases (0 means all)")
    ap.add_argument("--split", choices=["train", "held"], help="only cases from this half (for eval/evolve/cases.jsonl)")
    ap.add_argument("--free-only", action="store_true", help="skip the model (no cost)")
    ap.add_argument("--model", default=None, help="model name, default from Sam's config")
    ap.add_argument("--effort", default=None)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--cache", default=os.environ.get("SAM_EVAL_CACHE", str(HERE / ".cache")))
    ap.add_argument("--out", default="ai-review-results.json")
    a = ap.parse_args(argv)

    cases = load_cases(Path(a.cases_file))
    if a.split:
        cases = [c for c in cases if c.get("split") == a.split]
    if a.cases:
        cases = cases[: a.cases]
    config = eval_config(a.model, a.effort)
    llm = None
    if not a.free_only:
        from sam_reviewer.llm import LLMError, make_provider

        try:
            llm = make_provider(config)
        except LLMError as exc:
            print(f"sam eval: {exc}", file=sys.stderr)
            return 2
    model = config.model["name"]
    print(f"sam eval: {len(cases)} cases" + ("" if llm is None else f", model {model}"), file=sys.stderr)
    result = run(cases, Path(a.cache), llm=llm, config=config, workers=a.workers)
    usage = getattr(llm, "usage", None)
    text = report(result, model if llm else None, usage)
    result["model_name"] = model if llm else None
    result["usage"] = usage
    Path(a.out).write_text(json.dumps(result, indent=1))
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    if llm is not None and result["totals"].get("model", {}).get("cases_with_errors") == len(cases):
        print("sam eval: every case failed in the model step; see the errors in the results file.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
