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
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable

from sam_reviewer.config import Config, load_config_text
from sam_reviewer.diff import FilePatch, whole_file_patch
from sam_reviewer.review import Finding, PRInfo, Reviewer
from sam_reviewer.security.flow import FLOW_RULES
from sam_reviewer.security.rules import RULES_BY_ID

HERE = Path(__file__).resolve().parent
NEAR = 10  # a comment within this many lines of the fixed code counts as "at the bug"

# Price per million tokens (input, output, cache read, cache write), from Anthropic's
# price list. Used only to print what the run cost.
PRICES = {
    "claude-opus-5-5": (4.0, 20.0, 0.20, 5.0),
    "claude-sonnet-5-5": (2.0, 10.0, 0.10, 2.5),
    "claude-haiku-5-5": (0.10, 0.50, 0.01, 0.125),
    "claude-fable-5-2": (8.0, 40.0, 0.20, 10.0),
}

FAMILY = {"CWE-77": "CWE-78", "CWE-95": "CWE-94", "CWE-1336": "CWE-94"}

# Words a comment uses when it describes each kind of problem.
KIND_WORDS = {
    "CWE-79": r"\bxss\b|cross[- ]site script|html injection|script injection|unescaped|not escaped|without escaping|escap|sanitiz|innerhtml|dangerouslysetinnerhtml|mark_safe|v-html|\|\s*safe\b|\|\s*raw\b",
    "CWE-22": r"path traversal|directory traversal|\.\./|zip ?slip|arbitrary file|outside (of )?(the )?(base|root|upload|intended|allowed|target)|escape the (directory|folder|root)",
    "CWE-78": r"command injection|shell injection|os command|shell=true|arbitrary command|argument injection|command execution",
    "CWE-89": r"sql injection|\bsqli\b|raw sql|unparameteri|string[- ]built (sql|query)|concatenat\w* (into|in) (the |a )?(sql|query)",
    "CWE-918": r"\bssrf\b|server[- ]side request|internal (network|address|host|service)|metadata (endpoint|service|address)|arbitrary url|any url|attacker[- ]controlled url",
    "CWE-94": r"code injection|remote code execution|\brce\b|arbitrary code|\beval\b|template injection|\bssti\b|sandbox (escape|bypass)|\bexec\b|code execution",
    "CWE-502": r"deseriali|unpickl|pickle|yaml\.load|unserialize|marshal|objectinputstream|gadget",
    "CWE-601": r"open redirect|unvalidated redirect|redirect\w* (users? )?to (an )?(arbitrary|external|attacker|any|untrusted)",
    "CWE-611": r"\bxxe\b|external entit|\bdtd\b|entity expansion|billion laughs",
    "CWE-295": r"certificate|tls verif|ssl verif|verify\s*=\s*false|hostname verif|insecureskipverify|man[- ]in[- ]the[- ]middle|\bmitm\b",
    "CWE-347": r"signature|\bjwt\b|\bhmac\b|forg(e|ed|ery)|alg(orithm)?\W+none|unsigned|not verified|without verif",
    "CWE-1333": r"redos|regular expression denial|backtracking|super-?linear|polynomial|exponential|regex\w*.{0,40}(denial|\bdos\b|slow|hang|cpu)",
    "CWE-352": r"\bcsrf\b|\bxsrf\b|cross[- ]site request forgery|samesite",
    "CWE-434": r"upload|file (type|extension)|content[- ]type|\bmime\b",
    "CWE-208": r"timing|constant[- ]time|compare_digest|hash_equals|timingsafeequal|side[- ]channel",
    "CWE-915": r"mass assignment|prototype pollution|__proto__|over-?posting|attribute injection|arbitrary (field|attribute|propert)",
}

RULE_CWE = {r.id: r.cwe for r in list(RULES_BY_ID.values()) + list(FLOW_RULES.values())}
RULE_IN_BODY = re.compile(r"rule `([\w.-]+)`")


def family(cwe: str) -> str:
    return FAMILY.get(cwe, cwe)


def right_kind(f: Finding, cwes: list[str]) -> bool:
    """Does this comment describe the same kind of problem as the advisory?"""
    want = {family(c) for c in cwes}
    m = RULE_IN_BODY.search(f.body or "")
    if m and family(RULE_CWE.get(m.group(1), "")) in want:
        return True
    text = f"{f.title}\n{f.body}".lower()
    return any(re.search(KIND_WORDS[c], text) for c in want if c in KIND_WORDS)


def at_bug(f: Finding, files: dict[str, list[list[int]]]) -> bool:
    ranges = files.get(f.path) or []
    return any(f.start_line <= b + NEAR and f.end_line >= a - NEAR for a, b in ranges)


def score_case(case: dict[str, Any], findings: list[Finding]) -> dict[str, Any]:
    kind = [f for f in findings if right_kind(f, case["cwe"])]
    spot = [f for f in kind if at_bug(f, case["files"])]
    other = [f for f in findings if f not in kind]
    return {
        "at_bug": bool(spot),
        "at_bug_by_model": any(f.source == "model" for f in spot),
        "right_kind": bool(kind),
        "anything": bool(findings),
        "comments": len(findings),
        "other_comments": len(other),
        "other_serious": sum(1 for f in other if f.severity in ("critical", "major")),
    }


# ----------------------------------------------------------------------------- fetching

def fetch_file(repo: str, sha: str, path: str, cache: Path, get: Callable[[str], str] | None = None) -> str | None:
    """The file as it was at `sha`, from GitHub, cached on disk. Only read, never run."""
    dest = cache / repo.replace("/", "__") / sha / path
    if dest.is_file():
        return dest.read_text(encoding="utf-8", errors="replace")
    url = f"https://raw.githubusercontent.com/{repo}/{sha}/{path}"
    try:
        text = get(url) if get else _http_get(url)
    except Exception as exc:  # network problems are reported per case, not fatal
        print(f"  could not fetch {repo}:{path} ({exc})", file=sys.stderr)
        return None
    if text is None:
        return None
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text, encoding="utf-8")
    return text


def _http_get(url: str) -> str | None:
    import httpx

    headers = {"User-Agent": "sam-eval"}
    for attempt in range(3):
        r = httpx.get(url, headers=headers, timeout=60, follow_redirects=True)
        if r.status_code == 200:
            return r.text
        if r.status_code == 404:
            return None
        time.sleep(2 * (attempt + 1))
    r.raise_for_status()
    return None


def case_files(case: dict[str, Any], cache: Path, get: Callable[[str], str] | None = None) -> list[FilePatch]:
    out = []
    for path in case["files"]:
        text = fetch_file(case["repo"], case["vulnerable_commit"], path, cache, get)
        if text is not None:
            out.append(whole_file_patch(path, text))
    return out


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


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--cases-file", default=str(HERE / "cases.json"))
    ap.add_argument("--cases", type=int, default=0, help="only the first N cases (0 means all)")
    ap.add_argument("--free-only", action="store_true", help="skip the model (no cost)")
    ap.add_argument("--model", default=None, help="model name, default from Sam's config")
    ap.add_argument("--effort", default=None)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--cache", default=os.environ.get("SAM_EVAL_CACHE", str(HERE / ".cache")))
    ap.add_argument("--out", default="ai-review-results.json")
    a = ap.parse_args(argv)

    cases = json.loads(Path(a.cases_file).read_text())["cases"]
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
