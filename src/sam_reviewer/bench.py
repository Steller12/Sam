"""Score Sam against known bugs: shared by the AI review test (eval/ai-review) and
`sam evolve`, which grows Sam's checks from new security advisories.

A case is a public advisory: the commit just before the fix, the files the fix changed
and the lines it touched. Sam reviews the vulnerable files as if a pull request added
them, and a case counts as caught when Sam comments on the right kind of problem within
a few lines of the fixed code. Fetched files are only read, never run.
"""

from __future__ import annotations

import re
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .diff import FilePatch, whole_file_patch
from .review import Finding
from .security.flow import FLOW_RULES
from .security.rules import RULES_BY_ID

NEAR = 10  # a comment within this many lines of the fixed code counts as "at the bug"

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

    headers = {"User-Agent": "sam-reviewer"}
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
