"""The AI review test (eval/ai-review/run.py), run offline with a scripted model."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from conftest import FakeLLM

from sam_reviewer.review import Finding
from sam_reviewer.security.rules import RULES_BY_ID

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sam_eval_ai_review", ROOT / "eval" / "ai-review" / "run.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)

SOURCE = """import sqlite3


def find(db, name):
    cur = db.cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return cur.fetchall()
"""

CASE = {
    "id": "GHSA-test",
    "repo": "example/app",
    "vulnerable_commit": "abc123",
    "cwe": ["CWE-89"],
    "kind": "CWE-89",
    "files": {"app/db.py": [[6, 6]]},
}


def finding(title: str, line: int, source: str = "model", path: str = "app/db.py", severity: str = "major") -> Finding:
    return Finding(path=path, start_line=line, end_line=line, severity=severity, category="security",
                   title=title, body="", source=source)


def test_the_case_list_is_well_formed():
    cases = json.loads((ROOT / "eval" / "ai-review" / "cases.json").read_text())["cases"]
    assert len(cases) == 50
    assert len({c["id"] for c in cases}) == 50
    for c in cases:
        assert len(c["vulnerable_commit"]) == 40 and c["files"]
        assert ev.family(c["kind"]) in ev.KIND_WORDS or c["kind"] in ev.KIND_WORDS


def test_a_comment_of_the_right_kind_near_the_fix_is_a_catch():
    s = ev.score_case(CASE, [finding("SQL injection through the name argument", 6)])
    assert s["at_bug"] and s["at_bug_by_model"] and s["right_kind"] and s["other_comments"] == 0


def test_the_wrong_kind_or_a_far_away_line_is_not_a_catch():
    assert not ev.score_case(CASE, [finding("Cursor is never closed", 6)])["at_bug"]
    far = ev.score_case(CASE, [finding("SQL injection", 40)])
    assert not far["at_bug"] and far["right_kind"]


def test_a_rule_comment_counts_by_its_rule_kind():
    rule = next(r for r in RULES_BY_ID.values() if r.cwe == "CWE-89")
    f = finding(rule.title, 6, source="security-scan")
    f.body = f"Risk.\n\n<sub>ref · rule `{rule.id}`</sub>"
    s = ev.score_case(CASE, [f])
    assert s["at_bug"] and not s["at_bug_by_model"]


def test_template_injection_counts_as_code_injection():
    case = dict(CASE, cwe=["CWE-1336"], kind="CWE-1336")
    assert ev.score_case(case, [finding("Server-side template injection (SSTI)", 6)])["at_bug"]


def test_run_scores_free_checks_and_the_model(tmp_path):
    fetched = []

    def get(url):
        fetched.append(url)
        return SOURCE

    llm = FakeLLM(review={"file_summaries": [], "comments": [{
        "path": "app/db.py", "start_line": 6, "end_line": 6, "severity": "critical", "category": "security",
        "title": "SQL injection through name", "body": "The name is formatted into the query.", "suggestion": "",
    }]})
    result = ev.run([CASE], tmp_path, llm=llm, workers=1, get=get)
    row = result["rows"][0]
    assert fetched == ["https://raw.githubusercontent.com/example/app/abc123/app/db.py"]
    assert row["model"]["at_bug"]
    assert result["totals"]["model"]["at_bug"] == 1
    # The PR title gives no hint about the bug.
    assert "SQL" not in llm.calls[0]["user"].split("app/db.py")[0]
    # A second run reads the cache instead of the network.
    ev.run([CASE], tmp_path, llm=None, workers=1, get=get)
    assert len(fetched) == 1
    text = ev.report(result, "claude-opus-5-5", {"input_tokens": 1_000_000, "output_tokens": 100_000, "requests": 2})
    assert "About $6.00" in text and "| CWE-89 | 1 |" in text


def test_a_file_that_cannot_be_fetched_is_reported(tmp_path):
    result = ev.run([CASE], tmp_path, llm=None, workers=1, get=lambda url: None)
    assert result["rows"][0]["error"]
    assert "Could not fetch: GHSA-test" in ev.report(result)
