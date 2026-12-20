import pytest

from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.security.rules import RULES, RULES_BY_ID, scan_patch, yaml_block_key

SEVERITIES = {"critical", "major", "minor"}


def _fp(path, lines, status="added"):
    patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + ln for ln in lines)
    return file_patch_from_github({"filename": path, "status": status, "patch": patch})


def test_rule_ids_are_unique_and_complete():
    assert len(RULES_BY_ID) == len(RULES)
    for r in RULES:
        assert r.severity in SEVERITIES and r.confidence in {"high", "medium"}
        assert r.risk and r.fix and r.title
        assert r.bad, f"{r.id} needs at least one bad example"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_examples(rule):
    for path, line in rule.bad:
        assert rule.applies_to(path), (rule.id, path)
        hits = [h for h in scan_patch(_fp(path, line.split("\n"))) if h.rule.id == rule.id]
        assert hits, f"{rule.id} should flag {line!r} in {path}"
    for path, line in rule.good:
        hits = [h for h in scan_patch(_fp(path, line.split("\n"))) if h.rule.id == rule.id]
        assert not hits, f"{rule.id} should not flag {line!r} in {path}"


def test_only_added_lines_and_not_comments():
    patch = "@@ -1,2 +1,2 @@\n-r = requests.get(u, verify=False)\n+r = requests.get(u)\n # verify=False is bad"
    fp = file_patch_from_github({"filename": "a.py", "status": "modified", "patch": patch})
    assert scan_patch(fp) == []
    assert scan_patch(_fp("a.py", ["# requests.get(u, verify=False)"])) == []


def test_test_files_are_skipped():
    assert scan_patch(_fp("tests/test_api.py", ["requests.get(u, verify=False)"])) == []
    assert scan_patch(_fp("api.py", ["requests.get(u, verify=False)"]))


def test_hits_per_rule_are_capped():
    hits = scan_patch(_fp("a.py", ["requests.get(u, verify=False)"] * 10))
    assert len(hits) == 3


def test_workflow_injection_only_inside_run():
    lines = [
        "on: issues",
        "jobs:",
        "  a:",
        "    steps:",
        "      - run: |",
        "          echo \"${{ github.event.issue.title }}\"",
        "      - uses: actions/github-script@v7",
        "        with:",
        "          title: ${{ github.event.issue.title }}",
    ]
    hits = [h for h in scan_patch(_fp(".github/workflows/t.yml", lines)) if h.rule.id == "gha-script-injection"]
    assert [h.line for h in hits] == [6]


def test_yaml_block_key():
    text = ["steps:", "  - name: x", "    run: |", "      echo hi", "      echo there"]
    assert yaml_block_key(text, 4) == "run"
    assert yaml_block_key(text, 1) == "name"


def test_pwn_request_is_critical_with_privileged_trigger():
    lines = [
        "on:",
        "  pull_request_target:",
        "jobs:",
        "  build:",
        "    steps:",
        "      - uses: actions/checkout@v4",
        "        with:",
        "          ref: ${{ github.event.pull_request.head.sha }}",
    ]
    hits = {h.rule.id: h for h in scan_patch(_fp(".github/workflows/t.yml", lines))}
    assert hits["gha-checkout-pr-head"].severity == "critical"
    assert "gha-privileged-trigger" in hits
