import pytest

from sam_reviewer.security import RULES
from sam_reviewer.security.packs import (
    PackError,
    load_pack_lenient,
    load_pack_text,
    pack_files,
    rule_to_dict,
)

GOOD = """
rules:
  - id: py-pickle-request
    title: Pickle data from a request
    severity: major
    confidence: medium
    cwe: CWE-502
    files: [python]
    pattern: 'pickle\\.loads\\(\\s*request\\.'
    risk: Anyone who can send the request runs code on the server.
    fix: Parse JSON instead.
    bad: [{file: a.py, line: "obj = pickle.loads(request.data)"}]
    good: [{file: a.py, line: "obj = json.loads(request.data)"}, {file: a.js, line: "pickle.loads(request.data)"}]
    origin: GHSA-aaaa-bbbb-cccc
"""


def test_a_valid_pack_loads():
    (rule,) = load_pack_text(GOOD)
    assert rule.id == "py-pickle-request" and rule.origin == "GHSA-aaaa-bbbb-cccc"
    assert rule.applies_to("x/y.py") and not rule.applies_to("x/y.js")
    assert load_pack_text(_dump(rule_to_dict(rule, ["python"])))[0].pattern.pattern == rule.pattern.pattern


def _dump(d):
    import yaml

    return yaml.safe_dump({"rules": [d]})


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (("pattern: 'pickle", "pattern: '(pickle"), "not a valid regular expression"),
        (("pattern: 'pickle\\.loads", "pattern: '(\\w+\\s?)*pickle\\.loads"), "repeats a group"),
        (('line: "obj = pickle.loads(request.data)"', 'line: "nothing here"'), "bad sample does not match"),
        (('line: "obj = json.loads(request.data)"', 'line: "x = pickle.loads(request.form)"'), "good sample matches"),
        (("severity: major", "severity: huge"), "'severity' must be one of"),
        (("files: [python]", "files: [cobol]"), "unknown language"),
        (("cwe: CWE-502", "cwe: deserialization"), "must look like CWE-79"),
        (("origin: GHSA", "colour: red\n    origin: GHSA"), "unknown keys"),
    ],
)
def test_invalid_rules_are_rejected(change, message):
    with pytest.raises(PackError, match=message):
        load_pack_text(GOOD.replace(*change))


def test_ids_must_be_unique_and_not_clash_with_built_in_rules():
    with pytest.raises(PackError, match="already used"):
        load_pack_text(GOOD, taken={r.id for r in RULES} | {"py-pickle-request"})


def test_lenient_loading_keeps_good_rules_and_reports_bad_ones():
    broken = GOOD + GOOD.replace("rules:\n", "").replace("py-pickle-request", "second-rule").replace("severity: major", "severity: huge")
    rules, problems = load_pack_lenient(broken)
    assert [r.id for r in rules] == ["py-pickle-request"]
    assert len(problems) == 1 and "severity" in problems[0]


def test_bundled_packs_load_cleanly():
    taken = set()
    for name, text in pack_files():
        rules = load_pack_text(text, taken - {r.id for r in RULES if r.origin}, name)
        taken |= {r.id for r in rules}
    assert any(name == "evolved.yaml" for name, _ in pack_files())
