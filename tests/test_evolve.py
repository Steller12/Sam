import json
from pathlib import Path

import yaml

from sam_reviewer import evolve
from sam_reviewer.evolve import Advisory, Case, Corpus
from sam_reviewer.security import packs

VULN = """import yaml


def load(request):
    data = request.body
    return yaml.load(data)
"""
FIXED = VULN.replace("yaml.load(data)", "yaml.safe_load(data)")
VULN_JS = """const fx = require('fastxml');
""" + "const pad = 1;\n" * 12 + """
function parse(req) {
  return fx.parse(req.body, { expandEntities: true });
}
"""
FIXED_JS = VULN_JS.replace("{ expandEntities: true }", "{ expandEntities: false }")
FIX_DIFF_JS = """diff --git a/lib/parse.js b/lib/parse.js
--- a/lib/parse.js
+++ b/lib/parse.js
@@ -16 +16 @@ function parse(req) {
-  return fx.parse(req.body, { expandEntities: true });
+  return fx.parse(req.body, { expandEntities: false });
"""


def test_old_side_ranges():
    patch = "@@ -10,3 +10,2 @@\n a\n-b\n-c\n@@ -40,0 +39,2 @@\n+x\n+y\n@@ -70 +69 @@\n-old\n+new\n"
    assert evolve.old_side_ranges(patch) == [[11, 12], [39, 39], [70, 70]]


def test_split_diff_keeps_changed_files_only():
    diff = FIX_DIFF_JS + "diff --git a/new.py b/new.py\n--- /dev/null\n+++ b/new.py\n@@ -0,0 +1 @@\n+x\n"
    assert list(evolve._split_diff(diff)) == ["lib/parse.js"]


def test_advisories_from_the_api_and_the_database():
    api = {
        "ghsa_id": "GHSA-aaaa-bbbb-cccc", "summary": "XXE", "published_at": "2026-12-20T00:00:00Z",
        "cwes": [{"cwe_id": "CWE-611"}], "vulnerabilities": [{"package": {"ecosystem": "npm"}}],
        "references": ["https://github.com/o/r/commit/" + "a" * 40, "https://example.com/blog"],
    }
    a = evolve.advisory_from_api(api)
    assert a.cwes == ["CWE-611"] and a.ecosystem == "npm" and a.commits == [("o/r", "a" * 40)]
    osv = {
        "id": "GHSA-x", "summary": "s", "published": "2026-12-01", "database_specific": {"cwe_ids": ["CWE-79"]},
        "affected": [{"package": {"ecosystem": "PyPI"}}],
        "references": [{"type": "FIX", "url": "https://github.com/o/r/commit/abcdef1"}],
    }
    b = evolve.advisory_from_osv(osv)
    assert b.ecosystem == "pypi" and b.commits == [("o/r", "abcdef1")]


def test_fetch_advisories_follows_pages():
    pages = {
        "first": ([{"ghsa_id": "A", "references": []}], '<https://api.github.com/advisories?after=x>; rel="next"'),
        "https://api.github.com/advisories?after=x": ([{"ghsa_id": "B", "references": []}], ""),
    }

    def get(url, headers):
        assert headers["Authorization"] == "Bearer t"
        return pages.get(url) or pages["first"]

    from datetime import datetime, timezone

    got = evolve.fetch_advisories(datetime(2026, 12, 1, tzinfo=timezone.utc), token="t", get=get)
    assert [a.id for a in got] == ["A", "B"]


class FakeSource:
    def __init__(self, cases):
        self.cases = cases

    def fetch(self, repo, sha):
        c = self.cases[(repo, sha)]
        return "parent", c["diff"], lambda rev, path: c["before" if rev == "parent" else "after"].get(path)


def js_source():
    return FakeSource({("o/xmlapp", "f" * 40): {
        "diff": FIX_DIFF_JS, "before": {"lib/parse.js": VULN_JS}, "after": {"lib/parse.js": FIXED_JS},
    }})


def js_advisory(id="GHSA-xxe1-aaaa-bbbb", repo="o/xmlapp"):
    return Advisory(id, "XXE in parse", "2026-12-20", ["CWE-611"], "npm", [(repo, "f" * 40)])


def test_build_case():
    case, why = evolve.build_case(js_advisory(), js_source())
    assert why == "" and case.files == {"lib/parse.js": [[16, 16]]}
    assert case.vulnerable["lib/parse.js"] == VULN_JS and case.vulnerable_commit == "parent"
    skipped, why = evolve.build_case(Advisory("G", "s", "", ["CWE-400"], "npm", [("o/r", "1" * 40)]), js_source())
    assert skipped is None and "not a kind" in why


GOOD_RULE = {
    "id": "js-xml-expand-entities",
    "title": "XML parsed with external entities on",
    "severity": "major",
    "cwe": "CWE-611",
    "files": ["javascript"],
    "pattern": r"\bexpandEntities\s*:\s*true\b",
    "ignore_case": False,
    "risk": "Attackers can read local files through XML entities.",
    "fix": "Leave entity expansion off.",
    "bad": [{"file": "a.js", "line": "parse(body, { expandEntities: true })"}],
    "good": [{"file": "a.js", "line": "parse(body, { expandEntities: false })"},
             {"file": "a.py", "line": "expandEntities: true"}],
}


class FakeLLM:
    def __init__(self, rule):
        self.rule = rule
        self.calls = []

    def complete_json(self, system, user, schema):
        self.calls.append(user)
        return {"possible": True, "reason": "", "rule": dict(self.rule, unless="")}


def corpus_with(tmp_path, files):
    root = tmp_path / "corpus"

    def download(url, dest):
        for name, text in files.items():
            (dest / name).parent.mkdir(parents=True, exist_ok=True)
            (dest / name).write_text(text)
        return True

    return Corpus(root, projects=[("o/a", "1"), ("o/b", "2")], download=download)


def test_a_good_draft_is_tested_and_added(tmp_path):
    pack = tmp_path / "evolved.yaml"
    pack.write_text("# Checks Sam added by itself.\nrules: []\n")
    cases_file = tmp_path / "cases.jsonl"
    llm = FakeLLM(GOOD_RULE)
    out = evolve.evolve([js_advisory()], source=js_source(), corpus=corpus_with(tmp_path, {"lib/x.js": "ok()\n"}),
                        llm=llm, cases_file=cases_file, pack_path=pack)
    assert out.cases == 1 and out.caught == 0 and out.added == ["js-xml-expand-entities"]
    assert "<vulnerable_code>" in llm.calls[0] and "expandEntities: true" in llm.calls[0]
    text = pack.read_text()
    assert text.startswith("# Checks Sam added by itself.")
    [rule] = packs.load_pack_text(text)
    assert rule.confidence == "medium" and rule.origin == "GHSA-xxe1-aaaa-bbbb"
    [record] = [json.loads(x) for x in cases_file.read_text().splitlines()]
    assert record["added_rule"] == "js-xml-expand-entities" and record["free_at_bug"] is False
    assert "vulnerable" not in record
    # The same advisory is never tested twice.
    again = evolve.evolve([js_advisory()], source=js_source(), corpus=corpus_with(tmp_path, {}), llm=llm,
                          cases_file=cases_file, pack_path=pack)
    assert again.considered == 0


def test_noisy_slow_or_useless_drafts_are_rejected(tmp_path):
    case, _ = evolve.build_case(js_advisory(), js_source())
    quiet = corpus_with(tmp_path, {"a.js": "ok()\n"})

    noisy = corpus_with(tmp_path / "n", {f"f{i}.js": "x({ expandEntities: true })\n" for i in range(3)})
    keep, why = evolve.test_draft(dict(GOOD_RULE, confidence="medium"), case, noisy, set())
    assert not keep and "well-known projects" in why

    still = dict(GOOD_RULE, confidence="medium", pattern=r"\bexpandEntities\s*:", bad=[{"file": "a.js", "line": "expandEntities: 1"}],
                 good=[{"file": "a.js", "line": "ok()"}])
    keep, why = evolve.test_draft(still, case, quiet, set())
    assert not keep and "after the fix" in why

    elsewhere = dict(GOOD_RULE, confidence="medium", pattern=r"\brequire\('fastxml'\)",
                     bad=[{"file": "a.js", "line": "require('fastxml')"}], good=[{"file": "a.js", "line": "ok()"}])
    keep, why = evolve.test_draft(elsewhere, case, quiet, set())
    assert not keep and "at the bug" in why

    redos = dict(GOOD_RULE, confidence="medium", pattern=r"(\w+\s?)*expandEntities: true")
    keep, why = evolve.test_draft(redos, case, quiet, set())
    assert not keep and "repeats a group" in why

    taken = dict(GOOD_RULE, confidence="medium")
    keep, _ = evolve.test_draft(taken, case, quiet, {"js-xml-expand-entities"})
    assert keep and taken["id"] != "js-xml-expand-entities"


def test_a_regex_that_never_finishes_is_stopped():
    rule = dict(GOOD_RULE, confidence="medium", pattern=r"(a|aa)+$", bad=[{"file": "a.js", "line": "aa"}],
                good=[{"file": "a.js", "line": "b"}])
    got = evolve.scan_in_subprocess(rule, {"x": [("a.js", "a" * 60 + "b")]}, inline=True, timeout=3)
    assert got is None


def test_caught_and_no_model_cases_are_recorded(tmp_path):
    src = FakeSource({("o/py", "e" * 40): {
        "diff": "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n@@ -6 +6 @@\n-    return yaml.load(data)\n"
                "+    return yaml.safe_load(data)\n",
        "before": {"app.py": VULN}, "after": {"app.py": FIXED},
    }})
    adv = Advisory("GHSA-yaml-aaaa-bbbb", "unsafe yaml", "2026-12-21", ["CWE-502"], "pip", [("o/py", "e" * 40)])
    cases_file = tmp_path / "c.jsonl"
    out = evolve.evolve([adv, js_advisory()], source=_Both(src, js_source()), corpus=corpus_with(tmp_path, {}),
                        llm=None, cases_file=cases_file, pack_path=tmp_path / "p.yaml")
    assert out.caught == 1 and out.cases == 2 and out.added == []
    assert "caught by the free checks" in out.report() and "no model signed in" in out.report()
    assert not (tmp_path / "p.yaml").exists()


def test_one_case_per_repository_per_run(tmp_path):
    out = evolve.evolve([js_advisory("GHSA-1"), js_advisory("GHSA-2")], source=js_source(),
                        corpus=corpus_with(tmp_path, {}), llm=None, cases_file=tmp_path / "c.jsonl",
                        pack_path=tmp_path / "p.yaml", write=False)
    assert out.cases == 1 and not (tmp_path / "c.jsonl").exists()


class _Both:
    def __init__(self, *sources):
        self.sources = sources

    def fetch(self, repo, sha):
        for s in self.sources:
            if (repo, sha) in s.cases:
                return s.fetch(repo, sha)
        return None


def test_the_shipped_pack_and_workflow_are_valid():
    root = Path(__file__).resolve().parents[1]
    packs.load_pack_text(evolve.default_pack_path().read_text())
    wf = yaml.safe_load((root / ".github" / "workflows" / "evolve.yml").read_text())
    assert wf["permissions"]["contents"] == "write"
    steps = " ".join(s.get("run", "") for s in wf["jobs"]["evolve"]["steps"])
    assert "sam evolve" in steps and "pytest" in steps


def test_case_record_round_trips():
    case, _ = evolve.build_case(js_advisory(), js_source())
    rec = case.record()
    assert Case(**rec).record() == rec
