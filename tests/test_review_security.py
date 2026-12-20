from conftest import FakeLLM, comment

from sam_reviewer.config import load_config_text
from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.review import PRInfo, Reviewer

PATCH = """@@ -1,3 +1,9 @@
 import subprocess
 import yaml
 
+def run(cmd):
+    subprocess.run(cmd, shell=True)
+def load(text):
+    return yaml.load(text)
+def other(cmd):
+    subprocess.call(cmd, shell=True)
"""


def fp():
    return file_patch_from_github({"filename": "app/tasks.py", "status": "modified", "patch": PATCH})


def by_source(result, source):
    return [f for f in result.all_findings if f.source == source]


def test_without_model_everything_is_reported_and_grouped():
    result = Reviewer(load_config_text(None), None).review(PRInfo(), [fp()], do_summary=False)
    found = by_source(result, "security-scan")
    titles = sorted(f.title for f in found)
    assert len(found) == 2, titles  # shell=True twice -> one comment; yaml.load -> one
    shell = next(f for f in found if f.start_line == 5)
    assert "also on line 9" in shell.body
    assert "CWE-78" in shell.body
    assert all(f.category == "security" for f in found)


def test_with_model_medium_hits_become_leads_and_high_are_reported():
    llm = FakeLLM()
    result = Reviewer(load_config_text(None), llm).review(PRInfo(), [fp()], do_summary=False)
    prompt = llm.calls[0]["user"]
    assert "<scanner_leads>" in prompt
    direct = by_source(result, "security-scan")
    # whatever is reported directly is listed as already reported, and leads are not reported
    for f in direct:
        assert f"app/tasks.py:{f.start_line}" in prompt.split("Already reported by the scanner:")[1]
    assert [f.start_line for f in direct] == [7]  # yaml.load is high confidence
    leads = prompt.split("Leads to verify")[1].split("Already reported")[0]
    assert "app/tasks.py:5" in leads and "app/tasks.py:9" in leads


def test_model_comment_on_same_line_replaces_the_rule_comment():
    def review(user):
        return {
            "file_summaries": [],
            "comments": [comment("app/tasks.py", 5, 5, "critical", "Command injection via cmd", category="security")],
        }

    result = Reviewer(load_config_text(None), FakeLLM(review=review)).review(PRInfo(), [fp()], do_summary=False)
    on_line_5 = [f for f in result.all_findings if f.start_line == 5]
    assert [f.source for f in on_line_5] == ["model"]


def test_security_scan_can_be_switched_off():
    cfg = load_config_text("reviews:\n  security_scan: false\n")
    result = Reviewer(cfg, None).review(PRInfo(), [fp()], do_summary=False)
    assert by_source(result, "security-scan") == []


def test_disabled_rule():
    cfg = load_config_text("reviews:\n  disabled_security_rules: [py-shell-true]\n")
    result = Reviewer(cfg, None).review(PRInfo(), [fp()], do_summary=False)
    assert all("shell" not in f.title.lower() for f in by_source(result, "security-scan"))


def test_system_prompt_has_attacker_guidance():
    from sam_reviewer import prompts

    text = prompts.review_system_prompt(load_config_text(None))
    assert "read the change the way an attacker would" in text
    assert "scanner_leads" in text


def test_line_suppression_and_ignore_paths():
    patch = "@@ -0,0 +1,2 @@\n+subprocess.run(cmd, shell=True)  # sam-ignore\n+yaml.load(text)  # nosec\n"
    f = file_patch_from_github({"filename": "app/x.py", "status": "added", "patch": patch})
    assert by_source(Reviewer(load_config_text(None), None).review(PRInfo(), [f], do_summary=False), "security-scan") == []
    cfg = load_config_text('reviews:\n  security_ignore_paths: ["app/**"]\n')
    assert by_source(Reviewer(cfg, None).review(PRInfo(), [fp()], do_summary=False), "security-scan") == []
