import json
import subprocess

from conftest import FakeLLM, comment

from sam_reviewer.cli import main

DIFF = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -1,2 +1,3 @@
 import os
+password = input()
 print(os.getcwd())
"""


def llm_with(sev):
    return FakeLLM(review={"file_summaries": [], "comments": [comment("app.py", 2, 2, sev, "Unvalidated input")]})


def test_review_diff_file_markdown(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "x.diff"
    f.write_text(DIFF)
    code = main(["review", "--diff-file", str(f)], provider_factory=lambda cfg: llm_with("major"))
    out = capsys.readouterr().out
    assert code == 0
    assert "# Sam review" in out and "app.py:2" in out and "Unvalidated input" in out


def test_fail_on_and_json(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    f = tmp_path / "x.diff"
    f.write_text(DIFF)
    code = main(["review", "--diff-file", str(f), "--format", "json", "--fail-on", "major"], provider_factory=lambda cfg: llm_with("major"))
    data = json.loads(capsys.readouterr().out)
    assert code == 1 and data["findings"][0]["path"] == "app.py"
    code = main(["review", "--diff-file", str(f), "--fail-on", "critical", "--no-summary"], provider_factory=lambda cfg: llm_with("major"))
    assert code == 0


def _git(cwd, *args):
    subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True)


def test_review_local_branch(tmp_path, capsys, monkeypatch):
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "config", "user.email", "t@example.com")
    _git(tmp_path, "config", "user.name", "T")
    (tmp_path / "app.py").write_text("import os\nprint(os.getcwd())\n")
    (tmp_path / "CONTRIBUTING.md").write_text("Never read passwords with input().")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "init")
    _git(tmp_path, "checkout", "-q", "-b", "feature")
    (tmp_path / "app.py").write_text("import os\npassword = input()\nprint(os.getcwd())\n")
    _git(tmp_path, "commit", "-q", "-am", "Ask for password")
    (tmp_path / ".sam.yaml").write_text("reviews: {profile: assertive}\n")
    monkeypatch.chdir(tmp_path)

    llm = llm_with("minor")
    code = main(["review", "--base", "main"], provider_factory=lambda cfg: llm)
    out = capsys.readouterr().out
    assert code == 0 and "Unvalidated input" in out
    user = llm.calls[0]["user"]
    assert "Ask for password" in user and "Never read passwords" in user
    assert "assertive" in llm.calls[0]["system"]

    (tmp_path / "app.py").write_text("import os\npassword = input()\nprint(os.getcwd())\nx = 1\n")
    code = main(["review", "--uncommitted", "--no-summary"], provider_factory=lambda cfg: FakeLLM())
    assert code == 0 and "No issues found" in capsys.readouterr().out


def test_no_changes(tmp_path, capsys, monkeypatch):
    f = tmp_path / "empty.diff"
    f.write_text("")
    monkeypatch.chdir(tmp_path)
    assert main(["review", "--diff-file", str(f)], provider_factory=lambda cfg: FakeLLM()) == 0
    assert "no changes" in capsys.readouterr().out


def test_config_commands(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["config", "init"]) == 0
    assert (tmp_path / ".sam.yaml").exists()
    assert main(["config", "init"]) == 2
    assert main(["config", "validate"]) == 0
    (tmp_path / "bad.yaml").write_text("reviews: {profile: loud}")
    assert main(["config", "validate", "bad.yaml"]) == 1
    assert main(["config", "show"]) == 0
    assert "claude-opus-5-5" in capsys.readouterr().out
    assert main(["version"]) == 0
