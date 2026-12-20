import json
import os

from sam_reviewer.cli import main

DIFF = """diff --git a/app/db.py b/app/db.py
--- a/app/db.py
+++ b/app/db.py
@@ -1,1 +1,3 @@
 import yaml
+def load(t):
+    return yaml.load(t)
diff --git a/requirements.txt b/requirements.txt
--- a/requirements.txt
+++ b/requirements.txt
@@ -1,1 +1,2 @@
 flask
+reqeusts
"""


def test_scan_diff_file_json(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "d.diff").write_text(DIFF)
    code = main(["scan", "--diff-file", "d.diff", "--format", "json", "--no-lookup", "--fail-on", "major"])
    out = json.loads(capsys.readouterr().out)
    rules = sorted(f["rule"] for f in out["findings"])
    assert rules == ["dep-typosquat", "yaml-unsafe-load"]
    assert code == 1


def test_scan_all_text(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    os.makedirs("src")
    (tmp_path / "src" / "a.py").write_text("import os\nos.system('ls ' + name)\n")
    (tmp_path / "src" / "b.bin").write_bytes(b"\0\1\2")
    code = main(["scan", "--all", "src", "--no-lookup"])
    out = capsys.readouterr().out
    assert "src/a.py:2: major (check) [py-os-system]" in out
    assert "Scanned 1 files, 1 skipped" in out
    assert code == 0


def test_rules_listing(capsys):
    assert main(["rules", "--format", "json"]) == 0
    rules = json.loads(capsys.readouterr().out)
    ids = {r["id"] for r in rules}
    assert {"sql-string-build", "gha-script-injection", "dep-typosquat"} <= ids
    assert all(r["cwe"].startswith("CWE-") for r in rules)
