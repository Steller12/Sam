from sam_reviewer.config import load_config_text
from sam_reviewer.filters import glob_match, instructions_for, is_path_included


def test_glob_basics():
    assert glob_match("*.py", "a/b/c.py")
    assert glob_match("src/**", "src/a/b.py")
    assert glob_match("src/**/*.py", "src/x.py")
    assert glob_match("src/**/*.py", "src/a/b/x.py")
    assert not glob_match("src/*.py", "src/a/x.py")
    assert glob_match("**/*.{yml,yaml}", "ci/a.yaml")
    assert glob_match("docs/", "docs/guide/a.md")
    assert not glob_match("*.py", "a.pyc")


def test_default_excludes_and_overrides():
    cfg = load_config_text(None)
    assert is_path_included("package-lock.json", cfg)[0] is False
    assert is_path_included("web/dist/app.js", cfg)[0] is False
    assert is_path_included("src/app.py", cfg)[0] is True
    cfg2 = load_config_text('reviews:\n  path_filters: ["**/dist/**", "!**/legacy/**"]\n')
    assert is_path_included("web/dist/app.js", cfg2)[0] is True
    ok, reason = is_path_included("src/legacy/a.py", cfg2)
    assert not ok and "legacy" in reason
    # With an include list, other files are left out.
    assert is_path_included("src/app.py", cfg2)[0] is False


def test_path_instructions():
    cfg = load_config_text(
        "reviews:\n  path_instructions:\n    - path: '**/*.sql'\n      instructions: Check indexes.\n"
    )
    assert instructions_for("db/q.sql", cfg) == ["Check indexes."]
    assert instructions_for("db/q.py", cfg) == []
