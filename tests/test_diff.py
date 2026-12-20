from conftest import SAMPLE_PATCH

from sam_reviewer.diff import file_patch_from_github, parse_git_diff, parse_hunks


def test_parse_hunks_line_numbers():
    hunks = parse_hunks(SAMPLE_PATCH)
    assert len(hunks) == 1
    lines = hunks[0].lines
    assert [ln.kind for ln in lines] == [" ", "-", "+", "+", "+", " ", " "]
    added = [ln.new_no for ln in lines if ln.kind == "+"]
    assert added == [2, 3, 4]
    assert lines[1].old_no == 2 and lines[1].new_no is None
    assert lines[-1].new_no == 6 and lines[-1].old_no == 4


def test_commentable_and_added_lines():
    fp = file_patch_from_github({"filename": "a.py", "status": "modified", "patch": SAMPLE_PATCH})
    assert fp.added_lines == {2, 3, 4}
    assert fp.commentable_lines == {1, 2, 3, 4, 5, 6}
    assert fp.additions == 3 and fp.deletions == 1
    assert fp.hunk_of(3) == 0 and fp.hunk_of(99) is None


def test_annotated_shows_new_line_numbers():
    fp = file_patch_from_github({"filename": "a.py", "status": "modified", "patch": SAMPLE_PATCH})
    text = fp.annotated()
    assert text.startswith("## File: a.py (modified)")
    assert "    3 +     f = open(path, mode)" in text
    assert "      - def load(path):" in text


def test_missing_patch_marks_file():
    fp = file_patch_from_github({"filename": "big.bin", "status": "added"})
    assert fp.patch_missing
    removed = file_patch_from_github({"filename": "gone.py", "status": "removed"})
    assert not removed.patch_missing


GIT_DIFF = """diff --git a/src/a.py b/src/a.py
index 111..222 100644
--- a/src/a.py
+++ b/src/a.py
@@ -1,2 +1,3 @@
 x = 1
+y = 2
 z = 3
diff --git a/new.txt b/new.txt
new file mode 100644
index 000..333
--- /dev/null
+++ b/new.txt
@@ -0,0 +1,2 @@
+hello
+world
\\ No newline at end of file
diff --git a/old.txt b/old.txt
deleted file mode 100644
--- a/old.txt
+++ /dev/null
@@ -1 +0,0 @@
-bye
diff --git a/before.py b/after.py
similarity index 90%
rename from before.py
rename to after.py
--- a/before.py
+++ b/after.py
@@ -1 +1 @@
-a = 1
+a = 2
diff --git a/img.png b/img.png
Binary files a/img.png and b/img.png differ
"""


def test_parse_git_diff_many_files():
    files = parse_git_diff(GIT_DIFF)
    by = {f.path: f for f in files}
    assert set(by) == {"src/a.py", "new.txt", "old.txt", "after.py", "img.png"}
    assert by["src/a.py"].added_lines == {2}
    assert by["new.txt"].status == "added" and by["new.txt"].added_lines == {1, 2}
    assert by["old.txt"].status == "removed"
    assert by["after.py"].status == "renamed" and by["after.py"].old_path == "before.py"
    assert by["img.png"].binary


def test_parse_plain_unified_diff():
    text = "--- a/x.py\n+++ b/x.py\n@@ -1 +1,2 @@\n a\n+b\n"
    files = parse_git_diff(text)
    assert len(files) == 1 and files[0].path == "x.py" and files[0].added_lines == {2}
