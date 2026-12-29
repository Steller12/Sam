"""Context the diff doesn't show: the start of the changed function and its callers."""

import io
import tarfile

import httpx
from conftest import FakeLLM

from sam_reviewer.config import load_config_text
from sam_reviewer.diff import attach_full_text, file_patch_from_github
from sam_reviewer.related import (
    RepoIndex,
    build_context,
    changed_symbols,
    declared_name,
    download_tarball,
    function_start,
)
from sam_reviewer.review import PRInfo, Reviewer


def test_declared_names_across_languages():
    assert declared_name("def load_user(path):", "a.py") == "load_user"
    assert declared_name("    async def fetch_page(self, url):", "a.py") == "fetch_page"
    assert declared_name("func (s *Server) ServeFile(w http.ResponseWriter) {", "a.go") == "ServeFile"
    assert declared_name("export async function renderTemplate(name) {", "a.ts") == "renderTemplate"
    assert declared_name("const buildPath = (root, name) => {", "a.js") == "buildPath"
    assert declared_name("  async loadPage(id) {", "a.ts") == "loadPage"
    assert declared_name("  public static String readConfig(String name) {", "A.java") == "readConfig"
    assert declared_name("    public function importRows($rows)", "a.php") == "importRows"
    assert declared_name("pub fn parse_header(input: &str) -> Header {", "a.rs") == "parse_header"
    assert declared_name("    if (ready) {", "a.js") is None
    assert declared_name("    } catch (err) {", "A.java") is None
    assert declared_name("    for i, f in enumerate(findings):", "a.py") is None
    assert declared_name("    return render(x);", "A.java") is None
    assert declared_name("x = load_user(p)", "a.py") is None
    assert declared_name("def load_user(path):") == "load_user"  # unknown file type: common forms


PATCH = """@@ -10,6 +10,7 @@ def resolve_include(root, entry):
     if not entry:
         return None
-    full = os.path.join(root, entry)
+    full = os.path.join(root, entry)
+    log.info(full)
     return read_text(full)
@@ -40,2 +41,5 @@ class Loader:
     pass
+def read_text(path):
+    return open(path).read()
+
"""


def make_file():
    fp = file_patch_from_github({"filename": "app/includes.py", "status": "modified", "patch": PATCH})
    lines = ["# header"] * 46
    lines[7] = "def resolve_include(root, entry):"
    lines[8] = '    """Find an include."""'
    lines[9:14] = ["    if not entry:", "        return None", "    full = os.path.join(root, entry)", "    log.info(full)", "    return read_text(full)"]
    lines[40:45] = ["    pass", "def read_text(path):", "    return open(path).read()", "", "x = 1"]
    assert attach_full_text(fp, "\n".join(lines))
    return fp


def test_changed_symbols_from_new_defs_and_edited_functions():
    fp = make_file()
    assert changed_symbols([fp]) == ["resolve_include", "read_text"]
    test_fp = file_patch_from_github({"filename": "tests/test_x.py", "status": "modified", "patch": PATCH})
    assert changed_symbols([test_fp]) == []


def test_function_start_shows_signature_above_the_change():
    fp = make_file()
    spans = function_start(fp)
    assert spans[0] == (8, 9, 12)
    ctx = build_context([fp], None)["app/includes.py"]
    assert "def resolve_include(root, entry):" in ctx and "Start of the function around the change at line 12" in ctx


def test_callers_found_outside_the_change_code_before_tests(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "app" / "includes.py").write_text("def resolve_include(root, entry):\n    pass\n")
    (tmp_path / "app" / "ci.py").write_text("x = 1\ndata = includes.resolve_include(repo_root, user_entry)\n")
    (tmp_path / "tests" / "test_ci.py").write_text("resolve_include('/', 'a')\n")
    (tmp_path / "README.md").write_text("resolve_include(x)\n")
    found = RepoIndex(tmp_path).callers(["resolve_include", "never_called"], exclude={"app/includes.py"})
    assert [(c.path, c.line) for c in found["resolve_include"]] == [("app/ci.py", 2), ("tests/test_ci.py", 1)]
    assert "never_called" not in found


def test_reviewer_puts_related_code_in_the_prompt(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "ci.py").write_text("data = resolve_include(repo_root, request.args['f'])\n")
    llm = FakeLLM()
    Reviewer(load_config_text(None), llm, repo=RepoIndex(tmp_path)).review(PRInfo(), [make_file()], do_summary=False)
    user = [c for c in llm.calls if c["kind"] == "review"][0]["user"]
    assert "<related_code>" in user
    assert "app/ci.py:1: data = resolve_include(repo_root, request.args['f'])" in user
    assert "def resolve_include(root, entry):" in user
    llm = FakeLLM()
    Reviewer(load_config_text("reviews: {related_code: false}"), llm, repo=RepoIndex(tmp_path)).review(
        PRInfo(), [make_file()], do_summary=False
    )
    assert "<related_code>" not in [c for c in llm.calls if c["kind"] == "review"][0]["user"]


def test_context_stays_within_budget(tmp_path):
    fp = make_file()
    assert build_context([fp], None, budget=10) == {}


def _tarball() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        def add(name, data=b"x = 1\n", kind=tarfile.REGTYPE, target=""):
            info = tarfile.TarInfo(name)
            info.type = kind
            info.linkname = target
            info.size = len(data) if kind == tarfile.REGTYPE else 0
            tar.addfile(info, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
        add("o-r-abc/app/main.py", b"print('hi')\n")
        add("o-r-abc/../evil.py")
        add("o-r-abc/notes.txt")
        add("o-r-abc/app/link.py", kind=tarfile.SYMTYPE, target="/etc/passwd")
    return buf.getvalue()


def test_download_unpacks_only_plain_source_files_and_drops_the_token(tmp_path):
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.host, request.headers.get("authorization")))
        if request.url.host == "api.github.com":
            return httpx.Response(302, headers={"location": "https://codeload.github.com/o/r/legacy.tar.gz/abc?token=x"})
        return httpx.Response(200, content=_tarball())

    client = httpx.Client(transport=httpx.MockTransport(handler))
    dest = tmp_path / "src"
    ok = download_tarball("https://api.github.com/repos/o/r/tarball/abc", dest,
                          headers={"Authorization": "Bearer t0ken"}, client=client)
    assert ok
    assert sorted(p.relative_to(dest).as_posix() for p in dest.rglob("*") if p.is_file()) == ["app/main.py"]
    assert not (tmp_path / "evil.py").exists()
    assert seen == [("api.github.com", "Bearer t0ken"), ("codeload.github.com", None)]


def test_download_refuses_oversized_archives(tmp_path):
    client = httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=_tarball())))
    assert not download_tarball("https://x/t.tgz", tmp_path / "d", client=client, max_bytes=10)
