from sam_reviewer.diff import file_patch_from_github
from sam_reviewer.security import run_security_scan
from sam_reviewer.security.flow import FLOW_RULES, analyze


def _fp(path, lines, status="added"):
    patch = f"@@ -0,0 +1,{len(lines)} @@\n" + "\n".join("+" + ln for ln in lines)
    return file_patch_from_github({"filename": path, "status": status, "patch": patch})


def _found(path, src):
    lines = src.strip("\n").split("\n")
    scan = run_security_scan([_fp(path, lines)], dependencies=False)
    return {(h.rule.id, h.line) for h in scan.hits}


def _kinds(path, src):
    return {h.kind for h in analyze(path, list(enumerate(src.strip("\n").split("\n"), 1)))}


FLASK = '''
@app.route("/u")
def user():
    name = request.args.get("name")
    q = "SELECT * FROM t WHERE n = '" + name + "'"
    cur.execute(q)
    subprocess.call("ls " + name, shell=True)
    return redirect(request.args.get("next"))
'''


def test_python_chain_across_lines():
    found = _found("app.py", FLASK)
    assert ("flow-sql-injection", 5) in found
    assert ("flow-command-injection", 6) in found
    assert ("flow-open-redirect", 7) in found


def test_route_parameters_are_request_data():
    src = '''
@router.get("/files/{name}")
def read(name: str, db=Depends(get_db)):
    return open(os.path.join("/srv", name)).read()
'''
    assert "path" in _kinds("api.py", src)


def test_sanitizers_and_validation_stop_taint():
    src = '''
@app.route("/x")
def view():
    uid = int(request.args["id"])
    cur.execute("SELECT * FROM t WHERE id = %s" % uid)
    name = request.args.get("name")
    if not re.fullmatch(r"[a-z]+", name):
        abort(400)
    os.system("echo " + name)
'''
    found = _found("app.py", src)
    assert not any(r.startswith("flow-") for r, _ in found)
    # the int() value is known safe, so the one-line SQL check stays quiet too
    assert ("sql-string-build", 4) not in found


def test_value_from_either_branch_stays_tainted():
    src = '''
@app.route("/x")
def view():
    p = request.form["p"]
    if flag:
        bar = "fixed"
    else:
        bar = p
    cur.execute(f"SELECT * FROM t WHERE n = '{bar}'")
'''
    assert "sql" in _kinds("app.py", src)


def test_constant_sql_with_bound_parameters_is_fine():
    src = '''
@app.route("/x")
def view():
    name = request.args["n"]
    cur.execute("SELECT * FROM t WHERE n = %s", (name,))
'''
    assert "sql" not in _kinds("app.py", src)


def test_dict_entries_are_tracked_by_key():
    src = '''
@app.route("/x")
def view():
    m = {}
    m["a"] = "safe"
    m["b"] = request.args["p"]
    cur.execute("SELECT " + m["a"])
    cur.execute("SELECT " + m["b"])
'''
    found = _found("app.py", src)
    assert ("flow-sql-injection", 7) in found
    assert not any(line == 6 for _, line in found)


def test_query_results_are_not_request_data():
    src = '''
@app.route("/x")
def view():
    q = request.args["q"]
    rows = cur.execute("SELECT * FROM t WHERE n = %s", (q,))
    os.system("echo " + rows[0])
'''
    assert "cmd" not in _kinds("app.py", src)


def test_java_servlet_chain():
    src = '''
public void doPost(HttpServletRequest request, HttpServletResponse response) {
    String param = "";
    if (values != null) param = request.getParameter("p");
    String bar =
        param.trim();
    String sql = "SELECT * FROM users WHERE name='" + bar + "'";
    statement.executeQuery(sql);
    response.getWriter()
        .println(bar);
    System.out.println(bar);
}
'''
    kinds = {(h.kind, h.line) for h in analyze("T.java", list(enumerate(src.strip("\n").split("\n"), 1)))}
    assert ("sql", 7) in kinds
    assert ("xss", 8) in kinds
    assert not any(line == 10 for _, line in kinds)  # console output is not a page


def test_flow_only_reports_added_lines_and_skips_tests():
    assert _found("tests/test_app.py", FLASK) == set() or not any(r.startswith("flow-") for r, _ in _found("tests/test_app.py", FLASK))


def test_flow_rules_can_be_disabled():
    lines = FLASK.strip("\n").split("\n")
    scan = run_security_scan([_fp("app.py", lines)], dependencies=False, disabled_rules=["flow-sql-injection"])
    assert not any(h.rule.id == "flow-sql-injection" for h in scan.hits)
    assert all(r.confidence == "medium" for r in FLOW_RULES.values())


def test_php_interpolation_inside_double_quotes():
    src = '''<?php
$id = $_REQUEST['id'];
$query = "SELECT first_name FROM users WHERE user_id = '$id';";
$result = mysqli_query($conn, $query);
$label = "Total: 'none'";
'''
    found = _found("low.php", src)
    assert ("flow-sql-injection", 4) in found


def test_words_inside_strings_are_not_variables():
    src = '''
@app.get("/cb")
def cb(code: str):
    if not code:
        return HTMLResponse("Missing code", status_code=400)
'''
    assert "xss" not in _kinds("login.py", src)


def test_full_text_finds_source_outside_the_diff():
    from sam_reviewer.diff import attach_full_text, parse_git_diff
    from sam_reviewer.security.flow import scan_patch_flow

    whole = (
        "from flask import request\n"
        "import os\n"
        "\n"
        "def run():\n"
        "    name = request.args.get('name')\n"
        "    x = 1\n"
        "    os.system('ls ' + name)\n"
    )
    diff = (
        "diff --git a/app.py b/app.py\n--- a/app.py\n+++ b/app.py\n"
        "@@ -6,1 +6,2 @@ def run():\n     x = 1\n+    os.system('ls ' + name)\n"
    )
    fp = parse_git_diff(diff)[0]
    assert not scan_patch_flow(fp)  # the diff alone never shows where name came from
    assert attach_full_text(fp, whole)
    hits = scan_patch_flow(fp, fp.full_text)
    assert [h.rule.id for h in hits] == ["flow-command-injection"]
    assert hits[0].line == 7


def test_full_text_rejected_when_lines_disagree():
    from sam_reviewer.diff import attach_full_text, parse_git_diff

    diff = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,0 +1,1 @@\n+print(1)\n"
    fp = parse_git_diff(diff)[0]
    assert not attach_full_text(fp, "print(2)\n")
    assert fp.full_text is None
