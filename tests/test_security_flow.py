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


def _kinds(path, src):
    from sam_reviewer.security.flow import analyze

    return [h.kind for h in analyze(path, list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear")]


def test_response_body_needs_text():
    src = (
        "from flask import request, Response\n"
        "def view():\n"
        "    data = request.args.get('q')\n"
        "    obj = build(data)\n"
        "    if a:\n"
        "        return Response(status=obj.status)\n"
        "    return Response('<p>' + data)\n"
    )
    assert _kinds("app.py", src) == ["xss"]
    js = "app.get('/', (req, res) => {\n  const r = make(req.body);\n  res.send(r);\n  res.send(`hi ${req.query.n}`);\n});\n"
    assert _kinds("a.js", js) == ["xss"]


def test_allow_list_guard_inside_block_only():
    src = (
        "def view(request):\n"
        "    nxt = request.GET.get('next')\n"
        "    if url_has_allowed_host_and_scheme(nxt, request.get_host()):\n"
        "        return redirect(nxt)\n"
        "    return redirect(nxt)\n"
    )
    hits = [h for h in __import__('sam_reviewer.security.flow', fromlist=['analyze']).analyze("v.py", list(enumerate(src.splitlines(), 1))) if h.kind == "redirect"]
    assert [h.line for h in hits] == [5]


def test_failed_check_replaces_value():
    src = (
        "def view(request):\n"
        "    url = request.POST['return_url']\n"
        "    if not url_has_allowed_host_and_scheme(url, request.get_host()):\n"
        "        url = settings.LOGIN_REDIRECT_URL\n"
        "    return redirect(url)\n"
    )
    assert _kinds("v.py", src) == []


def test_named_routes_and_same_page_urls():
    rb = "def create\n  redirect_to new_session_path(params.permit(:invite))\n  redirect_to params[:back]\nend\n"
    assert _kinds("c.rb", rb) == ["redirect"]
    js = (
        "function go(label) {\n"
        "  const url = new URL(window.location.href);\n"
        "  url.searchParams.set('labels', label);\n"
        "  window.location.assign(url);\n"
        "  const next = url.searchParams.get('next');\n"
        "  window.location.assign(next);\n"
        "}\n"
    )
    assert _kinds("a.js", js) == ["redirect"]


def test_server_replies_are_not_request_data():
    js = (
        "async function load() {\n"
        "  const params = new URLSearchParams(window.location.search);\n"
        "  const resp = await GET(`/list?${params}`);\n"
        "  const html = await resp.text();\n"
        "  box.innerHTML = html;\n"
        "  box.innerHTML = params.get('x');\n"
        "}\n"
    )
    assert _kinds("a.js", js) == ["xss"]


def test_ruby_send_checks_method_name_only():
    rb = "def update\n  account.send(update_method, params)\n  account.send(params[:m])\nend\n"
    assert _kinds("s.rb", rb) == ["code"]


def test_round6_false_alarms():
    from sam_reviewer.security.flow import analyze

    def kinds(path, src):
        return [h.kind for h in analyze(path, list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]

    # a failed allow-list check replaces the value in the else branch
    src = (
        "def go(request):\n"
        "    url = request.GET.get('next')\n"
        "    if url and safe_for_redirect(url):\n"
        "        log(url)\n"
        "    else:\n"
        "        url = reverse('home')\n"
        "    return HttpResponseRedirect(url)\n"
    )
    assert kinds("v.py", src) == []
    # without the else, the redirect is still reported
    assert kinds("v.py", src.replace("    else:\n        url = reverse('home')\n", "")) == ["redirect"]
    # typed ids and enums, basenames and file objects
    fa = (
        "@router.get('/{rid}/{name}')\n"
        "def img(rid: UUID4, name: ImageType, up: UploadFile):\n"
        "    p = Path(up.filename).name\n"
        "    shutil.copyfileobj(up.file, buf)\n"
        "    return FileResponse(base / str(rid) / name.value)\n"
    )
    assert kinds("r.py", fa) == []
    # a stored record looked up by name is not the request value
    go = (
        "func keys(w http.ResponseWriter, r *http.Request) {\n"
        "\tname := r.URL.Query().Get(\"u\")\n"
        "\tuser, _ := db.Users().GetByUsername(ctx, name)\n"
        "\tw.Write(user.Keys)\n"
        "}\n"
    )
    assert kinds("a.go", go) == []
    # ruby: fixed tables, record lookups, route options, path-only parses
    rb = (
        "def a\n"
        "  act = ACTIONS.fetch(params[:a])\n"
        "  Credit.public_send(act, 1)\n"
        "end\n"
        "def b\n"
        "  lock = Lock.find(params[:id])\n"
        "  redirect_to \"#{lock.path}/manage\"\n"
        "end\n"
        "def c\n"
        "  redirect_to(args.merge({ i: params[:i] }))\n"
        "  redirect_to(Addressable::URI.parse(params[:d]).path)\n"
        "end\n"
        "def d\n"
        "  redirect_to params[:d]\n"
        "end\n"
    )
    assert kinds("c.rb", rb) == ["redirect"]


def test_go_body_counts_unless_served_as_plain_text():
    from sam_reviewer.security.flow import analyze

    src = (
        "func read(w http.ResponseWriter, r *http.Request) {\n"
        "\thash := mux.Vars(r)[\"hash\"]\n"
        "\tcontent, _ := os.ReadFile(path.Join(dir, hash))\n"
        "\tw.Write([]byte(content))\n"
        "}\n"
    )
    kinds = [h.kind for h in analyze("s.go", list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]
    assert "xss" in kinds
    plain = src.replace("\tw.Write(", "\tw.Header().Set(\"Content-Type\", \"text/plain\")\n\tw.Write(")
    kinds = [h.kind for h in analyze("s.go", list(enumerate(plain.splitlines(), 1))) if not h.kind.startswith("clear:")]
    assert "xss" not in kinds


def test_round8_checked_and_built_redirects():
    from sam_reviewer.security.flow import analyze

    def kinds(path, src):
        return [h.kind for h in analyze(path, list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]

    # the same request expression is checked by the if before it is used
    py = (
        "def cancel(self):\n"
        "    if 'next' in self.request.GET and url_has_allowed_host_and_scheme(self.request.GET.get('next'), allowed_hosts=None):\n"
        "        return redirect(self.request.GET.get('next'))\n"
        "    return redirect(self.request.GET.get('back'))\n"
    )
    assert kinds("v.py", py) == ["redirect"]  # only the unchecked one
    # `x if valid(x) else DEFAULT`
    loc = (
        "def get(self, request):\n"
        "    url = request.GET.get('next', '/')\n"
        "    url = url if url_has_allowed_host_and_scheme(url, allowed_hosts=[request.get_host()]) else '/'\n"
        "    return HttpResponseRedirect(url)\n"
    )
    assert kinds("v.py", loc) == []
    # a value picked from a fixed table, then the app's own URL builders
    imp = (
        "def post(self, request):\n"
        "    if self.request.POST.get('charset') in ENCODINGS:\n"
        "        charset = self.request.POST.get('charset')\n"
        "    else:\n"
        "        charset = 'auto'\n"
        "    return redirect(self.get_process_url(request, charset))\n"
    )
    assert kinds("v.py", imp) == []
    assert kinds("v.py", "def f(request):\n    return redirect(get_login_url(next=request.url, external=False))\n") == []
    assert kinds("v.py", "def f(request):\n    return redirect(eventreverse(request.event, 'x', kwargs={'p': request.GET['p']}))\n") == []
    # the code's own naming: unsafe_next -> next, safe_ helpers
    red = (
        "def login(request):\n"
        "    unsafe_next_path = request.args.get('next')\n"
        "    next_path = get_next_path(unsafe_next_path)\n"
        "    return redirect(next_path)\n"
    )
    assert kinds("v.py", red) == []
    assert kinds("v.py", red.replace("get_next_path(unsafe_next_path)", "unsafe_next_path.strip()")) == ["redirect"]
    rb = "def cb\n  safe_linear_redirect_uri = params[:redirect_uri]\n  redirect_to(safe_linear_redirect_uri)\nend\n"
    assert kinds("c.rb", rb) == []
    # signed or verified values
    sig = "def r(request):\n    url = signing.Signer(salt='r').unsign(request.GET.get('url', ''))\n    return redirect(url)\n"
    assert kinds("v.py", sig) == []
    assert kinds("v.py", sig.replace("signing.Signer(salt='r').unsign(", "str(")) == ["redirect"]
    # a boolean, and a pick from a constant table inside the sink
    js = "app.get('/a', (req, res) => {\n  const p = !!req.query['prompt'];\n  res.redirect(p ? '/a' : '/b');\n});\n"
    assert kinds("a.js", js) == []
    rb2 = "def index\n  scope = Conv.public_send(SOURCE_SCOPES[params[:source]])\n  redirect_to scope.first.url\nend\n"
    assert "redirect" not in kinds("c.rb", rb2)
    # Go clean.* helpers
    go = (
        "func h(c *gin.Context) {\n"
        "\tuid := clean.UID(c.Param(\"uid\"))\n"
        "\tos.Open(filepath.Join(base, uid))\n"
        "}\n"
    )
    assert kinds("h.go", go) == []
    assert kinds("h.go", go.replace("clean.UID(c.Param(\"uid\"))", "c.Param(\"uid\")")) == ["path"]


def test_angular_bypass_is_not_a_sanitizer_and_built_urls_clear_the_line_rule():
    ts = "this.x = this.sanitizer.bypassSecurityTrustHtml(`<b>${user.email}</b>`)\n"
    assert "xss-dom-sink" in {r for r, _ in _found("a.component.ts", ts)}
    py = (
        "@bp.route('/login')\n"
        "def login():\n"
        "    return redirect(url_for('.authorize', next=request.args.get('next', None)))\n"
    )
    assert not [r for r, _ in _found("auth.py", py) if "redirect" in r]


def test_round9_unseen_project_false_alarms():
    from sam_reviewer.security.flow import analyze

    def kinds(path, src):
        return [h.kind for h in analyze(path, list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]

    # membership in a list the code built, and werkzeug's safe_join
    py = (
        "@bp.route('/p/<plugin>')\n"
        "def plugin(plugin):\n"
        "    names = [n for n in os.listdir(base)]\n"
        "    if plugin in names:\n"
        "        return open(os.path.join(base, plugin, 'config.html')).read()\n"
        "    abort(404)\n"
    )
    assert kinds("a.py", py) == []
    assert kinds("a.py", py.replace("    if plugin in names:\n", "    if plugin:\n")) == ["path"]
    sj = "@bp.route('/t/<path:path>')\ndef t(path):\n    p = safe_join(root, 'static', path)\n    return send_file(p)\n"
    assert kinds("a.py", sj) == []
    # the response is marked as plain text right after it is built
    txt = (
        "@bp.route('/h')\n"
        "def h():\n"
        "    resp = request.headers.get('X-Name')\n"
        "    r = make_response(resp)\n"
        "    r.mimetype = 'text/plain'\n"
        "    return r\n"
    )
    assert "xss" not in kinds("a.py", txt)
    # a host check, a URL builder named *Url, the page's own address without its hash
    rb = (
        "def login\n"
        "  ru = URI.parse(params[:referer])\n"
        "  if ru.host == Rails.application.domain\n"
        "    return redirect_to ru.to_s\n"
        "  end\n"
        "end\n"
    )
    assert kinds("c.rb", rb) == []
    assert kinds("c.rb", rb.replace("ru.host == Rails.application.domain", "ru")) == ["redirect"]
    js = "function go() {\n  window.location.replace(loginRedirectUrl(location.pathname, location.search));\n}\n"
    assert kinds("a.tsx", js) == []
    js2 = "function go() {\n  window.location.replace(window.location.href.split('#')[0] + '#preview');\n}\n"
    assert kinds("a.js", js2) == []
    # a fixed prefix before the request's own path stays on the site
    py2 = "def f():\n    return redirect(application_root + request.script_root + request.full_path)\n"
    assert kinds("a.py", py2) == []
    # Java: numbers cannot carry a payload; a logger's command() is not a process; parsing a URI is not a request
    java = (
        "public Response send(Command entity, @QueryParam(\"groupId\") long groupId) {\n"
        "    actionLogger.command(request, groupId, entity.getType());\n"
        "    URI target = URI.create(redirectUri);\n"
        "}\n"
    )
    assert kinds("R.java", java) == []
    assert kinds("R.java", "void f(@QueryParam(\"c\") String c) {\n    new ProcessBuilder(c).start();\n}\n") == ["cmd"]


def test_round10_unseen_project_false_alarms():
    from sam_reviewer.security.flow import analyze

    def kinds(path, src):
        return [h.kind for h in analyze(path, list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]

    go = 'import "github.com/jmoiron/sqlx"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tf, err := fs.Get(r.URL.Path + ".gz")\n}\n'
    assert kinds("a.go", go) == []
    go2 = 'import "github.com/jmoiron/sqlx"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tdb.Get(&u, "SELECT * FROM u WHERE n = \'" + r.URL.Query().Get("n") + "\'")\n}\n'
    assert kinds("a.go", go2) == ["sql"]
    php = "<?php\nmove_uploaded_file($_FILES['f']['tmp_name'], $dir . '/x.csv');\necho '<input value=\"' . (int) $_GET['id'] . '\">';\n"
    assert kinds("a.php", php) == []
    assert kinds("a.php", "<?php\necho '<input value=\"' . $_GET['id'] . '\">';\n") == ["xss"]
    blade = "@include('comments::general', ['formUrl' => BASE_URL . '/c/' . e(request()->query('id'))])\n"
    assert kinds("show.blade.php", blade) == []
    ts = (
        "function link() {\n"
        "  const returnUrl = `${window.location.pathname}${window.location.search}${window.location.hash}`;\n"
        "  window.location.href = returnUrl;\n"
        "}\n"
    )
    assert kinds("a.ts", ts) == []


def test_a_bad_substring_check_with_return_still_counts_as_a_guard():
    from sam_reviewer.security.flow import analyze

    src = (
        "def view(request):\n"
        "    bar = request.args.get('f')\n"
        "    if '../' in bar:\n"
        "        return 'no'\n"
        "    fd = open(f'{BASE}/{bar}', 'rb')\n"
    )
    hits = [h.kind for h in analyze("v.py", list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]
    assert hits == []


def test_spring_location_header_from_a_param_is_an_open_redirect():
    from sam_reviewer.security.flow import analyze

    src = (
        "@RestController\n"
        "public class R {\n"
        "  @GetMapping(\"/go\")\n"
        "  public ResponseEntity<Void> go(@RequestParam String url) {\n"
        "    return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(url)).build();\n"
        "  }\n"
        "}\n"
    )
    hits = [h.kind for h in analyze("R.java", list(enumerate(src.splitlines(), 1))) if not h.kind.startswith("clear:")]
    assert hits == ["redirect"]
