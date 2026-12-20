"""Checks for dependencies a change adds.

Attackers increasingly go after the supply chain rather than the code:
look-alike package names (typosquatting), install scripts that run on every
`npm install`, dependencies pulled from a git URL or an extra package index
(dependency confusion), and old versions with published exploits.

This module reads the added lines of common manifests, then:

* flags names one typo away from a popular package,
* flags install scripts, git/URL sources and insecure package indexes,
* optionally asks GitHub's advisory database which exact versions have known
  vulnerabilities (only package names and versions are sent).
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from typing import Callable

import httpx

from ..diff import FilePatch
from ..filters import glob_match
from .rules import Hit, Rule

log = logging.getLogger(__name__)

_NEVER = re.compile(r"(?!)")


def _rule(id: str, title: str, severity: str, confidence: str, cwe: str, risk: str, fix: str) -> Rule:
    return Rule(id, title, severity, confidence, cwe, "A03:2025 Software Supply Chain Failures", (), _NEVER, risk, fix)


KNOWN_VULN = _rule(
    "dep-known-vulnerability", "Dependency version with a known vulnerability", "major", "high", "CWE-1395",
    "This exact version has a published advisory, so exploit details are public and scanners look for it.",
    "Upgrade to the first fixed version (or later) shown in the advisory.",
)
TYPOSQUAT = _rule(
    "dep-typosquat", "Package name looks like a typo of a popular package", "major", "medium", "CWE-1357",
    "Attackers publish packages one letter away from popular ones (`reqeusts`, `crossenv`) with code that steals credentials on install.",
    "Check that this is the package you meant; if not, fix the name before anyone installs it.",
)
INSTALL_SCRIPT = _rule(
    "dep-install-script", "Install-time script added", "minor", "medium", "CWE-506",
    "`preinstall`/`install`/`postinstall` scripts run automatically on `npm install`, in CI and on every machine that installs the package. Self-spreading npm worms used exactly this hook to steal tokens.",
    "Prefer an explicit build step (`npm run build`). If the hook is needed, keep it minimal and avoid downloading or running remote code.",
)
UNTRUSTED_SOURCE = _rule(
    "dep-untrusted-source", "Dependency installed from a git URL or file outside the registry", "minor", "medium", "CWE-829",
    "Git and URL dependencies skip the registry's checks, and a branch or tag can change under you; whoever controls the repository controls your build.",
    "Use a published version, or pin the git dependency to a full commit SHA.",
)
INSECURE_INDEX = _rule(
    "dep-insecure-index", "Extra or insecure package index", "major", "high", "CWE-427",
    "With `--extra-index-url`, pip takes whichever index has the higher version, so an attacker who publishes your internal package name on PyPI wins (dependency confusion). Plain-HTTP indexes can be tampered with in transit.",
    "Use a single index that proxies the public one (`--index-url`) over HTTPS, and reserve your internal names publicly.",
)
DEP_RULES = [KNOWN_VULN, TYPOSQUAT, INSTALL_SCRIPT, UNTRUSTED_SOURCE, INSECURE_INDEX]

# Popular packages people mean to install. A new name one edit away from one of
# these, that isn't itself on the list, is worth a second look.
POPULAR = {
    "pip": """requests urllib3 numpy pandas boto3 botocore setuptools six python-dateutil pyyaml certifi idna
    charset-normalizer typing-extensions packaging s3transfer cryptography pip wheel jmespath attrs pydantic
    pyasn1 rsa protobuf jinja2 markupsafe click pytz cffi pycparser platformdirs filelock virtualenv
    importlib-metadata zipp tomli pluggy pytest colorama aiohttp yarl multidict frozenlist grpcio wrapt psutil
    sqlalchemy werkzeug flask django fastapi uvicorn starlette httpx httpcore anyio sniffio h11 scipy
    scikit-learn matplotlib pillow openpyxl lxml beautifulsoup4 soupsieve tqdm regex tensorflow torch
    transformers keras opencv-python requests-oauthlib oauthlib pyjwt docutils sphinx pygments rich tenacity
    decorator greenlet gunicorn celery redis psycopg2 psycopg2-binary pymysql mysqlclient pymongo paramiko
    bcrypt pynacl selenium playwright langchain openai anthropic tiktoken huggingface-hub datasets tokenizers
    safetensors networkx sympy black flake8 mypy ruff isort pylint coverage tox poetry toml tomlkit marshmallow
    alembic websockets websocket-client pyopenssl azure-core google-auth fsspec pyarrow polars dask numba
    xgboost lightgbm loguru python-dotenv jsonschema simplejson ujson orjson msgpack dill cloudpickle joblib
    termcolor tabulate pyparsing more-itertools chardet distro docker kubernetes ansible apache-airflow
    dbt-core streamlit gradio nltk spacy boto colorlog pycryptodome authlib pymssql psycopg psycopg-binary
    pymysql asyncpg aiomysql aiofiles aioredis pyjwt jwt python-jose passlib argon2-cffi itsdangerous
    httplib2 grpcio-tools mlflow wandb ray pyspark kafka-python confluent-kafka snowflake-connector-python
    great-expectations prefect dagster litellm llama-index chromadb pinecone qdrant-client weaviate-client
    sentence-transformers accelerate peft vllm""".split(),
    "npm": """react react-dom lodash express axios chalk commander debug moment request typescript webpack
    @babel/core eslint prettier jest mocha vue jquery underscore async bluebird uuid dotenv yargs minimist glob
    rimraf mkdirp fs-extra semver colors body-parser cors cookie-parser jsonwebtoken bcrypt bcryptjs mongoose
    mongodb mysql mysql2 pg sequelize redis ioredis socket.io ws next nuxt vite rollup esbuild tslib rxjs
    classnames prop-types styled-components tailwindcss postcss autoprefixer sass less nodemon ts-node dayjs
    date-fns node-fetch cross-env concurrently inquirer ora chokidar cheerio puppeteer playwright electron
    graphql redux react-redux react-router react-router-dom immer zod yup joi ajv qs path-to-regexp
    cross-spawn shelljs execa handlebars ejs pug marked three d3 aws-sdk firebase stripe nodemailer multer
    helmet morgan winston pino passport express-session validator sharp xml2js js-yaml yaml ini
    ua-parser-js node-ipc event-stream coffee-script angular babel-cli gulp grunt""".split(),
}

ECOSYSTEMS = {"pip": "pip", "npm": "npm", "go": "go", "cargo": "rust", "gem": "rubygems", "composer": "composer"}


@dataclass
class Dependency:
    ecosystem: str  # pip | npm | go | cargo | gem | composer
    name: str
    version: str  # exact version, or "" when only a range is given
    path: str
    line: int


def canonical(ecosystem: str, name: str) -> str:
    name = name.strip().lower()
    if ecosystem == "pip":
        return re.sub(r"[-_.]+", "-", name)
    return name


def _distance(a: str, b: str) -> int:
    """Damerau-Levenshtein distance (optimal string alignment), capped for speed."""
    if abs(len(a) - len(b)) > 2:
        return 3
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return prev[-1]


def looks_like_typo(ecosystem: str, name: str) -> str | None:
    """Return the popular package this name is probably a typo of, if any."""
    popular = POPULAR.get(ecosystem)
    if not popular:
        return None
    canon = canonical(ecosystem, name)
    known = {canonical(ecosystem, p) for p in popular}
    if canon in known or len(canon) < 4:
        return None
    squashed = re.sub(r"[-_.]", "", canon)
    stem = canon.rstrip("0123456789")
    for p in sorted(known):
        if stem == p.rstrip("0123456789"):
            continue  # httpx2 vs httpx, psycopg vs psycopg2: versioned forks, not typos
        if ecosystem == "npm" and squashed == re.sub(r"[-_.]", "", p):
            return p  # crossenv vs cross-env
        limit = 1 if len(p) < 8 else 2
        if abs(len(p) - len(canon)) <= limit and _distance(canon, p) <= limit:
            # Ignore legitimate families such as "pytest-mock", "react-dom-x".
            if canon.startswith(p + "-") or p.startswith(canon + "-"):
                continue
            return p
    return None


# ------------------------------------------------------------------ parsing
REQ_FILES = ("requirements*.txt", "requirements*.in", "constraints*.txt", "requirements/*.txt", "*requirements.txt")
_PEP508 = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(===?)\s*([A-Za-z0-9.!+*_-]+)|[<>~!]=?)?")
_QUOTED_PEP508 = re.compile(r"[\"']([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:(===?)\s*([A-Za-z0-9.!+_-]+))?[^\"']*[\"']")
_TOML_DEP = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*(?:\"([^\"]*)\"|\{(.*)\})")
_JSON_DEP = re.compile(r"^\s*\"(@?[^\"\s]+)\"\s*:\s*\"([^\"]*)\"")
_EXACT_SEMVER = re.compile(r"^=?v?(\d+\.\d+\.\d+(?:[-+][\w.-]+)?)$")
_GO_REQ = re.compile(r"^\s*(?:require\s+)?([a-zA-Z0-9.-]+\.[a-z]{2,}/[^\s]+)\s+(v\d+\.\d+\.\d+[^\s]*)")
_GEM = re.compile(r"^\s*gem\s+[\"']([^\"']+)[\"'](?:\s*,\s*[\"']([^\"']+)[\"'])?(.*)$")
_URL_SOURCE = re.compile(r"(?:git\+|git://|github:|gitlab:|bitbucket:|https?://\S+\.(?:tgz|tar\.gz|zip|whl)\b|^\s*-e\s|\bfile:)", re.IGNORECASE)
_SHA_PIN = re.compile(r"[#@=/][0-9a-f]{40}\b|commit\s*=\s*\"[0-9a-f]{40}\"|rev\s*=\s*\"[0-9a-f]{40}\"")
_JSON_BLOCK = re.compile(r"^\s*\"([\w-]+)\"\s*:\s*\{")
_TOML_SECTION = re.compile(r"^\s*\[([^\]]+)\]\s*$")
_TOML_LIST = re.compile(r"^\s*([\w.-]+)\s*=\s*\[")


def _enclosing_json_key(visible: list[str], idx: int) -> str | None:
    own = len(visible[idx]) - len(visible[idx].lstrip())
    for j in range(idx - 1, -1, -1):
        t = visible[j]
        if not t.strip():
            continue
        ind = len(t) - len(t.lstrip())
        m = _JSON_BLOCK.match(t)
        if m and ind < own:
            return m.group(1)
        if ind < own and t.strip().startswith("}"):
            return None
    return None


def _toml_context(visible: list[str], idx: int) -> str:
    """The [section] (and open `key = [` list) a TOML line sits in, as far as the hunk shows."""
    for j in range(idx - 1, -1, -1):
        t = visible[j]
        m = _TOML_SECTION.match(t)
        if m:
            return m.group(1)
        lm = _TOML_LIST.match(t)
        if lm and "]" not in t:
            return lm.group(1)
        if t.strip() == "]":
            return ""
    return ""


def _name_of(path: str) -> str:
    return path.rsplit("/", 1)[-1]


@dataclass
class _Line:
    path: str
    no: int
    text: str
    visible: list[str]
    idx: int


def _added(fp: FilePatch) -> list[_Line]:
    out: list[_Line] = []
    for h in fp.hunks:
        vis = [ln for ln in h.lines if ln.kind != "-"]
        texts = [ln.text for ln in vis]
        for i, ln in enumerate(vis):
            if ln.kind == "+" and ln.new_no:
                out.append(_Line(fp.path, ln.new_no, ln.text, texts, i))
    return out


def parse(fp: FilePatch) -> tuple[list[Dependency], list[Hit]]:
    """Dependencies added in this file, plus findings that need no lookup."""
    deps: list[Dependency] = []
    hits: list[Hit] = []
    name = _name_of(fp.path)
    if fp.binary or fp.patch_missing or fp.status == "removed":
        return deps, hits

    def source_hit(line: _Line, what: str) -> None:
        if not _SHA_PIN.search(line.text):
            hits.append(Hit(UNTRUSTED_SOURCE, fp.path, line.no, line.text.strip()[:200], note=f"{what} comes from outside the registry."))

    if any(glob_match(p, fp.path) or glob_match(p, name) for p in REQ_FILES):
        for ln in _added(fp):
            t = ln.text.split(" #", 1)[0].strip()
            if not t or t.startswith("#"):
                continue
            if re.match(r"--(?:extra-index-url|index-url|trusted-host|find-links)\b", t):
                if "--extra-index-url" in t or "http://" in t or "--trusted-host" in t:
                    hits.append(Hit(INSECURE_INDEX, fp.path, ln.no, t[:200]))
                continue
            if _URL_SOURCE.search(t):
                source_hit(ln, "This requirement")
                continue
            m = _PEP508.match(t)
            if m and not t.startswith("-"):
                version = m.group(3) if m.group(2) else ""
                deps.append(Dependency("pip", m.group(1), version if version and "*" not in version else "", fp.path, ln.no))
    elif name in ("pyproject.toml", "Pipfile"):
        for ln in _added(fp):
            ctx = _toml_context(ln.visible, ln.idx)
            in_deps = "depend" in ctx or ctx in ("packages", "dev-packages") or "requires" in ctx
            if not in_deps:
                continue
            m = _QUOTED_PEP508.search(ln.text)
            if m and not _TOML_DEP.match(ln.text):
                if _URL_SOURCE.search(ln.text):
                    source_hit(ln, "This requirement")
                    continue
                deps.append(Dependency("pip", m.group(1), m.group(3) if m.group(2) else "", fp.path, ln.no))
                continue
            tm = _TOML_DEP.match(ln.text)
            if tm and tm.group(1) not in ("python", "name", "version", "requires-python"):
                spec = tm.group(2) or ""
                table = tm.group(3) or ""
                if re.search(r"\b(?:git|url|path)\s*=", table):
                    source_hit(ln, f"`{tm.group(1)}`")
                    continue
                exact = re.match(r"^==?\s*(\d[\w.]*)$", spec.strip())
                deps.append(Dependency("pip", tm.group(1), exact.group(1) if exact else "", fp.path, ln.no))
    elif name in ("package.json", "composer.json"):
        eco = "npm" if name == "package.json" else "composer"
        dep_blocks = {"dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "require", "require-dev"}
        for ln in _added(fp):
            m = _JSON_DEP.match(ln.text)
            if not m:
                continue
            block = _enclosing_json_key(ln.visible, ln.idx)
            key, value = m.group(1), m.group(2)
            if block == "scripts" and eco == "npm" and key in ("preinstall", "install", "postinstall", "prepare", "prepublish"):
                hits.append(Hit(INSTALL_SCRIPT, fp.path, ln.no, ln.text.strip()[:200], note=f"`{key}` runs `{value[:80]}`."))
                continue
            if block not in dep_blocks:
                continue
            if re.match(r"^(?:git|github:|gitlab:|bitbucket:|https?:|file:|[\w-]+/[\w.-]+(?:#.*)?$)", value):
                source_hit(ln, f"`{key}`")
                continue
            if eco == "composer" and (key == "php" or key.startswith("ext-")):
                continue
            exact = _EXACT_SEMVER.match(value.strip())
            deps.append(Dependency(eco, key, exact.group(1) if exact else "", fp.path, ln.no))
    elif name == "go.mod":
        for ln in _added(fp):
            if ln.text.strip().startswith("replace "):
                if "=>" in ln.text and re.search(r"=>\s*\.{0,2}/", ln.text):
                    continue
                source_hit(ln, "This replace directive")
                continue
            m = _GO_REQ.match(ln.text)
            if m:
                deps.append(Dependency("go", m.group(1), m.group(2), fp.path, ln.no))
    elif name == "Cargo.toml":
        for ln in _added(fp):
            ctx = _toml_context(ln.visible, ln.idx)
            if "dependencies" not in ctx:
                continue
            tm = _TOML_DEP.match(ln.text)
            if not tm:
                continue
            table = tm.group(3) or ""
            if re.search(r"\bgit\s*=", table):
                source_hit(ln, f"`{tm.group(1)}`")
                continue
            spec = tm.group(2) or (re.search(r"version\s*=\s*\"([^\"]+)\"", table) or [None, ""])[1]
            exact = re.match(r"^=\s*(\d+\.\d+\.\d+)$", (spec or "").strip())
            deps.append(Dependency("cargo", tm.group(1), exact.group(1) if exact else "", fp.path, ln.no))
    elif name == "Gemfile":
        for ln in _added(fp):
            m = _GEM.match(ln.text)
            if not m:
                continue
            if re.search(r"\b(?:git|github|path):", m.group(3) or ""):
                source_hit(ln, f"`{m.group(1)}`")
                continue
            ver = (m.group(2) or "").strip()
            deps.append(Dependency("gem", m.group(1), ver if re.match(r"^\d[\w.]*$", ver) else "", fp.path, ln.no))
    elif name == ".npmrc" or name == "pip.conf" or name == ".yarnrc.yml":
        for ln in _added(fp):
            if re.search(r"(?:registry|index-url|npmRegistryServer)\s*[=:]\s*[\"']?http://", ln.text) or "extra-index-url" in ln.text:
                hits.append(Hit(INSECURE_INDEX, fp.path, ln.no, ln.text.strip()[:200]))

    for d in deps:
        popular = looks_like_typo(d.ecosystem, d.name)
        if popular:
            hits.append(Hit(TYPOSQUAT, d.path, d.line, d.name, note=f"`{d.name}` is one small edit away from the popular package `{popular}`."))
    return deps, hits


# ------------------------------------------------------------ advisories
Fetcher = Callable[[str, str, str], list[dict]]
_SEVERITY = {"critical": "critical", "high": "major", "medium": "major", "moderate": "major", "low": "minor"}


def github_advisories(token: str | None = None, *, http: httpx.Client | None = None, api: str = "https://api.github.com") -> Fetcher:
    """Return a function that lists GitHub advisories affecting `name@version`."""
    client = http or httpx.Client(timeout=15)
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    def fetch(ecosystem: str, name: str, version: str) -> list[dict]:
        r = client.get(
            f"{api}/advisories",
            params={"ecosystem": ecosystem, "affects": f"{name}@{version}", "per_page": 20, "type": "reviewed"},
            headers=headers,
        )
        r.raise_for_status()
        data = r.json()
        return data if isinstance(data, list) else []

    return fetch


def advisory_hits(deps: list[Dependency], fetch: Fetcher, limit: int = 30) -> tuple[list[Hit], list[str]]:
    """Look up exact versions. Returns findings and any lookup problems (never raises)."""
    hits: list[Hit] = []
    problems: list[str] = []
    seen: set[tuple[str, str, str]] = set()
    for d in [d for d in deps if d.version][:limit]:
        eco = ECOSYSTEMS.get(d.ecosystem)
        key = (d.ecosystem, canonical(d.ecosystem, d.name), d.version)
        if not eco or key in seen:
            continue
        seen.add(key)
        try:
            advisories = fetch(eco, d.name, d.version)
        except (httpx.HTTPError, ValueError) as exc:
            problems.append(f"Could not check {d.name} {d.version} for known vulnerabilities: {exc}")
            break  # one failure usually means all will fail (rate limit, no network)
        if not advisories:
            continue
        worst = "minor"
        lines = []
        for a in advisories[:5]:
            sev = _SEVERITY.get(str(a.get("severity", "")).lower(), "minor")
            if sev == "critical" or (sev == "major" and worst == "minor"):
                worst = sev
            fixed = ""
            for v in a.get("vulnerabilities") or []:
                pkg = (v.get("package") or {}).get("name", "")
                if canonical(d.ecosystem, pkg) == canonical(d.ecosystem, d.name) and v.get("first_patched_version"):
                    fv = v["first_patched_version"]
                    fixed = fv.get("identifier", "") if isinstance(fv, dict) else str(fv)
            ident = a.get("cve_id") or a.get("ghsa_id") or "advisory"
            summary = str(a.get("summary", "")).strip()[:140]
            lines.append(f"{ident} ({a.get('severity', 'unknown')}): {summary}" + (f" Fixed in {fixed}." if fixed else ""))
        more = f" (and {len(advisories) - 5} more)" if len(advisories) > 5 else ""
        note = f"`{d.name}` {d.version} is affected by " + "; ".join(lines) + more
        hits.append(Hit(KNOWN_VULN, d.path, d.line, f"{d.name}=={d.version}", note=note, extra_severity=worst))
    return hits, problems


def scan_dependencies(
    files: list[FilePatch], *, lookup: bool = True, fetch: Fetcher | None = None
) -> tuple[list[Hit], list[str]]:
    deps: list[Dependency] = []
    hits: list[Hit] = []
    for fp in files:
        d, h = parse(fp)
        deps.extend(d)
        hits.extend(h)
    problems: list[str] = []
    if lookup and any(d.version for d in deps):
        if fetch is None:
            fetch = github_advisories(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"))
        found, problems = advisory_hits(deps, fetch)
        hits.extend(found)
    return hits, problems
