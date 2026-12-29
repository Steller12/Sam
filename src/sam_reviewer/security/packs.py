"""Rule packs: security rules kept as YAML data instead of Python code.

Sam's built-in rules live in `rules.py`. Rule packs let new rules arrive as
data, so they can be added without touching code:

* `security/rule_packs/*.yaml` ship with Sam. `sam evolve` drafts rules here
  from new security advisories, and a person reviews and merges them.
* A team can keep its own pack in its repository (`.sam/rules.yaml` by
  default, see `knowledge.rules_file`), read from the base branch.

Every rule must carry sample lines that it matches (`bad`) and lines it must
leave alone (`good`). A rule that fails its own samples, or whose pattern
could take very long on some inputs, is rejected.

Format::

    rules:
      - id: py-pickle-loads-request
        title: Pickle data from a request
        severity: major            # critical | major | minor
        confidence: medium         # high: report as is; medium: a lead the model checks
        cwe: CWE-502
        files: [python]            # language names or globs like "src/**/*.py"
        pattern: 'pickle\\.loads\\(\\s*request\\.'
        unless: 'trusted_'         # optional: skip lines that also match this
        ignore_case: false         # optional
        risk: What an attacker can do.
        fix: How to fix it.
        bad:  [{file: a.py, line: "obj = pickle.loads(request.data)"}]
        good: [{file: a.py, line: "obj = json.loads(request.data)"}]
        origin: GHSA-xxxx-xxxx-xxxx  # optional: where the rule came from
"""

from __future__ import annotations

import logging
import re
import sys
from importlib import resources
from typing import Any

import yaml

from . import rules as _rules

log = logging.getLogger("sam")

GROUPS: dict[str, tuple[str, ...]] = {
    "python": _rules.PY,
    "javascript": _rules.JS,
    "typescript": _rules.JS,
    "java": _rules.JAVA,
    "go": _rules.GO,
    "ruby": _rules.RB,
    "php": _rules.PHP,
    "csharp": _rules.CS,
    "c": _rules.C,
    "shell": _rules.SH,
    "templates": _rules.TEMPLATES,
    "code": _rules.CODE,
    "workflows": _rules.WORKFLOWS,
    "docker": _rules.DOCKER,
    "kubernetes": _rules.K8S,
    "terraform": _rules.TF,
    "any": _rules.ANY,
}
SEVERITIES = ("critical", "major", "minor")
CONFIDENCES = ("high", "medium")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
MAX_PATTERN = 1500
MAX_TEXT = 600
REQUIRED = ("id", "title", "severity", "confidence", "cwe", "files", "pattern", "risk", "fix", "bad", "good")
OPTIONAL = ("owasp", "unless", "ignore_case", "exclude_files", "in_tests", "origin")
# A group that repeats and itself holds a repeat, like (a+)+ or (\w*\s?)*: the classic
# shape of a pattern that can take exponential time on a crafted line.
NESTED_REPEAT_RE = re.compile(r"\((?:[^()\\]|\\.)*[*+}](?:[^()\\]|\\.)*\)\s*[*+{]")


class PackError(ValueError):
    """A rule pack or one of its rules is invalid."""


def _text(rule: dict[str, Any], key: str, where: str, limit: int = MAX_TEXT) -> str:
    value = rule.get(key, "")
    if not isinstance(value, str) or not value.strip():
        raise PackError(f"{where}: '{key}' must be a non-empty string")
    if len(value) > limit:
        raise PackError(f"{where}: '{key}' is longer than {limit} characters")
    return value.strip()


def _compile(pattern: str, flags: int, where: str, key: str) -> re.Pattern[str]:
    if len(pattern) > MAX_PATTERN:
        raise PackError(f"{where}: '{key}' is longer than {MAX_PATTERN} characters")
    if NESTED_REPEAT_RE.search(pattern):
        raise PackError(f"{where}: '{key}' repeats a group that itself repeats, which can be very slow")
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise PackError(f"{where}: '{key}' is not a valid regular expression: {exc}") from exc


def _files(value: Any, where: str) -> tuple[str, ...]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list) or not value or not all(isinstance(v, str) and v for v in value):
        raise PackError(f"{where}: 'files' must be a list of language names or globs")
    out: list[str] = []
    for v in value:
        if v.lower() in GROUPS:
            out.extend(GROUPS[v.lower()])
        elif "*" in v or "." in v or "/" in v:
            out.append(v)
        else:
            raise PackError(f"{where}: unknown language '{v}' in 'files' (known: {', '.join(sorted(GROUPS))})")
    return tuple(dict.fromkeys(out))


def _samples(value: Any, where: str, key: str) -> tuple[tuple[str, str], ...]:
    if not isinstance(value, list) or not value:
        raise PackError(f"{where}: '{key}' needs at least one sample line")
    out: list[tuple[str, str]] = []
    for i, item in enumerate(value):
        if not isinstance(item, dict) or not isinstance(item.get("file"), str) or not isinstance(item.get("line"), str):
            raise PackError(f"{where}: {key}[{i}] must have a 'file' and a 'line'")
        out.append((item["file"], item["line"]))
    return tuple(out)


def rule_from_dict(data: Any, where: str = "rule") -> _rules.Rule:
    """Build and check one rule. Raises PackError when anything is wrong."""
    if not isinstance(data, dict):
        raise PackError(f"{where}: must be a mapping")
    unknown = set(data) - set(REQUIRED) - set(OPTIONAL)
    if unknown:
        raise PackError(f"{where}: unknown keys {', '.join(sorted(unknown))}")
    missing = [k for k in REQUIRED if k not in data]
    if missing:
        raise PackError(f"{where}: missing {', '.join(missing)}")
    rid = data["id"]
    if not isinstance(rid, str) or not ID_RE.match(rid):
        raise PackError(f"{where}: 'id' must be 3 to 64 lowercase letters, digits and dashes")
    where = f"rule {rid}"
    severity, confidence = data["severity"], data["confidence"]
    if severity not in SEVERITIES:
        raise PackError(f"{where}: 'severity' must be one of {', '.join(SEVERITIES)}")
    if confidence not in CONFIDENCES:
        raise PackError(f"{where}: 'confidence' must be one of {', '.join(CONFIDENCES)}")
    cwe = _text(data, "cwe", where, 40)
    if not re.fullmatch(r"CWE-\d{1,5}", cwe):
        raise PackError(f"{where}: 'cwe' must look like CWE-79")
    ignore_case = data.get("ignore_case", False)
    in_tests = data.get("in_tests", False)
    if not isinstance(ignore_case, bool) or not isinstance(in_tests, bool):
        raise PackError(f"{where}: 'ignore_case' and 'in_tests' must be true or false")
    flags = re.IGNORECASE if ignore_case else 0
    pattern = _compile(_text(data, "pattern", where, MAX_PATTERN), flags, where, "pattern")
    unless = _compile(data["unless"], flags, where, "unless") if data.get("unless") else None
    exclude = data.get("exclude_files", [])
    if not isinstance(exclude, list) or not all(isinstance(x, str) for x in exclude):
        raise PackError(f"{where}: 'exclude_files' must be a list of globs")
    origin = data.get("origin", "")
    if not isinstance(origin, str) or len(origin) > 200:
        raise PackError(f"{where}: 'origin' must be a short string")
    rule = _rules.Rule(
        rid,
        _text(data, "title", where, 120),
        severity,
        confidence,
        cwe,
        str(data.get("owasp") or ""),
        _files(data["files"], where),
        pattern,
        _text(data, "risk", where),
        _text(data, "fix", where),
        unless=unless,
        exclude_files=tuple(exclude),
        in_tests=in_tests,
        bad=_samples(data["bad"], where, "bad"),
        good=_samples(data["good"], where, "good"),
        origin=origin.strip(),
    )
    check_samples(rule)
    return rule


def check_samples(rule: _rules.Rule) -> None:
    for path, line in rule.bad:
        if not (rule.applies_to(path) and rule.matches(line)):
            raise PackError(f"rule {rule.id}: bad sample does not match: {path}: {line}")
    for path, line in rule.good:
        if rule.applies_to(path) and rule.matches(line):
            raise PackError(f"rule {rule.id}: good sample matches but should not: {path}: {line}")


def load_pack_text(text: str, taken: set[str] | None = None, source: str = "pack") -> list[_rules.Rule]:
    """Parse a rule pack. Raises PackError on the first problem."""
    try:
        data = yaml.safe_load(text) if text and text.strip() else {}
    except yaml.YAMLError as exc:
        raise PackError(f"{source}: could not parse YAML: {exc}") from exc
    data = data or {}
    if not isinstance(data, dict) or not isinstance(data.get("rules", []), list):
        raise PackError(f"{source}: must be a mapping with a 'rules' list")
    seen = set(taken or ())
    out: list[_rules.Rule] = []
    for i, item in enumerate(data.get("rules") or []):
        rule = rule_from_dict(item, f"{source} rules[{i}]")
        if rule.id in seen:
            raise PackError(f"{source}: rule id '{rule.id}' is already used")
        seen.add(rule.id)
        out.append(rule)
    return out


def load_pack_lenient(text: str, taken: set[str] | None = None, source: str = "pack") -> tuple[list[_rules.Rule], list[str]]:
    """Like load_pack_text, but keeps the good rules and reports the bad ones."""
    try:
        data = yaml.safe_load(text) if text and text.strip() else {}
    except yaml.YAMLError as exc:
        return [], [f"{source}: could not parse YAML: {exc}"]
    data = data or {}
    if not isinstance(data, dict) or not isinstance(data.get("rules", []), list):
        return [], [f"{source}: must be a mapping with a 'rules' list"]
    seen = set(taken or ())
    out: list[_rules.Rule] = []
    problems: list[str] = []
    for i, item in enumerate(data.get("rules") or []):
        try:
            rule = rule_from_dict(item, f"{source} rules[{i}]")
        except PackError as exc:
            problems.append(str(exc))
            continue
        if rule.id in seen:
            problems.append(f"{source}: rule id '{rule.id}' is already used, skipped")
            continue
        seen.add(rule.id)
        out.append(rule)
    return out, problems


def pack_files() -> list[tuple[str, str]]:
    """(name, text) of each YAML pack that ships with Sam, sorted by name."""
    out: list[tuple[str, str]] = []
    try:
        folder = resources.files("sam_reviewer.security").joinpath("rule_packs")
        for entry in sorted(folder.iterdir(), key=lambda e: e.name):
            if entry.name.endswith((".yaml", ".yml")):
                out.append((entry.name, entry.read_text(encoding="utf-8")))
    except (FileNotFoundError, ModuleNotFoundError, NotADirectoryError):
        pass
    return out


def bundled_rules(existing: list[_rules.Rule]) -> list[_rules.Rule]:
    """Rules from the packs that ship with Sam. A broken rule is skipped with a warning,
    so one bad rule never stops a review (the test suite fails on it instead)."""
    taken = {r.id for r in existing}
    out: list[_rules.Rule] = []
    for name, text in pack_files():
        rules, problems = load_pack_lenient(text, taken, name)
        for p in problems:
            print(f"sam: skipped a rule in {name}: {p}", file=sys.stderr)
        taken |= {r.id for r in rules}
        out.extend(rules)
    return out


def rule_to_dict(rule: _rules.Rule, files: list[str]) -> dict[str, Any]:
    """The YAML form of a rule (files given as written, not expanded)."""
    d: dict[str, Any] = {
        "id": rule.id,
        "title": rule.title,
        "severity": rule.severity,
        "confidence": rule.confidence,
        "cwe": rule.cwe,
        "files": files,
        "pattern": rule.pattern.pattern,
    }
    if rule.unless is not None:
        d["unless"] = rule.unless.pattern
    if rule.pattern.flags & re.IGNORECASE:
        d["ignore_case"] = True
    d["risk"] = rule.risk
    d["fix"] = rule.fix
    d["bad"] = [{"file": f, "line": line} for f, line in rule.bad]
    d["good"] = [{"file": f, "line": line} for f, line in rule.good]
    if rule.origin:
        d["origin"] = rule.origin
    return d
