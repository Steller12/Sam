"""A fast, offline check for credentials added in a diff.

This runs before any model call, costs nothing, and catches the most common
leaked-key shapes. It only looks at added lines. It is a safety net, not a
replacement for a dedicated scanner such as gitleaks.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .diff import FilePatch

PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "AWS secret access key",
        re.compile(r"(?i)aws_?secret_?access_?key[\"'\s]*[:=]\s*[\"']?[A-Za-z0-9/+=]{40}\b"),
    ),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b")),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    (
        "Database URL with password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mssql|mongodb(?:\+srv)?|rediss?|amqps?)://"
            r"(?P<user>[^\s:/@]+):(?P<password>[^\s@/]{3,})@(?P<host>[\w.\-]*)"
        ),
    ),
]

# Obvious placeholders are not reported.
PLACEHOLDER_RE = re.compile(r"(?i)(example|placeholder|dummy|changeme|redacted|your[_-]?|xxxx|<[^>]+>|\$\{|\{\{)")

# Well-known default or test passwords in connection URLs, such as RabbitMQ's
# guest:guest or a local postgres:postgres. Reporting these is noise.
DEFAULT_PASSWORDS = {
    "guest", "password", "passwd", "pass", "secret", "test", "testing", "postgres",
    "root", "admin", "user", "mysql", "redis", "airflow", "pwd", "123456", "fake",
}


# Values written by hand for docs and tests: alphabet or digit runs, one repeated character.
FAKE_VALUE_RE = re.compile(r"(?i)canary|do[_-]?not[_-]?(?:use|expose|commit|share)|not[_-]?a[_-]?real|abcdefgh|bcdefghi|12345678|23456789|(.)\1{7,}|a1b2c3d4|1a2b3c4d")
# Shopping and signed links carry an AWS key ID in the query by design; the ID alone is public.
PUBLIC_KEY_ID_RE = re.compile(r"(?i)(?:SubscriptionId|AWSAccessKeyId|X-Amz-Credential)=$")

# Database URLs in tests and docs are almost always local or fake. Templates
# such as {password}, %s or *** are filled in at runtime.
DOC_SUFFIXES = (".md", ".rst", ".txt", ".adoc", ".markdown", ".ipynb", ".po", ".pot")
TEMPLATE_PASSWORD_RE = re.compile(r"[{}*$%]|^:")
# Words that only show up in made-up values.
FAKE_WORD_RE = re.compile(r"(?i)test|fake|mock|dummy|sample|demo|secretpass|mypass")
# CI setups start a throwaway database with a password made up for the run.
CI_PATH_RE = re.compile(r"(?i)(?:^|/)\.?ci/|(?:^|/)\.github/|\.gitlab-ci|[._-]ci\.(?:ya?ml|env)$|(?:^|/)\.circleci/|(?:^|/)\.woodpecker/|(?:^|/)\.drone\.ya?ml$")
# Sample settings meant to be copied and filled in, and the test settings next to them.
SAMPLE_FILE_RE = re.compile(r"(?i)[._-](?:example|sample|dist|template|tmpl)(?:\.\w+)?$|(?:^|/)\.env\.(?:test|testing|ci|dev|development|local\.example)$")
# Local stacks: a compose file whose database host is another service in the same file.
COMPOSE_RE = re.compile(r"(?i)(?:^|/)(?:docker-)?compose[\w.-]*\.ya?ml$")
# Passwords that name themselves: STRONG_DB_PASSWORD, replace-me-with-..., app_password.
NAMED_PASSWORD_RE = re.compile(r"^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|(?i:replace[_-]?me|change[_-]?me|^\w*[_-](?:password|passwd|pass|pw)$)")
LOCAL_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}
# A private key in a source file is only a leak when the key body is there too.
# A line with just the header is a constant, a parser, a placeholder or a stub.
KEY_FILE_SUFFIXES = (".pem", ".key", ".p8", ".ppk", ".asc", ".env")
KEY_BODY_RE = re.compile(r"PRIVATE KEY-----(?:\\[rn]|\s)*[A-Za-z0-9+/=]{40,}")
KEY_BODY_LINE_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")


def _is_default_credential(match: re.Match[str]) -> bool:
    groups = match.groupdict()
    password = (groups.get("password") or "").lower()
    if not password:
        return False
    user = (groups.get("user") or "").lower()
    return password in DEFAULT_PASSWORDS or password == user


@dataclass
class SecretFinding:
    path: str
    line: int
    kind: str
    masked: str


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def scan_patch(fp: FilePatch) -> list[SecretFinding]:
    from .security.rules import is_test_path

    findings: list[SecretFinding] = []
    sample = is_test_path(fp.path) or fp.path.lower().endswith(DOC_SUFFIXES)
    added = list(fp.added_text())
    for i, (line_no, text) in enumerate(added):
        following = added[i + 1][1] if i + 1 < len(added) and added[i + 1][0] == line_no + 1 else ""
        for kind, pattern in PATTERNS:
            m = pattern.search(text)
            if not m:
                continue
            if PLACEHOLDER_RE.search(m.group(0)) or _is_default_credential(m) or FAKE_VALUE_RE.search(m.group(0)):
                continue
            if kind == "AWS access key ID" and PUBLIC_KEY_ID_RE.search(text[max(0, m.start() - 20) : m.start()]):
                continue
            if sample and (FAKE_WORD_RE.search(m.group(0)) or sum(c.isdigit() for c in m.group(0)) < 2):
                continue
            if kind == "Database URL with password":
                password = m.group("password")
                if sample or CI_PATH_RE.search(fp.path) or TEMPLATE_PASSWORD_RE.search(password) or FAKE_WORD_RE.search(password):
                    continue
                if SAMPLE_FILE_RE.search(fp.path) or NAMED_PASSWORD_RE.search(password):
                    continue
                host = m.group("host").lower()
                if host in LOCAL_HOSTS or (COMPOSE_RE.search(fp.path) and "." not in host):
                    continue
            if kind == "Private key":
                if sample or "placeholder" in text.lower() or FAKE_WORD_RE.search(text[: m.start()]):
                    continue  # a test fixture named as one (TEST_FAKE_RSA_KEY = "-----BEGIN ...")
                has_body = KEY_BODY_RE.search(text) or KEY_BODY_LINE_RE.fullmatch(following.strip().strip("\"'`,"))
                if not has_body and not fp.path.lower().endswith(KEY_FILE_SUFFIXES):
                    continue
            findings.append(SecretFinding(fp.path, line_no, kind, mask(m.group(0))))
            break
    return findings


def scan(files: list[FilePatch]) -> list[SecretFinding]:
    out: list[SecretFinding] = []
    for fp in files:
        out.extend(scan_patch(fp))
    return out
