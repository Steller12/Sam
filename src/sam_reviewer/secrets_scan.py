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
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    (
        "Database URL with password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mssql|mongodb(?:\+srv)?|rediss?|amqps?)://"
            r"(?P<user>[^\s:/@]+):(?P<password>[^\s@/]{3,})@"
        ),
    ),
]

# Obvious placeholders are not reported.
PLACEHOLDER_RE = re.compile(r"(?i)(example|placeholder|dummy|changeme|your[_-]?|xxxx|<[^>]+>|\$\{|\{\{)")

# Well-known default or test passwords in connection URLs, such as RabbitMQ's
# guest:guest or a local postgres:postgres. Reporting these is noise.
DEFAULT_PASSWORDS = {
    "guest", "password", "passwd", "pass", "secret", "test", "testing", "postgres",
    "root", "admin", "user", "mysql", "redis", "airflow", "pwd", "123456", "fake",
}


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
    findings: list[SecretFinding] = []
    for line_no, text in fp.added_text():
        for kind, pattern in PATTERNS:
            m = pattern.search(text)
            if not m:
                continue
            if PLACEHOLDER_RE.search(m.group(0)) or _is_default_credential(m):
                continue
            findings.append(SecretFinding(fp.path, line_no, kind, mask(m.group(0))))
            break
    return findings


def scan(files: list[FilePatch]) -> list[SecretFinding]:
    out: list[SecretFinding] = []
    for fp in files:
        out.extend(scan_patch(fp))
    return out
