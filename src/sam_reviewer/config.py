"""Configuration for Sam.

Sam reads an optional `.sam.yaml` file. In a pull request the file is read from the
*base* branch, so a pull request cannot change the rules it is reviewed under.
Every key is optional; anything left out falls back to the defaults below.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass, field
from typing import Any

import yaml

SEVERITIES = ("critical", "major", "minor", "nitpick")
CATEGORIES = (
    "bug",
    "security",
    "performance",
    "maintainability",
    "readability",
    "testing",
    "documentation",
    "style",
)
PROFILES = ("chill", "assertive")
PROVIDERS = ("anthropic", "bedrock", "openai_compatible")
EFFORTS = ("low", "medium", "high", "xhigh", "max")

# Files that are almost never worth an AI review. Users can re-include any of
# them with a positive pattern in `reviews.path_filters`.
DEFAULT_EXCLUDES = [
    "**/*.lock",
    "**/package-lock.json",
    "**/pnpm-lock.yaml",
    "**/yarn.lock",
    "**/poetry.lock",
    "**/Pipfile.lock",
    "**/uv.lock",
    "**/Cargo.lock",
    "**/go.sum",
    "**/composer.lock",
    "**/*.min.js",
    "**/*.min.css",
    "**/*.map",
    "**/node_modules/**",
    "**/vendor/**",
    "**/dist/**",
    "**/build/**",
    "**/__snapshots__/**",
    "**/*.snap",
    "**/*.pb.go",
    "**/*_pb2.py",
    "**/*_pb2_grpc.py",
    "**/*.generated.*",
    "**/*.png",
    "**/*.jpg",
    "**/*.jpeg",
    "**/*.gif",
    "**/*.ico",
    "**/*.svg",
    "**/*.pdf",
    "**/*.zip",
    "**/*.gz",
    "**/*.jar",
    "**/*.woff",
    "**/*.woff2",
    "**/*.ttf",
    "**/*.ipynb",
]

DEFAULT_GUIDELINE_FILES = [
    "CONTRIBUTING.md",
    "AGENTS.md",
    "CLAUDE.md",
    ".github/copilot-instructions.md",
    ".cursorrules",
    "docs/CODING_GUIDELINES.md",
]

DEFAULTS: dict[str, Any] = {
    "language": "en",
    "tone_instructions": "",
    "model": {
        "provider": "anthropic",
        "name": "claude-opus-5-5",
        "effort": "high",
        "max_output_tokens": 32000,
        "fallbacks": True,
        "aws_region": "",
        "base_url": "",
        "api_key_env": "",
    },
    "reviews": {
        "profile": "chill",
        "min_severity": "",
        "high_level_summary": True,
        "summary_in_description": False,
        "walkthrough": True,
        "changes_table": True,
        "sequence_diagrams": True,
        "estimate_effort": True,
        "poem": False,
        "request_changes_workflow": False,
        "max_comments": 30,
        "max_files": 150,
        "max_patch_lines": 2000,
        "batch_chars": 120000,
        "summary_chars": 200000,
        "verify_findings": True,
        "related_code": True,
        "secret_scan": True,
        "security_scan": True,
        "dependency_check": True,
        "advisory_lookup": True,
        "disabled_security_rules": [],
        "security_ignore_paths": [],
        "path_filters": [],
        "path_instructions": [],
        "auto_review": {
            "enabled": True,
            "drafts": False,
            "incremental": True,
            "base_branches": [],
            "ignore_title_keywords": ["WIP", "DO NOT REVIEW", "[skip review]"],
            "ignore_usernames": ["dependabot[bot]", "renovate[bot]"],
            "labels": [],
        },
    },
    "knowledge": {
        "guideline_files": list(DEFAULT_GUIDELINE_FILES),
        "max_guideline_chars": 20000,
    },
    "chat": {
        "enabled": True,
        "trigger": "@sam",
        "allow_non_members": False,
    },
    # Sam learns from the team's reactions and replies on its own (see learning.py).
    "learning": {
        "enabled": True,
        "days": 90,  # how far back feedback counts
        "min_wrong": 3,  # wrong marks before a check is turned off
        "refresh_hours": 12,  # learn again at most this often
        "keep_rules": [],  # checks that are never turned off
    },
}


class ConfigError(ValueError):
    """Raised when a configuration file is invalid."""


def _deep_merge(base: dict[str, Any], override: dict[str, Any], path: str = "") -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in override.items():
        where = f"{path}.{key}" if path else key
        if key not in base:
            raise ConfigError(f"Unknown config key: {where}")
        if value is None:
            # An empty key (for example a list with every item commented out) keeps the default.
            continue
        if isinstance(base[key], dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{where} must be a mapping")
            out[key] = _deep_merge(base[key], value, where)
        else:
            out[key] = value
    return out


@dataclass
class PathInstruction:
    path: str
    instructions: str


@dataclass
class Config:
    raw: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULTS))

    # Convenience accessors -------------------------------------------------
    @property
    def model(self) -> dict[str, Any]:
        return self.raw["model"]

    @property
    def reviews(self) -> dict[str, Any]:
        return self.raw["reviews"]

    @property
    def auto_review(self) -> dict[str, Any]:
        return self.raw["reviews"]["auto_review"]

    @property
    def chat(self) -> dict[str, Any]:
        return self.raw["chat"]

    @property
    def learning(self) -> dict[str, Any]:
        return self.raw["learning"]

    @property
    def knowledge(self) -> dict[str, Any]:
        return self.raw["knowledge"]

    @property
    def language(self) -> str:
        return self.raw["language"]

    @property
    def tone_instructions(self) -> str:
        return self.raw["tone_instructions"]

    @property
    def profile(self) -> str:
        return self.reviews["profile"]

    @property
    def min_severity(self) -> str:
        explicit = self.reviews.get("min_severity") or ""
        if explicit:
            return explicit
        return "nitpick" if self.profile == "assertive" else "minor"

    @property
    def path_instructions(self) -> list[PathInstruction]:
        return [PathInstruction(p["path"], p["instructions"]) for p in self.reviews["path_instructions"]]

    @property
    def trigger(self) -> str:
        return self.chat["trigger"]

    def to_yaml(self) -> str:
        return yaml.safe_dump(self.raw, sort_keys=False)


def _check_choice(value: Any, choices: tuple[str, ...], where: str) -> None:
    if value not in choices:
        raise ConfigError(f"{where} must be one of {', '.join(choices)} (got {value!r})")


def _check_type(value: Any, kind: type | tuple[type, ...], where: str) -> None:
    if isinstance(value, bool) and kind in (int, (int,)):
        raise ConfigError(f"{where} must be a number")
    if not isinstance(value, kind):
        name = kind.__name__ if isinstance(kind, type) else " or ".join(k.__name__ for k in kind)
        raise ConfigError(f"{where} must be a {name}")


def validate(raw: dict[str, Any]) -> None:
    _check_type(raw["language"], str, "language")
    _check_type(raw["tone_instructions"], str, "tone_instructions")
    if len(raw["tone_instructions"]) > 500:
        raise ConfigError("tone_instructions must be 500 characters or fewer")

    m = raw["model"]
    _check_choice(m["provider"], PROVIDERS, "model.provider")
    _check_type(m["name"], str, "model.name")
    _check_choice(m["effort"], EFFORTS, "model.effort")
    _check_type(m["max_output_tokens"], int, "model.max_output_tokens")
    _check_type(m["fallbacks"], bool, "model.fallbacks")
    if m["provider"] == "openai_compatible" and not m["base_url"]:
        raise ConfigError("model.base_url is required when model.provider is openai_compatible")

    r = raw["reviews"]
    _check_choice(r["profile"], PROFILES, "reviews.profile")
    if r["min_severity"]:
        _check_choice(r["min_severity"], SEVERITIES, "reviews.min_severity")
    for key in (
        "high_level_summary",
        "summary_in_description",
        "walkthrough",
        "changes_table",
        "sequence_diagrams",
        "estimate_effort",
        "poem",
        "request_changes_workflow",
        "verify_findings",
        "related_code",
        "secret_scan",
        "security_scan",
        "dependency_check",
        "advisory_lookup",
    ):
        _check_type(r[key], bool, f"reviews.{key}")
    for key in ("disabled_security_rules", "security_ignore_paths"):
        _check_type(r[key], list, f"reviews.{key}")
        for i, item in enumerate(r[key]):
            _check_type(item, str, f"reviews.{key}[{i}]")
    for key in ("max_comments", "max_files", "max_patch_lines", "batch_chars", "summary_chars"):
        _check_type(r[key], int, f"reviews.{key}")
        if r[key] <= 0:
            raise ConfigError(f"reviews.{key} must be greater than 0")

    _check_type(r["path_filters"], list, "reviews.path_filters")
    for i, pat in enumerate(r["path_filters"]):
        _check_type(pat, str, f"reviews.path_filters[{i}]")
    _check_type(r["path_instructions"], list, "reviews.path_instructions")
    for i, item in enumerate(r["path_instructions"]):
        where = f"reviews.path_instructions[{i}]"
        if not isinstance(item, dict) or set(item) != {"path", "instructions"}:
            raise ConfigError(f"{where} must have exactly the keys 'path' and 'instructions'")
        _check_type(item["path"], str, f"{where}.path")
        _check_type(item["instructions"], str, f"{where}.instructions")

    a = r["auto_review"]
    for key in ("enabled", "drafts", "incremental"):
        _check_type(a[key], bool, f"reviews.auto_review.{key}")
    for key in ("base_branches", "ignore_title_keywords", "ignore_usernames", "labels"):
        _check_type(a[key], list, f"reviews.auto_review.{key}")

    k = raw["knowledge"]
    _check_type(k["guideline_files"], list, "knowledge.guideline_files")
    _check_type(k["max_guideline_chars"], int, "knowledge.max_guideline_chars")

    c = raw["chat"]
    _check_type(c["enabled"], bool, "chat.enabled")
    _check_type(c["trigger"], str, "chat.trigger")
    if not c["trigger"].startswith("@") or len(c["trigger"]) < 2:
        raise ConfigError("chat.trigger must start with @, for example @sam")
    _check_type(c["allow_non_members"], bool, "chat.allow_non_members")

    lr = raw["learning"]
    _check_type(lr["enabled"], bool, "learning.enabled")
    for key in ("days", "min_wrong", "refresh_hours"):
        _check_type(lr[key], int, f"learning.{key}")
        if lr[key] <= 0:
            raise ConfigError(f"learning.{key} must be greater than 0")
    _check_type(lr["keep_rules"], list, "learning.keep_rules")
    for i, item in enumerate(lr["keep_rules"]):
        _check_type(item, str, f"learning.keep_rules[{i}]")


def load_config_text(text: str | None) -> Config:
    """Build a Config from YAML text (None or empty means all defaults)."""
    data: Any = {}
    if text and text.strip():
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:  # pragma: no cover - message varies by version
            raise ConfigError(f"Could not parse YAML: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("The config file must be a YAML mapping")
    merged = _deep_merge(DEFAULTS, data)
    validate(merged)
    return Config(merged)


def load_config_file(path: str) -> Config:
    with open(path, encoding="utf-8") as fh:
        return load_config_text(fh.read())


def severity_rank(severity: str) -> int:
    """0 is most severe."""
    try:
        return SEVERITIES.index(severity)
    except ValueError:
        return len(SEVERITIES)
