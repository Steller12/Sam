"""Glob matching for path filters and path instructions.

Patterns follow the familiar gitignore-like style:
  * `*` matches anything except `/`
  * `**` matches any number of directories (including none)
  * `?` matches one character except `/`
  * a leading `!` in `path_filters` means "exclude"
"""

from __future__ import annotations

import re
from functools import lru_cache

from .config import DEFAULT_EXCLUDES, Config


@lru_cache(maxsize=512)
def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    pat = pattern.strip()
    if pat.startswith("./"):
        pat = pat[2:]
    if pat.startswith("/"):
        pat = pat[1:]
    # A pattern without a slash (e.g. "*.py") matches at any depth.
    if "/" not in pat:
        pat = "**/" + pat
    if pat.endswith("/"):
        pat += "**"
    i = 0
    out = ["^"]
    while i < len(pat):
        ch = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pat.startswith("**", i):
            out.append(".*")
            i += 2
        elif ch == "*":
            out.append("[^/]*")
            i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        elif ch == "[":
            end = pat.find("]", i + 1)
            if end == -1:
                out.append(re.escape(ch))
                i += 1
            else:
                body = pat[i + 1 : end].replace("\\", "\\\\")
                if body.startswith("!"):
                    body = "^" + body[1:]
                out.append(f"[{body}]")
                i = end + 1
        elif ch == "{":
            end = pat.find("}", i + 1)
            if end == -1:
                out.append(re.escape(ch))
                i += 1
            else:
                options = pat[i + 1 : end].split(",")
                out.append("(?:" + "|".join(re.escape(o) for o in options) + ")")
                i = end + 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out))


def glob_match(pattern: str, path: str) -> bool:
    return bool(_glob_to_regex(pattern).match(path.lstrip("/")))


def is_path_included(path: str, config: Config) -> tuple[bool, str]:
    """Return (included, reason). The reason explains a skip."""
    user_filters: list[str] = config.reviews["path_filters"]
    includes = [p for p in user_filters if not p.startswith("!")]
    excludes = [p[1:] for p in user_filters if p.startswith("!")]

    for pat in excludes:
        if glob_match(pat, path):
            return False, f"excluded by path filter `!{pat}`"

    explicitly_included = any(glob_match(p, path) for p in includes)
    if includes and not explicitly_included:
        return False, "not matched by any include path filter"

    if not explicitly_included:
        for pat in DEFAULT_EXCLUDES:
            if glob_match(pat, path):
                return False, "generated, vendored, lock or binary file"
    return True, ""


def instructions_for(path: str, config: Config) -> list[str]:
    return [pi.instructions for pi in config.path_instructions if glob_match(pi.path, path)]
