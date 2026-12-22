"""Run all offline security checks on a set of changed files."""

from __future__ import annotations

from dataclasses import dataclass, field

from ..diff import FilePatch
from ..filters import glob_match
from .deps import Fetcher, scan_dependencies
from .flow import FLOW_RULES, merge, scan_patch_flow
from .rules import Hit, RuleSet, scan_patch


@dataclass
class SecurityScan:
    hits: list[Hit] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)

    def direct(self, have_model: bool) -> list[Hit]:
        """Hits to report as they are. Without a model, everything is reported."""
        return [h for h in self.hits if not have_model or h.rule.confidence == "high"]

    def leads(self, have_model: bool) -> list[Hit]:
        """Hits for the model to confirm or drop."""
        return [h for h in self.hits if have_model and h.rule.confidence != "high"]


def run_security_scan(
    files: list[FilePatch],
    *,
    code_rules: bool = True,
    dependencies: bool = True,
    advisory_lookup: bool = True,
    disabled_rules: list[str] | tuple[str, ...] = (),
    ignore_paths: list[str] | tuple[str, ...] = (),
    fetch: Fetcher | None = None,
) -> SecurityScan:
    result = SecurityScan()
    skip = set(disabled_rules)
    files = [f for f in files if not any(glob_match(p, f.path) for p in ignore_paths)]
    if code_rules:
        rules = RuleSet.from_disabled(list(skip)).rules
        flow_on = {r.id for r in FLOW_RULES.values()} - skip
        flow_on |= {"flow-clear-" + k for k, r in FLOW_RULES.items() if r.id not in skip}
        for fp in files:
            line_hits = scan_patch(fp, rules)
            flow_hits = [h for h in scan_patch_flow(fp, fp.full_text) if h.rule.id in flow_on]
            result.hits.extend(merge(line_hits, flow_hits))
    if dependencies:
        hits, problems = scan_dependencies(files, lookup=advisory_lookup, fetch=fetch)
        result.hits.extend(h for h in hits if h.rule.id not in skip)
        result.problems.extend(problems)
    result.hits.sort(key=lambda h: (h.path, h.line, h.rule.id))
    return result
