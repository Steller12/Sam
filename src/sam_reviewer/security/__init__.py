"""Offline security checks that run before (and without) the model.

`rules` holds pattern rules for risky code, CI workflows, containers and
infrastructure files. `flow` follows request data across lines within a
file (light taint tracking) and also quiets pattern hits whose inputs it
knows are safe. `deps` checks new dependencies: known vulnerabilities
(GitHub's advisory database), look-alike package names, install scripts and
untrusted sources. Both only look at lines a change adds.
"""

from .deps import DEP_RULES
from .flow import FLOW_RULES
from .rules import RULES, Hit, Rule, scan_files, scan_patch
from .scan import SecurityScan, run_security_scan

__all__ = ["DEP_RULES", "FLOW_RULES", "RULES", "Hit", "Rule", "SecurityScan", "run_security_scan", "scan_files", "scan_patch"]
