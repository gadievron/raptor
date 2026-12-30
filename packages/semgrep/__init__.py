"""Semgrep integration — pattern-matching static analysis for many languages.

Public API:
    from core.security.log_sanitisation import escape_nonprintable
    from packages.semgrep import run_rule, run_rules, SemgrepFinding, SemgrepResult

    result = run_rule(target=Path("/src"), config="p/security-audit")
    for finding in result.findings:
        # finding.message carries scanned-repo content — render it inert
        # (terminal-control bytes become \\xHH escapes) before printing.
        print(f"{finding.file}:{finding.line}: {finding.rule_id} — "
              f"{escape_nonprintable(finding.message)}")

This package owns Semgrep invocation and result parsing only. Sandbox engagement,
HOME redirect, registry-pack proxy hosts, and parallel orchestration belong to
the caller (e.g. packages/static-analysis/scanner.py).
"""

from .runner import (
    SCOPE_EXCLUDE_BASELINE, build_cmd, is_available, run_rule, run_rules,
    scope_isolation_available, scope_limitation, version,
)
from .models import SemgrepFinding, SemgrepResult, convert_semgrep_json_to_sarif
from .runtime import SnapRuntimeError, resolve_snap_runtime
from .findings import to_findings
from .coverage import to_coverage_record
from .nosemgrep import annotate_sarif, extract_nosemgrep

__all__ = [
    "SCOPE_EXCLUDE_BASELINE",
    "SnapRuntimeError",
    "resolve_snap_runtime",
    "convert_semgrep_json_to_sarif",
    "SemgrepFinding",
    "SemgrepResult",
    "annotate_sarif",
    "build_cmd",
    "extract_nosemgrep",
    "is_available",
    "run_rule",
    "run_rules",
    "scope_isolation_available",
    "scope_limitation",
    "to_coverage_record",
    "to_findings",
    "version",
]
