"""Audit-status vocabulary: consumer-set drift pins + literal census.

``core.schema_constants.AuditStatus`` is the single source of truth
for the audit status vocabulary. Part 1 pins the migrated consumer
sets: each must stay a subset of ``AUDIT_STATUSES`` and keep its exact
pre-migration membership. Part 2 is a census regression: an AST scan
of ``core/audit/*.py`` for ad-hoc status-set literals (tuple / set /
list whose elements are ALL status strings, two or more of them). New
declarations must build from ``AuditStatus`` members instead — member
attributes are not string constants, so migrated sites drop out of the
scan automatically.
"""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

from core.schema_constants import AUDIT_STATUSES, POSITIVE_STATUSES, READY_STATUSES

AUDIT_DIR = Path(__file__).resolve().parents[1]


# ── Part 1: migrated consumer sets stay pinned ────────────────────────

def test_consumer_sets_subset_of_vocabulary() -> None:
    from core.audit import (
        assessment_basis,
        batch_glance,
        binary_callee_assessments,
        callee_assessment_context,
        edge_review,
        forecast,
        llm_review,
    )

    consumer_sets = {
        "assessment_basis._STATUSES": assessment_basis._STATUSES,
        "batch_glance._BATCH_STATUSES": batch_glance._BATCH_STATUSES,
        "binary_callee_assessments._READY": binary_callee_assessments._READY,
        "binary_callee_assessments._POSITIVE": binary_callee_assessments._POSITIVE,
        "callee_assessment_context._READY_STATUSES":
            callee_assessment_context._READY_STATUSES,
        "callee_assessment_context._POSITIVE_STATUSES":
            callee_assessment_context._POSITIVE_STATUSES,
        "edge_review._EDGE_STATUSES": frozenset(edge_review._EDGE_STATUSES),
        "forecast._SUSPICIOUS_VERDICTS": forecast._SUSPICIOUS_VERDICTS,
        "llm_review._FULL_STATUS_VALUES":
            frozenset(llm_review._FULL_STATUS_VALUES),
        "llm_review._NO_DORMANT_STATUS_VALUES":
            frozenset(llm_review._NO_DORMANT_STATUS_VALUES),
    }
    for name, members in consumer_sets.items():
        assert frozenset(members) <= AUDIT_STATUSES, (
            f"{name} carries values outside the audit vocabulary: "
            f"{sorted(frozenset(members) - AUDIT_STATUSES)}"
        )


def test_consumer_set_memberships_pinned_exactly() -> None:
    """Exact pre-migration membership per site — a change here is a
    behavior change, not a refactor, and must be deliberate."""
    from core.audit import (
        assessment_basis,
        batch_glance,
        binary_callee_assessments,
        callee_assessment_context,
        edge_review,
        forecast,
        llm_review,
    )

    assert binary_callee_assessments._READY == READY_STATUSES
    assert binary_callee_assessments._POSITIVE == POSITIVE_STATUSES
    assert callee_assessment_context._READY_STATUSES == READY_STATUSES
    assert callee_assessment_context._POSITIVE_STATUSES == POSITIVE_STATUSES
    assert forecast._SUSPICIOUS_VERDICTS == POSITIVE_STATUSES
    assert assessment_basis._STATUSES == frozenset(
        ("clean", "suspicious", "finding", "dormant", "dark")
    )
    assert batch_glance._BATCH_STATUSES == frozenset(("clean", "suspicious"))
    # Order matters for the JSON-schema enum lists — pin sequences.
    assert edge_review._EDGE_STATUSES == (
        "clean", "suspicious", "finding", "error",
    )
    assert llm_review._FULL_STATUS_VALUES == (
        "clean", "suspicious", "finding", "dormant",
    )
    # Deliberate dormant omission (blind first-pass schema and per-edge
    # verdicts review without reachability context) — see llm_review.
    assert llm_review._NO_DORMANT_STATUS_VALUES == (
        "clean", "suspicious", "finding",
    )
    assert llm_review._STATUS_FULL["enum"] == list(llm_review._FULL_STATUS_VALUES)
    assert llm_review._STATUS_QUALITY["enum"] == list(llm_review._FULL_STATUS_VALUES)
    assert llm_review._STATUS_NO_DORMANT["enum"] == list(
        llm_review._NO_DORMANT_STATUS_VALUES
    )


# ── Part 2: census of remaining ad-hoc status-set literals ────────────

_VOCAB = frozenset(("clean", "suspicious", "finding", "dormant", "dark", "error"))

# Known-remaining ad-hoc declarations, (file, normalized literal) →
# occurrence count. These sites predate the AuditStatus migration.
# REMOVE (or decrement) entries as sites migrate to AuditStatus-built
# sets; NEVER add or increment — a new ad-hoc status literal belongs
# in core.schema_constants or must be built from AuditStatus members.
_BASELINE: dict[tuple[str, str], int] = {
    ("calibrated_merge.py", '{"finding", "suspicious"}'): 1,
    ("callee_review_context.py", '("clean", "finding", "suspicious")'): 1,
    ("checker_synthesis.py", '("suspicious", "finding", "dark")'): 1,
    ("claim_comparison_inputs.py",
     '{"finding", "suspicious", "dark", "clean", "error"}'): 1,
    ("collector.py", '( "clean", "suspicious", "finding")'): 1,
    ("concept_discovery.py", '("finding", "suspicious")'): 1,
    ("context.py", '( "clean", "suspicious", "finding", "dormant", "error", )'): 1,
    ("context.py", '("clean", "suspicious", "finding", "dormant", "error")'): 1,
    ("cwe_dispatch.py", '("dark", "suspicious", "finding")'): 10,
    ("findings_export.py", '("finding", "suspicious", "dark")'): 2,
    ("findings_export.py", '("finding", "suspicious", "dark", "clean")'): 1,
    ("fp_feedback.py", '("finding", "suspicious")'): 1,
    ("gaps.py", '("error", "dark")'): 1,
    ("gaps.py", '{"clean", "suspicious", "dormant"}'): 1,
    ("gaps.py", '{"suspicious", "dormant"}'): 1,
    ("hypothesis_intake.py", '("error", "dark")'): 2,
    ("learning.py", '("clean", "dormant")'): 1,
    ("learning.py", '("suspicious", "finding")'): 1,
    ("live_classifications.py", '("finding", "suspicious")'): 2,
    ("measurement.py", '("finding", "suspicious")'): 2,
    ("orchestrator.py", '("clean", "dormant")'): 2,
    ("orchestrator.py", '("clean", "suspicious", "finding", "dormant")'): 3,
    ("orchestrator.py", '("dark", "dormant")'): 3,
    ("orchestrator.py", '("dormant", "dark")'): 1,
    ("orchestrator.py", '("error", "dark")'): 1,
    ("orchestrator.py", '("finding", "suspicious")'): 40,
    ("orchestrator.py", '("finding", "suspicious", "clean")'): 1,
    ("orchestrator.py", '("finding", "suspicious", "dark")'): 2,
    ("orchestrator.py", '{"clean", "suspicious", "finding", "dormant"}'): 1,
    ("orchestrator.py", '{"dormant", "dark"}'): 2,
    ("pipeline.py", '("suspicious", "finding")'): 1,
    ("ready_review_context.py", '{"clean", "suspicious", "finding", "dormant"}'): 1,
    ("report.py", '("suspicious", "dark")'): 1,
    ("report.py", '{"clean", "dormant"}'): 1,
    ("strategy_stats.py", '{"finding", "suspicious"}'): 1,
    ("survival.py", '{"finding", "suspicious"}'): 1,
}


def _scan_status_literals() -> Counter[tuple[str, str]]:
    """AST census of core/audit/*.py (top level, hermetic).

    Flags tuple / set / list literals of two or more elements whose
    elements are ALL string constants drawn from the status vocabulary.
    Sets built from AuditStatus member values use attribute access, not
    string constants, so they never match.
    """
    found: Counter[tuple[str, str]] = Counter()
    for path in sorted(AUDIT_DIR.glob("*.py")):
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.Tuple, ast.Set, ast.List)):
                continue
            if len(node.elts) < 2:
                continue
            values = [
                element.value for element in node.elts
                if isinstance(element, ast.Constant)
                and isinstance(element.value, str)
            ]
            if len(values) != len(node.elts):
                continue
            if not all(value in _VOCAB for value in values):
                continue
            segment = ast.get_source_segment(source, node) or ""
            found[(path.name, " ".join(segment.split()))] += 1
    return found


def test_no_new_adhoc_status_literals() -> None:
    found = _scan_status_literals()
    baseline = Counter()
    for site, count in _BASELINE.items():
        baseline[site] = count

    new_sites = found - baseline
    assert not new_sites, (
        "New ad-hoc audit-status literal(s) declared — build from "
        "core.schema_constants.AuditStatus members instead of string "
        f"literals: {sorted(new_sites.items())}"
    )
    gone_sites = baseline - found
    assert not gone_sites, (
        "Baseline ad-hoc status literal(s) no longer present — remove "
        "the migrated entries from _BASELINE so the census stays "
        f"exact: {sorted(gone_sites.items())}"
    )
