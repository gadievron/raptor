"""Observed tool provenance and verifying receipts remain separate at export."""

import pytest

from core.audit.findings_export import build_graded_finding
from core.audit.orchestrator import ReviewOutcome


def outcome(stamp, *, dispatched=()):
    return ReviewOutcome(
        file="unit.php", function="deleteUser", line=3, status="finding",
        body="Controlled model assessment; no actual scanner execution claimed.",
        hypothesis="SQL query syntax derived from user input",
        review_result={"hypothesis": "SQL query syntax derived from user input",
                       "cwe_class": "CWE-89"},
        evidence_tool=stamp, tools_dispatched=set(dispatched),
    )


def test_prefilter_observation_is_visible_without_confirming_the_model_claim():
    original = outcome("prefilter:php-sql-injection")
    finding = build_graded_finding(original)
    assert finding["discovery"]["evidence_tool"] == "prefilter:php-sql-injection"
    assert finding["discovery"]["confirmed_by"] == []
    assert finding["verification_trace"]["evidence_marker"] == "prefilter:php-sql-injection"
    assert finding["verification_trace"]["confirming_markers"] == []
    assert finding["verification_tier"] == "llm_only"
    # Attribution correction does not conceal or adjudicate the model verdict.
    assert finding["status"] == original.status == "finding"


@pytest.mark.parametrize("stamp,dispatched,expected,tier", [
    ("semgrep:sql-injection", ("semgrep",), ["semgrep:sql-injection"], "tool_backed"),
    ("validate:observed_runtime", (), ["validate:observed_runtime"], "confirmed"),
    ("smt:check-overflow:witness", (), ["smt:check-overflow:witness"], "confirmed"),
    ("semgrep:sql-injection+prefilter:php-sql-injection", ("semgrep",),
     ["semgrep:sql-injection"], "tool_backed"),
    ("prefilter:php-sql-injection+semgrep:sql-injection", (), [], "llm_only"),
    ("llm-claimed:semgrep+semgrep:sql-injection", (), [], "llm_only"),
])
def test_export_uses_existing_receipt_authority_without_changing_tier(
        stamp, dispatched, expected, tier):
    original = outcome(stamp, dispatched=dispatched)
    before = original.compute_tier()
    finding = build_graded_finding(original)
    assert before == tier
    assert finding["verification_tier"] == tier
    assert original.compute_tier() == before
    assert finding["discovery"]["confirmed_by"] == expected
    assert finding["verification_trace"]["confirming_markers"] == expected
    assert finding["discovery"]["evidence_tool"] == stamp


def test_independent_declared_receipts_are_filtered_without_mutating_owner_list():
    original = outcome("prefilter:php-sql-injection")
    declared = ["prefilter:php-sql-injection", "semgrep:actual-scoped-rule"]
    original.confirmed_by = declared
    finding = build_graded_finding(original)
    assert finding["discovery"]["confirmed_by"] == ["semgrep:actual-scoped-rule"]
    assert declared == ["prefilter:php-sql-injection", "semgrep:actual-scoped-rule"]
    assert finding["verification_tier"] == "llm_only"


def test_secondary_observations_do_not_claim_confirmation_or_poison_real_receipts():
    original = outcome("prefilter:php-sql-injection")
    original.review_result["secondary_confirmations"] = [
        {"evidence_tool": "prefilter:php-sql-injection"},
        {"evidence_tool": "unknown:synthetic:witness"},
        {"evidence_tool": "llm-claimed:semgrep+semgrep:tail"},
        {"evidence_tool": "coccinelle:blocked", "premise_blocked": True},
        {"evidence_tool": "coccinelle:scoped-rule"},
    ]
    finding = build_graded_finding(original)
    assert finding["discovery"]["confirmed_by"] == ["coccinelle:scoped-rule"]
    assert finding["verification_trace"]["confirming_markers"] == ["coccinelle:scoped-rule"]
