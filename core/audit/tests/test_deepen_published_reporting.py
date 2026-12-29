"""Scheduling annotations must not invalidate actual original publication."""
from copy import deepcopy
import pytest
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients  # noqa: F401
from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as publication
from core.audit.deepen_reporting import reporting_annotations
from core.audit.findings_export import build_graded_finding
from core.audit.tests.test_original_flow_member_ack import invoke_acknowledged_processor
from core.audit.tests.test_original_ordinary_source_producer import original_native_case


@pytest.mark.slow
@pytest.mark.parametrize("marker,reason,key", [
    (orch._mark_deepen_stranded, "below_sloc_floor", "deepen_stranded"),
    (orch._mark_deepen_stranded, "duplicate_hypothesis", "deepen_stranded"),
    (orch._mark_deepen_unadjudicated, "max_cost_usd", "deepen_unadjudicated"),
    (orch._mark_deepen_unadjudicated, "dispatch_error", "deepen_unadjudicated"),
])
def test_actual_acknowledged_review_remains_canonical(sdk_clients, tmp_path, marker, reason, key):
    with original_native_case(sdk_clients, tmp_path, token_cap=100000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_acknowledged_processor(runtime, config, bundle)
        assert outcome is not None and receipts
        committed = publication.require_original_completion_or_publication(outcome)
        body = outcome.body
        review = deepcopy(outcome.review_result)
        material = publication._material(outcome)
        before = build_graded_finding(outcome)
        marker(outcome, reason)
        marker(outcome, reason)
        assert outcome.body == body and outcome.review_result == review
        assert publication._material(outcome) == material
        assert publication.require_original_completion_or_publication(outcome) is committed
        assert reporting_annotations(outcome) == {key: reason}
        after = build_graded_finding(outcome)
        assert after.pop(key) == reason
        assert after == before


@pytest.mark.slow
def test_incremental_tick_preserves_original_publication(sdk_clients, tmp_path, monkeypatch):
    with original_native_case(sdk_clients, tmp_path, token_cap=100000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_acknowledged_processor(
            runtime, config, bundle, status="suspicious")
        assert outcome is not None and outcome.status == "suspicious" and receipts
        committed = publication.require_original_completion_or_publication(outcome)
        material = publication._material(outcome)
        original_fields = vars(outcome).copy()
        request_count = len(bundle.state["requests"])
        result.outcomes = [outcome]
        attempts = []

        def no_promotion(*args, **kwargs):
            attempts.append(args)
            return None

        monkeypatch.setattr(orch, "_promote_suspicious_one", no_promotion)
        for expected_attempts in (1, 1):
            assert orch._incremental_promotion_tick(result, config) == 0
            assert len(attempts) == expected_attempts
            assert vars(outcome) == original_fields
            assert publication._material(outcome) == material
            assert publication.require_original_completion_or_publication(outcome) is committed
            assert result._incremental_ticked.get(id(outcome)) is outcome
            assert len(bundle.state["requests"]) == request_count


def test_reporting_rejects_unbounded_or_unknown_annotations():
    outcome = orch.ReviewOutcome(file="unit.py", function="f", status="clean", body="original")
    from core.audit.deepen_reporting import mark_reporting_annotation
    mark_reporting_annotation(outcome, "deepen_stranded", "unbounded arbitrary text")
    assert reporting_annotations(outcome) == {"deepen_stranded": "unknown_reason"}
    outcome._deepen_reporting = (("deepen_stranded", "duplicate_hypothesis"),) * 3
    assert reporting_annotations(outcome) == {}


def test_two_annotations_and_malformed_copies_cannot_change_evidence():
    from copy import copy
    from core.audit.deepen_reporting import mark_reporting_annotation
    outcome = orch.ReviewOutcome(file="unit.py", function="f", status="clean", body="original")
    before = build_graded_finding(outcome)
    mark_reporting_annotation(outcome, "deepen_stranded", "below_sloc_floor")
    mark_reporting_annotation(outcome, "deepen_unadjudicated", "future_custom_stop_rail")
    after = build_graded_finding(outcome)
    assert after.pop("deepen_stranded") == "below_sloc_floor"
    assert after.pop("deepen_unadjudicated") == "unknown_reason"
    assert after == before
    copied = copy(outcome)
    copied._deepen_reporting = (("deepen_stranded", "verified_by_tool"),)
    assert build_graded_finding(copied) == before
    assert outcome.body == "original" and outcome.review_result is None


@pytest.mark.slow
def test_actual_deepen_selection_then_gate_resolution_preserves_publication(sdk_clients, tmp_path):
    from time import monotonic
    with original_native_case(sdk_clients, tmp_path, token_cap=100000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = invoke_acknowledged_processor(
            runtime, config, bundle, status="suspicious")
        assert outcome is not None and receipts
        committed = publication.require_original_completion_or_publication(outcome)
        material = publication._material(outcome)
        result.outcomes = [outcome]
        def forbidden_review(*args, **kwargs):
            raise AssertionError("sub-floor deepen must not invoke a reviewer")
        orch._deepen_suspicious(result, config, forbidden_review, config.inventory,
            None, None, [], None, set(), monotonic(), None,
            knowledge_runtime=runtime)
        assert reporting_annotations(outcome) == {"deepen_stranded": "below_sloc_floor"}
        assert publication._material(outcome) == material
        assert publication.require_original_completion_or_publication(outcome) is committed
        orch._resolve_gate_demoted(result, config, checklist=config.inventory)
        assert publication.require_original_completion_or_publication(outcome) is committed
        assert build_graded_finding(outcome)["deepen_stranded"] == "below_sloc_floor"


@pytest.mark.parametrize("marker,reason,key", [
    (orch._mark_deepen_stranded,"below_sloc_floor","deepen_stranded"),
    (orch._mark_deepen_unadjudicated,"budget_exhausted","deepen_unadjudicated"),
])
@pytest.mark.parametrize("review", [None, {"body":"existing review", "status":"suspicious"}])
def test_unissued_legacy_review_is_also_immutable(marker, reason, key, review):
    outcome = orch.ReviewOutcome(file="unit.py",function="f",status="suspicious",
        body="existing body",review_result=deepcopy(review))
    before = deepcopy(outcome.review_result)
    marker(outcome, reason)
    marker(outcome, reason)
    assert outcome.body == "existing body" and outcome.review_result == before
    assert reporting_annotations(outcome) == {key:reason}
    assert build_graded_finding(outcome)[key] == reason


def test_historical_review_metadata_readback_remains_visible():
    outcome = orch.ReviewOutcome(file="unit.py",function="f",status="suspicious",
        body="historical body",review_result={"deepen_stranded":"below_sloc_floor"})
    assert build_graded_finding(outcome)["deepen_stranded"] == "below_sloc_floor"
