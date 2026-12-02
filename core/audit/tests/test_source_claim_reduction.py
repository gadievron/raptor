"""Real preparation-consumer contract; existing solver fixture stays inert."""
import json

import pytest

from core.audit.source_claim_reduction import capture_source_claims
from .test_prepared_claim_context import case  # noqa: F401 -- dependency of original pipeline fixture
from .test_prepared_claim_pipeline import pipeline_case, run  # noqa: F401 -- original pytest fixture


def test_real_prepared_consumer_reduces_only_original_narrow_contract(pipeline_case):  # noqa: F811
    c = pipeline_case
    run(c)
    snapshot = c.pipeline.source_claim_snapshot()
    assert snapshot.unavailable_reason == ""
    assert snapshot.states[0].state == "supported"
    assert snapshot.facts[0].request_id == snapshot.facts[0].executed_request_id == "actual-request"
    assert (c.out / snapshot.facts[0].raw_reference).is_file()
    assert snapshot.publication_limitation == "original_controller_unit_and_collector_ack_binding_unavailable"
    assert len(c.calls) == 1


@pytest.mark.parametrize("change", ["source", "dependencies", "raw-result"])
def test_fresh_capture_does_not_reuse_supported_verdict(pipeline_case, change):  # noqa: F811
    c = pipeline_case
    run(c)
    assert c.pipeline.source_claim_snapshot().states[0].state == "supported"
    if change == "source":
        (c.root / "unit.c").write_bytes(c.anchor.prepared_content + b"\n")
    elif change == "dependencies":
        data = json.loads(c.manifest.read_text())
        data["target"]["dependencies"] = ["changed"]
        c.manifest.write_text(json.dumps(data))
    else:
        next((c.out / "prepared-smt-results").glob("*.json")).write_text("{}")
    snapshot = c.pipeline.source_claim_snapshot()
    assert snapshot.states[0].state == "unresolved"
    assert not snapshot.states[0].accepted_event_ids
    assert len(c.calls) == 1


def test_foreign_consumer_is_not_a_source_or_publication_owner():
    class Foreign:
        def shadow_inputs(self):
            pytest.fail("foreign producer callback")
    snapshot = capture_source_claims(Foreign())
    assert snapshot.unavailable_reason == "original_preparation_consumer_required"
    assert snapshot.contexts == snapshot.facts == snapshot.states == ()


def test_bound_is_checked_before_any_prepared_accessor(pipeline_case, monkeypatch):  # noqa: F811
    c = pipeline_case
    monkeypatch.setattr("core.audit.source_claim_reduction.MAX_OBSERVATIONS", 0)
    run(c)
    snapshot = c.pipeline.source_claim_snapshot()
    assert snapshot.unavailable_reason == "source_claim_observation_budget"
    assert len(c.calls) == 1


def test_missing_preparation_stays_explicitly_unresolved(pipeline_case):  # noqa: F811
    c = pipeline_case
    c.pipeline._staged.clear()
    run(c)
    snapshot = c.pipeline.source_claim_snapshot()
    assert snapshot.unavailable_reason == ""
    assert snapshot.states[0].state == "unresolved"
    assert snapshot.facts == snapshot.contexts == ()
    assert len(c.calls) == 1


def test_source_change_at_actual_reducer_return_refuses_snapshot(pipeline_case, monkeypatch):  # noqa: F811
    c = pipeline_case
    run(c)
    from core.audit import source_claim_reduction as boundary
    original = boundary.reduce_claims
    calls = []

    def actual_reduce(*args, **kwargs):
        result = original(*args, **kwargs)
        calls.append("original reduction completed")
        (c.root / "unit.c").write_bytes(c.anchor.prepared_content + b"\n")
        return result

    monkeypatch.setattr(boundary, "reduce_claims", actual_reduce)
    snapshot = c.pipeline.source_claim_snapshot()
    assert calls == ["original reduction completed"]
    assert snapshot.unavailable_reason == "source_claim_inputs_changed_during_reduction"
    assert snapshot.facts == snapshot.contexts == snapshot.states == ()
    assert len(c.calls) == 1


@pytest.mark.parametrize("field", ["claim_id", "dependency", "occurrence"])
def test_unencodable_exact_text_is_unavailable_not_normalized(case, field):  # noqa: F811
    from dataclasses import replace
    from core.audit.source_claim_reduction import _bounded_inputs
    context = case.prepared.context
    if field == "claim_id":
        context = replace(context, claim_id="\ud800")
    elif field == "dependency":
        context = replace(context, dependencies=("\ud800",))
    else:
        context = replace(context, occurrence=("\ud800", "Read", 1))
    assert _bounded_inputs([context], [], {}, []) is False
