"""Draft controls for the pure, non-authoritative expansion observation lane."""
from __future__ import annotations

from copy import deepcopy
import hashlib

import pytest

from core.audit.preprocessor_view import ExpandedView
from core.inventory.expanded_graph import ExpansionContext, merge_expanded_graph, observe_expanded_graph
from core.inventory.extractors import _ts_parser_for, extract_items


def _case(source="void f(){ WRAP(); }", expanded="void f(){ dangerous(); }"):
    if _ts_parser_for("c") is None:
        pytest.skip("C grammar required")
    inventory = {"files": [{"path": "owned.c", "language": "c",
                  "sha256": hashlib.sha256(source.encode()).hexdigest(),
                  "items": [i.to_dict() for i in extract_items("owned.c", "c", source)]}]}
    view = ExpandedView(ok=True, file_path="owned.c", text=expanded,
                        line_map=(("owned.c", 1),), tool="clang", source_files=("owned.c",))
    context = ExpansionContext("a" * 64, "b" * 64)
    return view, context, inventory, {"owned.c": source}


def _observe(view, context, inventory, texts):
    return observe_expanded_graph(view, language="c", context=context,
                                  source_inventory=inventory, source_texts=texts)


def test_hidden_call_is_an_observation_with_candidate_not_original_span():
    result = _observe(*_case())
    observation, = result.observations
    assert observation.callee_chain == ("dangerous",)
    assert observation.candidate_source_caller.name == "f"
    assert observation.mapping == "line_candidate"
    assert observation.origin_byte_span is None
    assert observation.expanded_byte_span is None
    assert observation.confidence == "observed"
    assert result.can_establish_absence is False
    assert len(result.artifact_id) == len(result.source_snapshot_id) == 64


def test_generated_function_cannot_borrow_original_review_identity():
    result = _observe(*_case("GENERATE(made)", "void made(){ dangerous(); }"))
    observation, = result.observations
    assert observation.candidate_source_caller is None
    assert observation.mapping == "ambiguous_or_generated"
    assert ("caller_projection_unavailable", 1) in result.loss


def test_same_line_same_name_functions_refuse_source_projection():
    source = "void f(){ WRAP(); } void f(){ OTHER(); }"
    result = _observe(*_case(source))
    observation, = result.observations
    assert observation.candidate_source_caller is None
    assert result.status == "partial"


def test_context_and_line_map_participate_in_artifact_identity():
    view, context, inventory, texts = _case()
    original = _observe(view, context, inventory, texts)
    changed = _observe(view, ExpansionContext("c" * 64, context.tool_identity), inventory, texts)
    assert original.artifact_id != changed.artifact_id
    view.line_map = (None,)
    external = _observe(view, context, inventory, texts)
    assert external.artifact_id != original.artifact_id
    assert external.observations[0].candidate_source_caller is None


def test_stale_captured_source_is_refused_before_parsing():
    view, context, inventory, texts = _case()
    texts["owned.c"] += " changed"
    result = _observe(view, context, inventory, texts)
    assert result.status == "refused"
    assert not result.observations
    assert result.loss == (("source_snapshot_mismatch", 1),)


@pytest.mark.parametrize("origin", [("../outside.c", 1), ("/outside.c", 1), None])
def test_unadmitted_origins_never_acquire_project_identity(origin):
    view, context, inventory, texts = _case()
    view.line_map = (origin,)
    result = _observe(view, context, inventory, texts)
    assert result.observations[0].candidate_source_caller is None
    assert result.observations[0].origin_sha256 is None
    assert result.status == "partial"


def test_failed_view_does_not_turn_empty_observation_into_absence():
    view, context, inventory, texts = _case()
    view.ok = False
    result = _observe(view, context, inventory, texts)
    assert result.status == "unavailable"
    assert not result.observations
    assert result.can_establish_absence is False


def test_separate_merge_does_not_mutate_source_calls_or_clear_uncertainty():
    result = _observe(*_case())
    source = {"calls": [{"line": 1, "chain": ["WRAP"]}], "indirection": ["func_like_macro"]}
    before = deepcopy(source)
    merged = merge_expanded_graph(source, result)
    assert source == before
    assert merged["calls"] == before["calls"]
    assert merged["indirection"] == before["indirection"]
    assert merged["expanded_observations"][0]["can_establish_absence"] is False
    assert merge_expanded_graph(merged, result) == merged


def test_forged_inventory_items_cannot_assign_source_ownership():
    view, context, inventory, texts = _case("int unrelated;", "void f(){ dangerous(); }")
    inventory["files"][0]["items"] = [{"name": "f", "kind": "function", "line_start": 1, "line_end": 1}]
    result = _observe(view, context, inventory, texts)
    assert result.observations[0].candidate_source_caller is None
    assert not result.build_context_verified
    assert not result.compiler_input_link_verified


def test_prepared_consumer_keeps_source_graph_and_failure_visible(monkeypatch):
    import core.audit.preprocessor_view as preprocessor
    from core.orchestration.context_map_sinks import _merge_prepared_expanded_graph

    def forbidden(*args, **kwargs):
        raise AssertionError("prepared consumer must not invoke a compiler")

    monkeypatch.setattr(preprocessor, "expand_translation_unit", forbidden)
    view, context, inventory, texts = _case()
    texts["owned.c"] += " stale"
    original = {"calls": [{"chain": ["WRAP"]}], "indirection": ["macro"]}
    result = _merge_prepared_expanded_graph(
        original, view, language="c", context=context,
        source_inventory=inventory, source_texts=texts)
    assert "expanded_observations" not in original
    assert result["calls"] == original["calls"]
    assert result["indirection"] == original["indirection"]
    assert result["expanded_observations"][0]["status"] == "refused"
    assert result["expanded_observations"][0]["loss"] == (("source_snapshot_mismatch", 1),)


def test_positive_query_is_separate_and_missing_call_never_proves_absence():
    from core.analysis.expanded_graph import _observed_callees, _observed_callers

    evidence = _observe(*_case())
    callers = _observed_callers(evidence, ("dangerous",))
    callees = _observed_callees(evidence, file="owned.c", caller="f")
    assert callers.observations == callees.observations == evidence.observations
    assert not callers.build_context_verified
    missing = _observed_callers(evidence, ("missing",))
    assert not missing.observations
    assert not missing.can_establish_absence


def test_expanded_input_budget_refuses_without_partial_authority():
    view, context, inventory, texts = _case()
    view.text = "x" * (2 * 1024 * 1024 + 1)
    evidence = _observe(view, context, inventory, texts)
    assert evidence.status == "refused"
    assert evidence.loss == (("input_budget", 1),)
    assert not evidence.observations


def test_missing_context_receipts_are_honestly_unverified():
    view, _, inventory, texts = _case()
    evidence = _observe(view, ExpansionContext(), inventory, texts)
    assert evidence.observations
    assert evidence.configuration_id is None
    assert evidence.tool_identity is None
    assert evidence.reported_tool == "clang"
    assert not evidence.build_context_verified
    assert not evidence.compiler_input_link_verified
