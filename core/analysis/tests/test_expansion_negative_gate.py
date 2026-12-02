"""Expansion candidates veto absence demotion without becoming source edges."""
from copy import deepcopy

import pytest

from core.analysis.reachability_gates import build_sink_reachable_set, compute_demotion_verdict, is_entry_unreachable


def _context():
    return {
        "entry_points": [{"name": "main"}],
        "call_edges": [{"caller": "main", "callee": "f"}, {"caller": "f", "callee": "WRAP"}],
        "sinks": [{"file": "", "function": "strcpy", "target": "strcpy", "direct": True}],
    }


def _verdict(context, **kwargs):
    return compute_demotion_verdict("f", "passes user data to strcpy(", context, **kwargs)


def test_macro_candidate_vetoes_absence_without_becoming_a_source_edge():
    context = _context()
    context["expanded_observations"] = [{
        "status": "observed", "can_establish_absence": False,
        "observations": [{"callee_chain": ["strcpy"], "candidate_source_caller": {"name": "f"}}],
    }]
    before = deepcopy(context)
    assert build_sink_reachable_set(context) == {"strcpy"}
    assert _verdict(context) is None
    assert _verdict(context, sink_reachable={"strcpy"}) is None
    assert context == before


@pytest.mark.parametrize("envelope", [
    {"status": "refused", "loss": [["source_snapshot_mismatch", 1]], "observations": []},
    {"status": "partial", "loss": [["consumer_observation_budget", 1]], "observations": []},
    {"status": "unavailable", "observations": []},
])
def test_failed_or_partial_expansion_cannot_certify_absence(envelope):
    context = _context()
    context["expanded_observations"] = [envelope]
    assert _verdict(context) is None


@pytest.mark.parametrize("reason", ["expanded_view_unavailable", "consumer_output_budget", "consumer_view_budget"])
def test_operation_loss_vetoes_absence_even_without_retained_envelopes(reason):
    context = _context()
    context.update(expanded_observations=[], expanded_observation_loss={reason: 1})
    assert _verdict(context) is None


@pytest.mark.parametrize("loss", [{}, {"no_prepared_views": 1}, {"expansion_disabled": 1}])
def test_empty_unattempted_lane_preserves_existing_gate(loss):
    context = _context()
    context.update(expanded_observations=[], expanded_observation_loss=loss)
    assert _verdict(context).startswith("[sink-unreachability:")


def test_no_expansion_lane_preserves_existing_gate():
    assert _verdict(_context()).startswith("[sink-unreachability:")


@pytest.mark.parametrize("key,value", [("expanded_observations", None), ("expanded_observations", 7),
                                        ("expanded_observation_loss", []), ("expanded_observation_loss", "bad")])
def test_malformed_lane_cannot_restore_negative_authority(key, value):
    context = _context()
    context[key] = value
    assert _verdict(context) is None


def test_independent_self_contradiction_gate_still_applies():
    context = _context()
    context["expanded_observations"] = [{"status": "observed"}]
    result = compute_demotion_verdict("f", "The buffer is correctly bounded.", context)
    assert result.startswith("[self-contradiction:")


@pytest.mark.parametrize("lane", [
    {"expanded_observations": [{"status": "observed", "observations": [{"callee_chain": ["hidden"]}]}]},
    {"expanded_observations": [{"status": "refused", "observations": []}]},
    {"expanded_observations": [], "expanded_observation_loss": {"expanded_view_unavailable": 1}},
])
def test_expansion_only_incoming_calls_cannot_be_declared_entry_unreachable(lane):
    context = _context()
    context.update(lane)
    before = deepcopy(context)
    assert is_entry_unreachable("hidden", context) is False
    assert compute_demotion_verdict("hidden", "A concrete bug.", context) is None
    assert context == before


@pytest.mark.parametrize("lane", [{}, {"expanded_observations": [], "expanded_observation_loss": {"no_prepared_views": 1}}])
def test_unattempted_expansion_preserves_entry_gate(lane):
    context = _context()
    context.update(lane)
    assert is_entry_unreachable("hidden", context) is True


def test_expansion_uncertainty_does_not_invoke_a_different_graph_as_absence_proof(monkeypatch):
    import core.analysis.reachability_gates as gates
    context = _context()
    context["expanded_observations"] = [{"status": "observed"}]
    calls = []
    monkeypatch.setattr(gates, "_joern_find_callers", lambda *args: calls.append(args) or [])
    assert is_entry_unreachable("hidden", context, joern_server=object()) is False
    assert calls == []
