"""Each identity check of the follow-up reviews refuses on its own.

Stand-ins replace the sealed records here, so that exactly one condition differs
from the accepted case. The real records are covered by the pipeline tests.
"""
import threading
from types import FunctionType, SimpleNamespace

import pytest

from core.audit import (
    orchestrator as orch, ordinary_generation_transition as transition,
    ordinary_primary_publication as publication, original_callee_continuation as callee,
    original_source_continuation as scalar)
from core.audit.review_availability import CALL_GRAPH_MISSING


class _Owner(SimpleNamespace):
    pass


def _superseded(monkeypatch, *, stage="acknowledged", same_material=True, published=False,
                newer=True, own_runtime=True, own_registry=True, kind=_Owner):
    owners = SimpleNamespace(lock=threading.Lock(), current={}, primary_publications={})
    runtime = SimpleNamespace(_assessment_owners=owners)
    owner = _Owner(registry=owners if own_registry else object(), occurrence="a.c:f:1", generation=1)
    owners.current["a.c:f:1"] = kind(
        registry=owners, occurrence="a.c:f:1", generation=2 if newer else 1)
    if published:
        owners.primary_publications["a.c:f:1"] = object()
    ticket = SimpleNamespace(stage=stage, material="m", receipt=SimpleNamespace(
        owner=owner, runtime=runtime if own_runtime else object()))
    monkeypatch.setattr(publication, "_ticket", lambda outcome: ticket)
    monkeypatch.setattr(publication, "_g_read", getattr)
    monkeypatch.setattr(publication, "_same_material", lambda outcome, material: same_material)
    return publication.superseded_by_an_unrecorded_review(object(), runtime)


def test_a_later_review_without_a_record_supersedes_the_earlier_one(monkeypatch):
    assert _superseded(monkeypatch) is True


@pytest.mark.parametrize("difference", [
    {"stage": "prepared"}, {"same_material": False}, {"published": True}, {"newer": False},
    {"own_runtime": False}, {"own_registry": False}, {"kind": SimpleNamespace}], ids=lambda value: next(iter(value)))
def test_any_other_state_does_not_count_as_superseded(monkeypatch, difference):
    assert _superseded(monkeypatch, **difference) is False


class _Projection(SimpleNamespace):
    pass


class _Generation(SimpleNamespace):
    pass


def _contributor(monkeypatch, *, state=object(), own=True, selected=True, refusal=None,
                 projection=_Projection, generation=_Generation):
    ticket = SimpleNamespace()
    ticket.generation_projection = projection(generation=generation(
        state=state, successor=ticket if own else object(), selected=selected, refusal=refusal))
    monkeypatch.setattr(callee.g, "_g_read", getattr)
    monkeypatch.setattr(transition, "_record_field", getattr)
    monkeypatch.setattr(transition, "_Projection", _Projection)
    monkeypatch.setattr(transition, "_Generation", _Generation)
    monkeypatch.setattr(transition, "_state", lambda record: record.state)
    return callee._contributor_generation_current(ticket)


def test_a_selected_later_generation_is_a_contributor(monkeypatch):
    assert _contributor(monkeypatch) is True


@pytest.mark.parametrize("difference", [
    {"state": None}, {"own": False}, {"selected": False}, {"refusal": "refused"},
    {"projection": SimpleNamespace}, {"generation": SimpleNamespace}],
    ids=lambda value: next(iter(value)))
def test_any_other_generation_is_not_a_contributor(monkeypatch, difference):
    assert _contributor(monkeypatch, **difference) is False


@pytest.mark.parametrize("replaced", [None, "_dispatch_original_deepen", "_deepen_suspicious"])
def test_a_replaced_producer_cannot_start_a_second_review(monkeypatch, replaced):
    names = {"check": lambda: scalar._caller(0)}
    exec("def _dispatch_original_deepen(): pass\n"
         "def _deepen_suspicious(): check()\n", names)
    dispatcher, controller = names["_dispatch_original_deepen"], names["_deepen_suspicious"]
    monkeypatch.setattr(scalar, "_FUNCTIONS", (controller, ()))
    monkeypatch.setattr(scalar, "_CODES", (None, None, None))
    monkeypatch.setattr(scalar, "_DEEPEN", (
        dispatcher, controller, dispatcher.__code__, controller.__code__, None, None))
    if replaced is None:
        controller()
        return
    names[replaced] = lambda: None
    with pytest.raises(ValueError, match="original_scalar_producer_replaced"):
        controller()


@pytest.mark.parametrize("difference", [None, "code", "globals"])
def test_only_the_pipelines_own_dispatch_is_invoked(monkeypatch, difference):
    class Admitted(Exception):
        pass

    def admitted(*args, **kwargs):
        raise Admitted

    names = {}
    exec("def dispatch(): pass\ndef other(): return 1\n", names)
    dispatch = names["dispatch"]
    runtime = SimpleNamespace(_resume_original_issued_unit=lambda key: object(),
                              can_publish=lambda reservation: True)
    monkeypatch.setattr(scalar, "_caller", lambda *args, **kwargs: None)
    monkeypatch.setattr(scalar, "_read", lambda value: {
        "runtime": runtime, "occurrence": "x", "stage": "prepared", "reservation": object()})
    monkeypatch.setattr(scalar, "_reservation_pure", lambda data: True)
    monkeypatch.setattr(scalar, "_transition", admitted)
    monkeypatch.setattr(scalar, "_FUNCTIONS", (dispatch, ()))
    monkeypatch.setattr(scalar, "_CODES", (None, None, dispatch.__code__))
    monkeypatch.setattr(scalar, "_DEEPEN", (None, None, None, None, None, None))
    chosen = {None: dispatch, "code": names["other"],
              "globals": FunctionType(dispatch.__code__, {})}[difference]
    with pytest.raises(Admitted if difference is None else ValueError) as stopped:
        scalar.invoke_original_scalar(object(), chosen)
    if difference is not None:
        assert str(stopped.value) == "original_scalar_foreign_dispatch"


_PARSED = {"indirection": [], "calls": [{"caller": "f"}]}
_UNPARSED = {"indirection": ["incomplete_parse"], "calls": []}
_RECOVERED = {"indirection": ["incomplete_parse"], "calls": [{"caller": "f"}]}


@pytest.mark.parametrize("graph, status, named", [
    (_UNPARSED, "suspicious", True), (_UNPARSED, "clean", False),
    (_PARSED, "suspicious", False), (_RECOVERED, "suspicious", False), (None, "suspicious", False)])
def test_a_missing_call_graph_is_named_when_a_function_is_suspicious(graph, status, named):
    result = orch.OrchestratorResult(outcomes=[
        orch.ReviewOutcome(file="a.c", function="f", status=status, body="review")])
    checklist = {"files": [{"path": "a.c", "items": [{"name": "f"}], "call_graph": graph}]}
    for _ in range(2):
        orch._note_missing_call_graph(result, checklist)
    assert result.processing_limitations == ([CALL_GRAPH_MISSING] if named else [])
