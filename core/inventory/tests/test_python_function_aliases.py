"""Callable aliases remain bounded candidates with explicit invocation loss."""
import pytest

from core.inventory.call_graph import (
    CallSite, FileCallGraph, _estimate_call_graph_bytes, extract_call_graph_python,
)
from core.inventory import python_function_aliases as aliases


_PREFIX = "def leaf(): pass\nALIAS = leaf\n"


def test_earlier_same_file_function_alias_is_separate_from_actual_call():
    graph = extract_call_graph_python(_PREFIX + "def main(): ALIAS()\n")
    assert graph.function_aliases == {"ALIAS": "leaf"}
    assert [(call.caller, call.chain) for call in graph.calls] == [("main", ["ALIAS"])]
    observation, = graph.unresolved_call_observations
    assert observation["caller"] == "main"
    assert observation["line"] == 3 and observation["reason"] == "function_value_alias"
    assert observation["start_byte"] < observation["end_byte"]
    assert graph.imports == {} and graph.dispatch_tables == {}


def test_annotated_async_target_preserves_alias_observation():
    source = "from typing import Callable\nasync def leaf(): pass\nALIAS: Callable = leaf\ndef main(): ALIAS()\n"
    assert extract_call_graph_python(source).function_aliases == {"ALIAS": "leaf"}


@pytest.mark.parametrize("change", [
    "ALIAS = other\n", "del ALIAS\n", "leaf = other\n",
    "def shadow(ALIAS): pass\n", "def shadow(leaf): pass\n",
    "def leaf(): pass\n", "class ALIAS: pass\n", "import other as ALIAS\n",
    "escape(ALIAS)\n", "OTHER = ALIAS\n", "module.ALIAS = other\n",
    "module.__dict__['ALIAS'] = other\n", "exec('opaque')\n", "globals()['ALIAS'] = other\n",
])
def test_rebinding_shadowing_mutation_reflection_or_escape_refuses_candidates(change):
    graph = extract_call_graph_python(_PREFIX + change + "def main(): ALIAS()\n")
    assert not graph.function_aliases
    assert any(o["caller"] == "main" and o["reason"] == "function_value_alias"
               for o in graph.unresolved_call_observations)
    assert any(c.caller == "main" and c.chain == ["ALIAS"] for c in graph.calls)


@pytest.mark.parametrize("source", [
    "ALIAS = leaf\ndef leaf(): pass\ndef main(): ALIAS()\n",
    "ALIAS = OTHER\nOTHER = ALIAS\ndef main(): ALIAS()\n",
    "def leaf(): pass\ndef main():\n ALIAS = leaf\n ALIAS()\n",
    "def leaf(): pass\nif enabled:\n ALIAS = leaf\ndef main(): ALIAS()\n",
])
def test_forward_cyclic_nested_or_conditional_aliases_stay_opaque(source):
    graph = extract_call_graph_python(source)
    assert not graph.function_aliases
    assert any(o["reason"] == "function_value_alias" for o in graph.unresolved_call_observations)


def test_call_before_alias_binding_is_not_a_closed_candidate():
    source = "def leaf(): pass\nALIAS()\nALIAS = leaf\n"
    graph = extract_call_graph_python(source)
    assert not graph.function_aliases
    assert any(o["reason"] == "function_value_alias" for o in graph.unresolved_call_observations)


def test_alias_and_node_budgets_disclose_incomplete_extraction(monkeypatch):
    source = "def leaf(): pass\n" + "".join(f"A{i} = leaf\n" for i in range(129)) + "A128()\n"
    graph = extract_call_graph_python(source)
    assert not graph.function_aliases and graph.unresolved_parse_incomplete
    assert graph.unresolved_call_observations
    monkeypatch.setattr(aliases, "FUNCTION_ALIAS_NODE_CAP", 2)
    graph = extract_call_graph_python(_PREFIX + "def main(): ALIAS()\n")
    assert not graph.function_aliases and graph.unresolved_parse_incomplete
    assert all(o["line"] > 0 for o in graph.unresolved_call_observations)


def test_overlong_alias_remains_opaque_without_unbounded_candidate_names():
    name = "A" * 257
    graph = extract_call_graph_python(f"def leaf(): pass\n{name} = leaf\n{name}()\n")
    assert not graph.function_aliases
    assert graph.unresolved_call_observations[0]["reason"] == "function_value_alias"


def test_alias_roundtrip_is_optional_bounded_and_type_checked():
    graph = extract_call_graph_python(_PREFIX + "def main(): ALIAS()\n")
    assert FileCallGraph.from_dict(graph.to_dict()).function_aliases == graph.function_aliases
    assert "function_aliases" not in FileCallGraph().to_dict()
    payload = FileCallGraph().to_dict()
    payload["function_aliases"] = {**{f"A{i}": "leaf" for i in range(130)}, "bad.name": "leaf"}
    restored = FileCallGraph.from_dict(payload)
    assert restored.function_aliases == {} and restored.unresolved_parse_incomplete
    assert "function_aliases" not in restored.to_dict()
    assert FileCallGraph.from_dict(restored.to_dict()).unresolved_parse_incomplete
    for malformed in (None, [], "bad", {"name": []}, {"bad.name": "leaf"}, {"name": "x" * 257}):
        payload["function_aliases"] = malformed
        restored = FileCallGraph.from_dict(payload)
        assert restored.function_aliases == {} and restored.unresolved_parse_incomplete
        serialized = FileCallGraph(function_aliases=malformed).to_dict()
        assert "function_aliases" not in serialized
        assert serialized["unresolved_parse_incomplete"] is True
        assert not serialized.get("unresolved_call_observations")
        assert FileCallGraph.from_dict(serialized).unresolved_parse_incomplete
        assert _estimate_call_graph_bytes(FileCallGraph(function_aliases=malformed)) > 1_000_000
    legacy = FileCallGraph.from_dict(FileCallGraph().to_dict())
    assert not legacy.unresolved_parse_incomplete and legacy.function_aliases == {}
    exact = FileCallGraph(function_aliases={f"A{i}": "leaf" for i in range(128)})
    assert len(FileCallGraph.from_dict(exact.to_dict()).function_aliases) == 128


def test_candidate_map_charges_non_ascii_names_in_payload_estimate():
    plain = FileCallGraph()
    named = FileCallGraph(function_aliases={"Ä" * 200: "é" * 200})
    assert _estimate_call_graph_bytes(named) > _estimate_call_graph_bytes(plain) + 800


def test_new_alias_field_does_not_shift_existing_positional_graph_arguments():
    # The first four legacy constructor values continue to mean imports,
    # calls, indirection, and getattr targets; alias storage is keyword-only.
    call = CallSite(1, ["leaf"], "main")
    graph = FileCallGraph({"os": "os"}, [call], {"opaque"}, {"literal"})
    assert graph.imports == {"os": "os"} and graph.calls == [call]
    assert graph.indirection == {"opaque"} and graph.getattr_targets == {"literal"}
    assert graph.function_aliases == {}


@pytest.mark.parametrize("payload", [
    {"A" * 262144: "leaf", "B" * 262144: "leaf"},
    {"ALIAS": "t" * 262144},
    {f"A{i}": "leaf" for i in range(129)},
])
def test_invalid_retained_alias_payload_saturates_budget_instead_of_hiding_resident_data(payload):
    graph = FileCallGraph(function_aliases=payload)
    resident_characters = sum(len(key) + len(value) for key, value in payload.items())
    assert _estimate_call_graph_bytes(graph) > resident_characters + 1_000_000
    serialized = graph.to_dict()
    assert "function_aliases" not in serialized
    assert serialized["unresolved_parse_incomplete"] is True
    assert not serialized.get("unresolved_call_observations")
