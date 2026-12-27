"""Sink identity follows validated per-call imports, never raw alias spelling."""

import copy

import pytest

from core.inventory.call_graph import CallSite, FileCallGraph
from core.inventory.sink_discovery import discover_sinks


def _graph(chain: tuple[str, ...] = ("sp", "run"),
           target: str = "subprocess.run") -> FileCallGraph:
    return FileCallGraph(
        imports={"sp": "subprocess"},
        calls=[CallSite(line=4, chain=list(chain), caller="entry")],
        indirection=set(),
        scoped_import_calls=[{
            "call_index": 0, "line": 4, "chain": list(chain),
            "caller": "entry", "import_target": target,
        }],
        scoped_import_receipt={"version": 1, "count": 1},
    )


def test_direct_import_alias_is_classified_without_mutating_graph() -> None:
    graph = _graph()
    before = copy.deepcopy(graph.to_dict())
    result = discover_sinks({"sample.py": graph})
    assert [(s.function, s.line, s.target) for s in result.direct_sinks] == [
        ("entry", 4, "subprocess.run")]
    assert result.dangerous_target_counts == {"subprocess.run": 1}
    assert graph.to_dict() == before


@pytest.mark.parametrize("mode", [
    "missing_receipt", "bad_version", "bad_count", "loss", "duplicate",
    "wrong_line", "wrong_chain", "wrong_caller", "boolean_index", "bad_target",
])
def test_incomplete_or_mismatched_imports_cannot_restore_raw_identity(mode: str) -> None:
    graph = _graph(("subprocess", "run"))
    assert graph.scoped_import_receipt is not None
    if mode == "missing_receipt":
        graph.scoped_import_receipt = None
    elif mode == "bad_version":
        graph.scoped_import_receipt["version"] = 99
    elif mode == "bad_count":
        graph.scoped_import_receipt["count"] = 2
    elif mode == "loss":
        graph.scoped_import_loss = True
    elif mode == "duplicate":
        graph.scoped_import_calls.append(copy.deepcopy(graph.scoped_import_calls[0]))
        graph.scoped_import_receipt["count"] = 2
    elif mode == "wrong_line":
        graph.scoped_import_calls[0]["line"] = 5
    elif mode == "wrong_chain":
        graph.scoped_import_calls[0]["chain"] = ["other", "run"]
    elif mode == "wrong_caller":
        graph.scoped_import_calls[0]["caller"] = "other"
    elif mode == "boolean_index":
        graph.scoped_import_calls[0]["call_index"] = False
    elif mode == "bad_target":
        graph.scoped_import_calls[0]["import_target"] = "subprocess.run()"
    result = discover_sinks({"sample.py": graph})
    assert result.direct_sinks == []
    assert result.unreachable_eligible is not None
    assert not result.unreachable_eligible[("sample.py", "entry")].eligible


@pytest.mark.parametrize("target", ["", ".subprocess.run"])
def test_unknown_or_relative_binding_does_not_invent_absolute_sink(target: str) -> None:
    result = discover_sinks({"sample.py": _graph(("subprocess", "run"), target)})
    assert result.direct_sinks == []
    assert result.unreachable_eligible is not None
    assert not result.unreachable_eligible[("sample.py", "entry")].eligible


def test_function_copy_requires_a_separate_consumer_proof() -> None:
    graph = _graph(("copied",))
    graph.scoped_import_calls[0]["binding_kind"] = "function_copy"
    graph.scoped_import_receipt = {"version": 2, "count": 1, "copy_count": 1}
    result = discover_sinks({"sample.py": graph})
    assert result.direct_sinks == []
    assert result.unreachable_eligible is not None
    assert not result.unreachable_eligible[("sample.py", "entry")].eligible


def test_version_two_direct_import_is_independent_of_unproved_copy() -> None:
    graph = _graph()
    graph.scoped_import_calls[0]["binding_kind"] = "import"
    graph.calls.append(CallSite(line=5, chain=["copied"], caller="other"))
    graph.scoped_import_calls.append({
        "call_index": 1, "line": 5, "chain": ["copied"], "caller": "other",
        "import_target": "subprocess.run", "binding_kind": "function_copy",
    })
    graph.scoped_import_receipt = {"version": 2, "count": 2, "copy_count": 1}
    result = discover_sinks({"sample.py": graph})
    assert [(s.function, s.target) for s in result.direct_sinks] == [
        ("entry", "subprocess.run")]
    assert result.unreachable_eligible is not None
    assert not result.unreachable_eligible[("sample.py", "other")].eligible


@pytest.mark.parametrize("file,chain,target", [
    ("legacy.py", ("subprocess", "run"), "subprocess.run"),
    ("legacy.c", ("system",), "system"),
])
def test_graph_without_scoped_channel_keeps_legacy_classification(
    file: str, chain: tuple[str, ...], target: str,
) -> None:
    graph = FileCallGraph(imports={}, calls=[
        CallSite(line=4, chain=list(chain), caller="entry")], indirection=set())
    result = discover_sinks({file: graph})
    assert [(s.function, s.target) for s in result.direct_sinks] == [("entry", target)]


@pytest.mark.parametrize("missing_receipt", [False, True])
def test_unknown_import_blocks_resolved_callers_across_files(missing_receipt: bool) -> None:
    unknown = _graph(target="")
    if missing_receipt:
        unknown.scoped_import_receipt = None
    caller = FileCallGraph(
        imports={"entry": "sample.entry"},
        calls=[CallSite(line=3, chain=["entry"], caller="outer")], indirection=set())
    ancestor = FileCallGraph(
        imports={"outer": "consumer.outer"},
        calls=[CallSite(line=2, chain=["outer"], caller="top")], indirection=set())
    result = discover_sinks({
        "sample.py": unknown, "consumer.py": caller, "ancestor.py": ancestor,
    })
    assert result.direct_sinks == []
    assert result.unreachable_eligible is not None
    assert not result.unreachable_eligible[("sample.py", "entry")].eligible
    assert not result.unreachable_eligible[("consumer.py", "outer")].eligible
    assert not result.unreachable_eligible[("ancestor.py", "top")].eligible


@pytest.mark.parametrize("mode", [
    "unbound_receiver", "named_receiver", "receiver_parameter", "typed_receiver",
    "parse_error", "partial_parse",
])
def test_other_explicit_call_uncertainty_cannot_gain_import_identity(mode: str) -> None:
    graph = _graph(("subprocess", "run"))
    if mode == "unbound_receiver":
        graph.calls[0].receiver_unbound = True
    elif mode == "named_receiver":
        graph.calls[0].receiver_class = "Alias"
    elif mode == "receiver_parameter":
        graph.calls[0].receiver_parameter = "value"
    elif mode == "typed_receiver":
        graph.calls[0].receiver_type = "Alias"
    elif mode == "parse_error":
        graph.parse_errors = True
    elif mode == "partial_parse":
        graph.unresolved_parse_incomplete = True
    result = discover_sinks({"sample.py": graph})
    assert result.direct_sinks == []
    assert result.unreachable_eligible is not None
    assert not result.unreachable_eligible[("sample.py", "entry")].eligible
