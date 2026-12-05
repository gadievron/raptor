"""Import declarations do not establish structural call edges."""

import functools

import pytest

from core.dataflow import structural_validator as sv
from core.inventory.call_graph import CallSite, FileCallGraph
from core.testing.module_state import isolated_module_state


@pytest.fixture(autouse=True)
def _private_function_span_memo():
    original = sv._extract_functions_cached
    private = functools.lru_cache(**original.cache_parameters())(original.__wrapped__)
    with isolated_module_state(sv, {"_extract_functions_cached": private}):
        yield


@pytest.mark.parametrize("calls,target", [
    ([], "callee.helper"),
    ([CallSite(line=8, chain=["imported"], caller="other")], "callee.helper"),
    ([CallSite(line=4, chain=["imported", "unrelated"], caller="handler")], "callee.helper"),
    ([CallSite(line=4, chain=["imported"], caller="handler")], "helper.unrelated"),
])
def test_import_binding_without_matching_caller_invocation_is_unresolved(calls, target):
    graph = FileCallGraph(imports={"imported": target}, calls=calls)
    found, indirect = sv._check_call_link("handler", "helper", graph, cross_file=True)
    assert found is None
    assert not indirect


def test_observed_bare_alias_call_binds_imported_target():
    graph = FileCallGraph(
        imports={"imported": "callee.helper"},
        calls=[CallSite(line=4, chain=["imported"], caller="handler")],
    )
    found, indirect = sv._check_call_link("handler", "helper", graph, cross_file=True)
    assert found is True
    assert not indirect


@pytest.mark.parametrize("body,following,expected", [
    ("return value", "", "inconclusive"),
    ("return value", "\ndef other(value):\n    return imported(value)\n", "inconclusive"),
    ("return imported(value)", "", "confirmed"),
])
def test_actual_python_source_distinguishes_import_and_call(tmp_path, body, following, expected):
    caller = (
        "from callee import helper as imported\n\n"
        f"def handler(value):\n    {body}\n{following}"
    )
    (tmp_path / "caller.py").write_text(caller)
    (tmp_path / "callee.py").write_text("def helper(value):\n    return value\n")
    graph = sv._extract_graph(caller, "python")
    assert graph is not None
    assert graph.imports.get("imported") == "callee.helper"
    result = sv.validate_structurally({
        "source": {"file": "caller.py", "line": 4},
        "sink": {"file": "callee.py", "line": 2},
    }, tmp_path, language="python")
    assert result.verdict == expected
    assert not result.refuted
    assert result.evidence[0].get("call_link_to_next") is (
        True if expected == "confirmed" else None
    )
