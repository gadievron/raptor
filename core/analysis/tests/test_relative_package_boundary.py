"""Relative-import call identities require a source-backed package boundary."""

import copy
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import package_callgraph as package
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor

_PINS = ("ANALYSIS_PACKAGE_EXPECTED_ROOT", "ANALYSIS_PACKAGE_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(package.__file__).resolve()
    assert actual == root / "core/analysis/package_callgraph.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty package diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _source(module, scoped, name="run", call="run()"):
    statement = f"from {module} import {name}"
    if scoped:
        return f"def caller():\n    {statement}\n    {call}\n"
    return f"{statement}\ndef caller():\n    {call}\n"


def _build(path, source, target_path="worker.py"):
    def record(file_path, content):
        graph = extract_call_graph_python(content).to_dict()
        items = [item.to_dict() for item in PythonExtractor().extract(file_path, content)]
        return {"path": file_path, "language": "python", "items": items,
                "call_graph": graph}

    caller_record = record(path, source)
    raw_calls = caller_record["call_graph"]["calls"]
    assert len(raw_calls) == 1
    assert raw_calls[0]["caller"] == "caller"
    expected_chain = source.splitlines()[-1].strip().removesuffix("()").split(".")
    assert raw_calls[0]["chain"] == expected_chain
    inventory = {"files": [caller_record, record(target_path, "def run():\n    pass\n")]}
    original = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == original
    restored = package.PackageCallGraph.from_dict(graph.to_dict())
    assert restored.edges == graph.edges
    assert restored.unresolved_calls == graph.unresolved_calls
    return graph


def _assert_exact_edge(graph, caller_path, target_path):
    assert not graph.unresolved_calls
    assert len(graph.edges) == 1
    edge = graph.edges[0]
    nodes = {node.node_id: node for node in graph.nodes}
    caller, target = nodes[edge.src], nodes[edge.dst]
    assert (caller.file_path, caller.name) == (caller_path, "caller")
    assert (target.file_path, target.name, target.line) == (target_path, "run", 1)
    assert edge.lines == (3,)
    assert edge.tier == package.TIER_RESOLVED_STATIC
    assert edge.kind == package.KIND_CALL


def _assert_unknown(graph, path, chain=("run",)):
    assert graph.edges == ()
    assert len(graph.unresolved_calls) == 1
    call = graph.unresolved_calls[0]
    assert call.file_path == path
    assert call.line == 3
    assert call.chain == chain
    assert call.reason == package.REASON_UNKNOWN_NAME
    caller = next(node for node in graph.nodes if node.node_id == call.caller)
    assert (caller.file_path, caller.name) == (path, "caller")


@pytest.mark.parametrize("scoped", [False, True], ids=["module-import", "local-import"])
@pytest.mark.parametrize("path,module", [
    ("caller.py", ".worker"),
    ("pkg/caller.py", "..worker"),
    ("pkg/sub/caller.py", "...worker"),
    ("pkg/__init__.py", "..worker"),
    ("__init__.py", ".worker"),
    ("pkg/sub/__init__.py", "...worker"),
])
def test_invalid_relative_context_cannot_borrow_root_worker(path, module, scoped):
    graph = _build(path, _source(module, scoped))
    _assert_unknown(graph, path)


@pytest.mark.parametrize("scoped", [False, True], ids=["module-import", "local-import"])
@pytest.mark.parametrize("path,module,target", [
    ("pkg/caller.py", ".worker", "pkg/worker.py"),
    ("pkg/sub/caller.py", "..worker", "pkg/worker.py"),
    ("pkg/sub/__init__.py", "..worker", "pkg/worker.py"),
    ("pkg/__init__.py", ".worker", "pkg/worker.py"),
    ("pkg/sub/caller.py", ".worker", "pkg/sub/worker.py"),
    ("pkg/deep/sub/caller.py", "...worker", "pkg/worker.py"),
])
def test_valid_relative_context_keeps_exact_owner(path, module, target, scoped):
    graph = _build(path, _source(module, scoped), target)
    # The original producer deliberately refuses function-local relative imports.
    if scoped:
        _assert_unknown(graph, path)
        return
    _assert_exact_edge(graph, path, target)


@pytest.mark.parametrize("scoped", [False, True])
@pytest.mark.parametrize("valid", [False, True])
def test_relative_module_object_obeys_same_package_boundary(scoped, valid):
    path = "pkg/caller.py" if valid else "caller.py"
    target = "pkg/worker.py" if valid else "worker.py"
    graph = _build(path, _source(".", scoped, name="worker", call="worker.run()"), target)
    if valid and not scoped:
        _assert_exact_edge(graph, path, target)
    else:
        _assert_unknown(graph, path, ("worker", "run"))


@pytest.mark.parametrize("scoped", [False, True])
@pytest.mark.parametrize("path", ["caller.py", "pkg/caller.py"])
def test_absolute_import_can_still_name_root_worker(scoped, path):
    graph = _build(path, _source("worker", scoped))
    _assert_exact_edge(graph, path, "worker.py")


def test_unrelated_local_bare_binding_is_unchanged():
    source = "def run():\n    pass\ndef caller():\n    run()\n"
    graph = _build("caller.py", source)
    assert not graph.unresolved_calls
    assert len(graph.edges) == 1
    edge = graph.edges[0]
    nodes = {node.node_id: node for node in graph.nodes}
    assert (nodes[edge.src].name, nodes[edge.dst].file_path, nodes[edge.dst].name) == (
        "caller", "caller.py", "run")
    assert edge.lines == (4,)
    assert edge.tier == package.TIER_RESOLVED_STATIC


@pytest.mark.parametrize("scoped", [False, True])
@pytest.mark.parametrize("valid", [False, True])
def test_relative_alias_keeps_original_name_and_boundary(scoped, valid):
    path = "pkg/caller.py" if valid else "caller.py"
    target = "pkg/worker.py" if valid else "worker.py"
    graph = _build(path, _source(".worker", scoped, name="run as invoke", call="invoke()"),
                   target)
    if valid and not scoped:
        _assert_exact_edge(graph, path, target)
    else:
        _assert_unknown(graph, path, ("invoke",))


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("which,value", [(0, None), (1, None), (0, ""), (1, "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(package.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
