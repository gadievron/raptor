"""Direct local relative imports keep identity under a proven package context."""

import copy
import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import package_callgraph as package
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor

_PINS = ("ANALYSIS_LOCAL_RELATIVE_ROOT", "ANALYSIS_LOCAL_RELATIVE_PRODUCER_SHA",
         "ANALYSIS_LOCAL_RELATIVE_CONSUMER_SHA")


def _origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(module.__file__).resolve() for module in (inventory, package)]
    assert actual == [root / "core/inventory/call_graph.py",
                      root / "core/analysis/package_callgraph.py"]
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty local-relative diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(path.read_bytes()).hexdigest() for path in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_modules():
    _origins()


def _function(body, asynchronous=""):
    return asynchronous + "def caller(replacement=None, condition=False):\n" + "".join(
        "    " + line + "\n" for line in body.splitlines())


def _build(source, path="pkg/caller.py", target="pkg/worker.py", extra=(), wire_edit=None):
    def record(file_path, content):
        raw = inventory.extract_call_graph_python(content)
        wire = raw.to_dict()
        assert inventory.FileCallGraph.from_dict(wire).to_dict() == wire
        return raw, {"path": file_path, "language": "python",
                     "items": [item.to_dict() for item in PythonExtractor().extract(file_path, content)],
                     "call_graph": wire}

    raw, main = record(path, source)
    if wire_edit:
        wire_edit(main["call_graph"])
    files = [main, record(target, "def run():\n    pass\n")[1]]
    files.extend(record(p, text)[1] for p, text in extra)
    document = {"files": files}
    before = copy.deepcopy(document)
    graph = package.build_package_callgraph(document)
    assert document == before
    restored = package.PackageCallGraph.from_dict(graph.to_dict())
    assert restored.edges == graph.edges
    assert restored.unresolved_calls == graph.unresolved_calls
    return raw, graph


def _site(raw, chain=("run",)):
    sites = [call for call in raw.calls if tuple(call.chain) == chain]
    assert len(sites) == 1
    return sites[0]


def _exact(raw, graph, target="pkg/worker.py", chain=("run",), caller_path="pkg/caller.py"):
    site = _site(raw, chain)
    nodes = {node.node_id: node for node in graph.nodes}
    edges = [edge for edge in graph.edges if site.line in edge.lines]
    assert len(edges) == 1
    edge = edges[0]
    assert nodes[edge.src].file_path == caller_path
    assert (nodes[edge.src].name, nodes[edge.dst].file_path,
            nodes[edge.dst].name, nodes[edge.dst].line) == ("caller", target, "run", 1)
    assert edge.lines == (site.line,)
    assert edge.tier == package.TIER_RESOLVED_STATIC
    assert edge.kind == package.KIND_CALL
    assert not [call for call in graph.unresolved_calls if call.line == site.line]


def _unknown(raw, graph, chain=("run",), path="pkg/caller.py"):
    site = _site(raw, chain)
    assert not [edge for edge in graph.edges if site.line in edge.lines]
    calls = [call for call in graph.unresolved_calls if call.line == site.line and call.chain == chain]
    assert len(calls) == 1
    assert calls[0].file_path == path
    assert calls[0].reason == package.REASON_UNKNOWN_NAME
    assert calls[0].caller is not None
    assert site.chain == list(chain)


@pytest.mark.parametrize("asynchronous", ["", "async "], ids=["sync", "async"])
@pytest.mark.parametrize("path,module,target", [
    ("pkg/caller.py", ".worker", "pkg/worker.py"),
    ("pkg/sub/caller.py", "..worker", "pkg/worker.py"),
    ("pkg/__init__.py", ".worker", "pkg/worker.py"),
    ("pkg/sub/__init__.py", "..worker", "pkg/worker.py"),
    ("pkg/sub/caller.py", ".worker", "pkg/sub/worker.py"),
    ("pkg/deep/sub/caller.py", "...worker", "pkg/worker.py"),
])
def test_original_package_api_recovers_direct_local_relative_callee(path, module, target, asynchronous):
    raw, graph = _build(_function(f"from {module} import run\nrun()", asynchronous), path, target)
    _exact(raw, graph, target, caller_path=path)
    site = _site(raw)
    row = next(row for row in raw.scoped_import_calls if row["line"] == site.line)
    assert row["import_target"] == module + ".run"
    assert row.get("binding_kind", "import") == "import"
    assert raw.scoped_import_receipt["version"] == 1
    assert site.caller == "caller"


@pytest.mark.parametrize("path,module,target", [
    ("pkg/caller.py", ".", "pkg/worker.py"),
    ("pkg/sub/caller.py", "..", "pkg/worker.py"),
])
@pytest.mark.parametrize("alias,call", [("worker", "worker.run()"),
                                       ("worker as local", "local.run()")])
def test_direct_relative_module_object_uses_original_package_context(path, module, target, alias, call):
    raw, graph = _build(_function(f"from {module} import {alias}\n{call}"), path, target)
    _exact(raw, graph, target, tuple(call.removesuffix("()").split(".")), path)


def test_sibling_local_relative_imports_keep_separate_targets():
    source = ("def left():\n    from .a import run\n    run()\n"
              "def right():\n    from .b import run\n    run()\n")
    raw, graph = _build(source, target="pkg/a.py", extra=[("pkg/b.py", "def run():\n    pass\n")])
    assert len(raw.calls) == 2
    nodes = {node.node_id: node for node in graph.nodes}
    assert {(nodes[e.src].name, nodes[e.dst].file_path, e.tier, e.lines) for e in graph.edges} == {
        ("left", "pkg/a.py", package.TIER_RESOLVED_STATIC, (3,)),
        ("right", "pkg/b.py", package.TIER_RESOLVED_STATIC, (6,)),
    }
    assert not graph.unresolved_calls


@pytest.mark.parametrize("outside_first", [False, True])
def test_local_relative_binding_does_not_leak_to_unimported_sibling(outside_first):
    owner = "def caller():\n    from .worker import run\n    run()\n"
    outside = "def outside():\n    run()\n"
    raw, graph = _build(outside + owner if outside_first else owner + outside)
    assert len(raw.calls) == 2
    nodes = {node.node_id: node for node in graph.nodes}
    assert len(graph.edges) == 1
    edge = graph.edges[0]
    assert (nodes[edge.src].name, nodes[edge.dst].file_path, nodes[edge.dst].name) == (
        "caller", "pkg/worker.py", "run")
    assert edge.tier == package.TIER_RESOLVED_STATIC
    assert len(graph.unresolved_calls) == 1
    unknown = graph.unresolved_calls[0]
    assert nodes[unknown.caller].name == "outside"
    assert unknown.chain == ("run",)
    assert unknown.reason == package.REASON_UNKNOWN_NAME


@pytest.mark.parametrize("path,module", [("caller.py", ".worker"),
                                         ("pkg/caller.py", "..worker"),
                                         ("pkg/__init__.py", "..worker"),
                                         ("pkg/sub/caller.py", "...worker")])
def test_invalid_relative_context_still_cannot_borrow_root_worker(path, module):
    raw, graph = _build(_function(f"from {module} import run\nrun()"), path, "worker.py")
    _unknown(raw, graph, path=path)


@pytest.mark.parametrize("body,chain", [
    ("from .worker import run\nrun = replacement\nrun()", ("run",)),
    ("from .worker import run\ndel run\nrun()", ("run",)),
    ("if condition:\n    from .worker import run\nrun()", ("run",)),
    ("try:\n    from .worker import run\nexcept ImportError:\n    pass\nrun()", ("run",)),
    ("from .worker import *\nrun()", ("run",)),
    ("from .worker import run\nlocals()\nrun()", ("run",)),
    ("global run\nfrom .worker import run\nrun()", ("run",)),
    ("from .worker import run\ncallback = run\ncallback()", ("callback",)),
    ("from .worker import run\nif condition:\n    run = replacement\nrun()", ("run",)),
    ("from .worker import run\nrun.__dict__['changed'] = True\nrun()", ("run",)),
])
def test_uncertain_bindings_and_relative_function_copies_stay_unknown(body, chain):
    raw, graph = _build(_function(body))
    _unknown(raw, graph, chain)
    assert not [row for row in raw.scoped_import_calls
                if row.get("binding_kind") == "function_copy" and row["import_target"].startswith(".")]


@pytest.mark.parametrize("source", [
    "from .worker import run\ndef caller(run):\n    run()\n",
    "def outer():\n    run = None\n    def caller():\n        nonlocal run\n        from .worker import run\n        run()\n",
    "def caller():\n    from .worker import run\n    def inner():\n        run()\n",
])
def test_parameter_nonlocal_and_deeper_closure_bindings_remain_unknown(source):
    raw, graph = _build(source)
    _unknown(raw, graph)


@pytest.mark.parametrize("header", ["def inner(value=run()):\n    pass",
                                    "def inner(value: run()):\n    pass",
                                    "@run()\ndef inner():\n    pass"])
def test_unproved_nested_named_headers_do_not_gain_import_precision(header):
    raw, graph = _build(_function("from .worker import run\n" + header))
    if header == "@run()\ndef inner():\n    pass":
        # Decorators are visited in the enclosing frame before pushing inner.
        _exact(raw, graph)
        site = _site(raw)
        assert (site.caller, site.line) == ("caller", 3)
        row = next(row for row in raw.scoped_import_calls if row["line"] == 3)
        assert row["import_target"] == ".worker.run"
    else:
        _unknown(raw, graph)


@pytest.mark.parametrize("kind", ["partial", "oversized"])
def test_partial_or_oversized_relative_facts_preserve_raw_call_and_unknown(kind):
    def edit(wire):
        if kind == "partial":
            wire["scoped_import_calls"] = []
        else:
            wire["scoped_import_calls"][0]["import_target"] = "." * 4097 + "worker.run"

    raw, graph = _build(_function("from .worker import run\nrun()"), wire_edit=edit)
    _unknown(raw, graph)
    assert _site(raw).chain == ["run"]


def test_module_relative_import_positive_is_unchanged():
    raw, graph = _build("from .worker import run\ndef caller():\n    run()\n")
    _exact(raw, graph)


@pytest.mark.parametrize("alias,call", [("run", "run()"), ("run as invoke", "invoke()")])
def test_absolute_local_import_positive_is_unchanged(alias, call):
    raw, graph = _build(_function(f"from pkg.worker import {alias}\n{call}"))
    _exact(raw, graph, chain=(call.removesuffix("()"),))


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origins()


@pytest.mark.parametrize("which,value", [(0, None), (1, None), (2, None),
                                        (0, ""), (1, ""), (2, "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(inventory.__file__).read_bytes()).hexdigest())
    monkeypatch.setenv(_PINS[2], hashlib.sha256(Path(package.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origins()
