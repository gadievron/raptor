"""Imported classes must use the existing bounded inherited-method lookup."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.analysis import package_callgraph as package
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor

_PIN_NAMES = ("ANALYSIS_PACKAGE_EXPECTED_ROOT", "ANALYSIS_PACKAGE_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(package.__file__).resolve()
    assert actual == root / "core/analysis/package_callgraph.py"
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value is not None for value in pins), "partial package diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    return {"path": str(actual), "sha256": hashlib.sha256(actual.read_bytes()).hexdigest()}


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _build(sources):
    inventory = {"files": [
        {"path": path, "language": "python",
         "items": [item.to_dict() for item in PythonExtractor().extract(path, source)],
         "call_graph": extract_call_graph_python(source).to_dict()}
        for path, source in sources.items()
    ]}
    original = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == original
    restored = package.PackageCallGraph.from_dict(graph.to_dict())
    assert restored.edges == graph.edges
    assert restored.unresolved_calls == graph.unresolved_calls
    return graph


def _edges(graph, target):
    nodes = {node.node_id: node for node in graph.nodes}
    return [(nodes[edge.src], nodes[edge.dst], edge) for edge in graph.edges
            if nodes[edge.dst].name == target]


def _sources(style, split_base):
    base = "class Base:\n    @staticmethod\n    def work():\n        return 1\n"
    if split_base:
        sources = {"pkg/base.py": base,
                   "pkg/impl.py": "from .base import Base\nclass Derived(Base):\n    pass\n"}
        target_file = "pkg/base.py"
    else:
        sources = {"pkg/impl.py": base + "class Derived(Base):\n    pass\n"}
        target_file = "pkg/impl.py"
    consumer = {
        "class-alias": "from pkg.impl import Derived as D\ndef caller():\n    D.work()\n",
        "module-alias": "import pkg.impl as impl\ndef caller():\n    impl.Derived.work()\n",
        "relative-class": "from .impl import Derived\ndef caller():\n    Derived.work()\n",
        "package-reexport": "from pkg import PublicDerived\ndef caller():\n    PublicDerived.work()\n",
    }[style]
    if style == "package-reexport":
        sources["pkg/__init__.py"] = "from .impl import Derived as PublicDerived\n"
    sources["pkg/consumer.py"] = consumer
    return sources, target_file


@pytest.mark.parametrize("style", ["class-alias", "module-alias", "relative-class", "package-reexport"])
@pytest.mark.parametrize("split_base", [False, True], ids=["same-file-base", "cross-file-base"])
def test_imported_subclass_method_reaches_original_base(style, split_base):
    sources, target_file = _sources(style, split_base)
    graph = _build(sources)
    edges = _edges(graph, "Base.work")
    assert len(edges) == 1
    caller, target, edge = edges[0]
    assert (caller.file_path, caller.name, caller.line) == ("pkg/consumer.py", "caller", 2)
    assert target.file_path == target_file
    assert edge.lines == (3,)
    assert edge.tier == package.TIER_RESOLVED_CONVENTION
    assert edge.kind == package.KIND_METHOD_CALL
    assert not any(site.file_path == "pkg/consumer.py" for site in graph.unresolved_calls)


def test_direct_imported_override_keeps_static_target():
    graph = _build({
        "pkg/impl.py": "class Base:\n    def work(self): pass\nclass Derived(Base):\n    @staticmethod\n    def work(): return 2\n",
        "pkg/consumer.py": "from pkg.impl import Derived\ndef caller():\n    Derived.work()\n",
    })
    edges = _edges(graph, "Derived.work")
    assert len(edges) == 1 and edges[0][2].tier == package.TIER_RESOLVED_STATIC
    assert not _edges(graph, "Base.work")


def test_same_file_inherited_method_stays_convention():
    graph = _build({"pkg/impl.py": "class Base:\n    @staticmethod\n    def work(): return 1\nclass Derived(Base):\n    pass\ndef caller():\n    Derived.work()\n"})
    edges = _edges(graph, "Base.work")
    assert len(edges) == 1 and edges[0][0].name == "caller"
    assert edges[0][2].tier == package.TIER_RESOLVED_CONVENTION


def test_imported_constructor_still_resolves_inherited_init():
    graph = _build({
        "pkg/impl.py": "class Base:\n    def __init__(self): pass\nclass Derived(Base):\n    pass\n",
        "pkg/consumer.py": "from pkg.impl import Derived\ndef caller():\n    Derived()\n",
    })
    edges = _edges(graph, "Base.__init__")
    assert len(edges) == 1
    assert edges[0][2].kind == package.KIND_CONSTRUCTOR
    assert edges[0][2].tier == package.TIER_RESOLVED_CONVENTION


def test_missing_inherited_method_remains_explicitly_unknown():
    sources, _ = _sources("class-alias", True)
    sources["pkg/consumer.py"] = "from pkg.impl import Derived as D\ndef caller():\n    D.missing()\n"
    graph = _build(sources)
    assert not _edges(graph, "Base.work")
    assert any(site.file_path == "pkg/consumer.py" and site.line == 3
               for site in graph.unresolved_calls)


def test_external_class_prefix_does_not_bind_same_package_namesake():
    sources, _ = _sources("class-alias", True)
    sources["pkg/consumer.py"] = "from elsewhere import Derived as D\ndef caller():\n    D.work()\n"
    graph = _build(sources)
    assert not _edges(graph, "Base.work")
    assert any(site.target == "elsewhere.Derived.work" for site in graph.external_calls)


def test_cyclic_unknown_bases_do_not_manufacture_method():
    graph = _build({
        "pkg/impl.py": "class Left(Right):\n    pass\nclass Right(Left):\n    pass\n",
        "pkg/consumer.py": "from pkg.impl import Left\ndef caller():\n    Left.missing()\n",
    })
    assert not any(node.name.endswith(".missing") for node in graph.nodes)
    assert any(site.line == 3 for site in graph.unresolved_calls)


def test_base_walk_limit_still_refuses_partial_identity(monkeypatch):
    monkeypatch.setattr(package, "_MAX_BASE_WALK", 1)
    sources, _ = _sources("class-alias", True)
    graph = _build(sources)
    assert not _edges(graph, "Base.work")
    assert any(site.line == 3 for site in graph.unresolved_calls)


@pytest.mark.parametrize("supplied", _PIN_NAMES)
def test_partial_diagnostic_pins_refuse(monkeypatch, supplied):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(supplied, "incomplete")
    with pytest.raises(AssertionError, match="partial package diagnostic pins"):
        _origin()


def test_absent_diagnostic_pins_is_normal_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _origin()


def test_actual_production_origin_receipt(tmp_path):
    (tmp_path / "actual-module-origin.json").write_text(json.dumps(_origin(), indent=2))
