"""Current graph aliases require one physical source definition."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import _reach_cache as cache
from core.analysis import reachability as reach
from core.inventory import call_graph, extractors
from core.testing.reachability_state import isolated_reachability_caches


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    for module, relative in (
        (reach, "core/analysis/reachability.py"),
        (call_graph, "core/inventory/call_graph.py"),
        (extractors, "core/inventory/extractors.py"),
    ):
        assert Path(module.__file__).resolve() == root / relative
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_CURRENT_GRAPH_ROOT", "ANALYSIS_CURRENT_GRAPH_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial current-graph diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(reach.__file__).read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source_and_owned_caches(tmp_path, monkeypatch):
    _check_origin()
    monkeypatch.setattr(cache, "_CACHE_DIR", tmp_path / "owned-graph-cache")
    with isolated_reachability_caches():
        yield


def _python_file(path, source):
    items = [item.to_dict() for item in extractors.extract_items(path, "python", source)]
    graph = call_graph.extract_call_graph_python(source).to_dict()
    assert graph is not None
    assert items or not graph.get("functions"), "real declarations still require extracted units"
    return {"path": path, "language": "python", "items": items,
            "sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
            "call_graph": graph}


def _collision(other="src/pkg/worker.py", reverse=False):
    files = [
        _python_file("pkg/worker.py", 'def run():\n    return "root"\n'),
        _python_file(other, 'def run():\n    return "other"\n'),
    ]
    if reverse:
        files.reverse()
    files.append(_python_file("caller.py", "from pkg.worker import run\ndef entry():\n    run()\n"))
    return {"files": files}


@pytest.mark.parametrize("other", ["src/pkg/worker.py", "pkg/worker/__init__.py"])
@pytest.mark.parametrize("reverse", [False, True])
def test_qualified_collision_keeps_call_without_choosing_physical_unit(other, reverse):
    inventory = _collision(other, reverse)
    source = reach.InternalFunction("caller.py", "entry", 2)
    result = reach.callees_of(inventory, source)
    assert result.definitive == (reach.ExternalFunction("pkg.worker.run"),)
    for path in ("pkg/worker.py", other):
        target = reach.InternalFunction(path, "run", 1)
        assert source not in reach.callers_of(inventory, target).definitive
        assert reach.shortest_path(inventory, source, target) is None


@pytest.mark.parametrize("path", ["pkg/worker.py", "src/pkg/worker.py", "pkg/worker/__init__.py"])
def test_unique_source_alias_preserves_definitive_physical_call(path):
    inventory = {"files": [
        _python_file(path, "def run():\n    pass\n"),
        _python_file("caller.py", "from pkg.worker import run\ndef entry():\n    run()\n"),
    ]}
    source = reach.InternalFunction("caller.py", "entry", 2)
    target = reach.InternalFunction(path, "run", 1)
    assert reach.callees_of(inventory, source).definitive == (target,)
    assert reach.callers_of(inventory, target).definitive == (source,)
    assert reach.shortest_path(inventory, source, target) == (source, target)


def test_distinct_raw_src_spelling_survives_stripped_alias_collision():
    inventory = _collision()
    inventory["files"][-1] = _python_file(
        "caller.py", "from src.pkg.worker import run\ndef entry():\n    run()\n",
    )
    source = reach.InternalFunction("caller.py", "entry", 2)
    target = reach.InternalFunction("src/pkg/worker.py", "run", 1)
    assert reach.callees_of(inventory, source).definitive == (target,)


def test_reexport_does_not_restore_blocked_direct_alias():
    inventory = {"files": [
        _python_file("pkg/worker.py", "def run():\n    pass\n"),
        _python_file("pkg/worker/__init__.py", "def run():\n    pass\nfrom impl import helper as run\n"),
        _python_file("impl.py", "def helper():\n    pass\n"),
        _python_file("caller.py", "from pkg.worker import run\ndef entry():\n    run()\n"),
    ]}
    source = reach.InternalFunction("caller.py", "entry", 2)
    assert reach.callees_of(inventory, source).definitive == (reach.ExternalFunction("pkg.worker.run"),)


def test_ambiguous_dependency_cannot_seed_transitive_reexport():
    inventory = _collision()
    inventory["files"].extend([
        _python_file("pkg/__init__.py", "from pkg.worker import run as action\n"),
        _python_file("outer/__init__.py", "from pkg import action as exposed\n"),
    ])
    inventory["files"][2] = _python_file(
        "caller.py", "from outer import exposed\ndef entry():\n    exposed()\n",
    )
    source = reach.InternalFunction("caller.py", "entry", 2)
    assert reach.callees_of(inventory, source).definitive == (reach.ExternalFunction("outer.exposed"),)


def test_original_serialiser_legacy_first_winner_is_rebuilt():
    inventory = _collision()
    source = reach.InternalFunction("caller.py", "entry", 2)
    target = reach.InternalFunction("pkg/worker.py", "run", 1)
    index = reach._get_or_build_index(inventory, exclude_test_files=False)
    # Genuine production index classes/serializer, with the old first-winner
    # state explicitly retained. This models old cache output, not a second
    # source analyser or a security claim about arbitrary cache tampering.
    index.qualified_to_internal["pkg.worker.run"] = target
    index.forward[source] = {target}
    index.reverse[target] = {source}
    fingerprint = cache.compute_fingerprint(inventory)
    assert fingerprint is not None
    cache.save_index(fingerprint, index)
    saved = cache.load_index(fingerprint)
    assert saved is not None and saved.qualified_to_internal["pkg.worker.run"] == target
    # The existing helper owns cold in-memory LRUs by their native locks
    # and restores the outer test's bindings before its scope unwinds.
    with isolated_reachability_caches():
        assert reach.callees_of(inventory, source).definitive == (reach.ExternalFunction("pkg.worker.run"),)
        rebuilt = cache.load_index(fingerprint)
        assert rebuilt is not None and "pkg.worker.run" not in rebuilt.qualified_to_internal


def test_current_python_caller_span_body_proof_survives():
    inventory = {"files": [
        _python_file("pkg/worker.py", "def run():\n    pass\n"),
        _python_file("caller.py", "from pkg.worker import run\ndef entry():\n    pass\ndef entry():\n    run()\n"),
    ]}
    target = reach.InternalFunction("pkg/worker.py", "run", 1)
    first = reach.InternalFunction("caller.py", "entry", 2)
    second = reach.InternalFunction("caller.py", "entry", 4)
    assert target not in reach.callees_of(inventory, first).definitive
    assert reach.callees_of(inventory, second).definitive == (target,)


def test_current_import_root_negative_proof_survives():
    inventory = {"files": [
        _python_file("pkg/worker.py", "def run():\n    pass\n"),
        _python_file("caller.py", "import pkg.worker as target\ndef entry(target):\n    target.run()\n"),
    ]}
    source = reach.InternalFunction("caller.py", "entry", 2)
    observed = reach.callees_of(inventory, source).definitive
    assert reach.InternalFunction("pkg/worker.py", "run", 1) not in observed
    assert reach.ExternalFunction("pkg.worker.run") not in observed


def test_current_java_class_qualified_declaration_guards_survive():
    definitions = "package demo;\nclass A { static void leaf() {} }\nclass B { static void leaf() {} }\n"
    caller = "import static demo.B.leaf;\nclass Caller { static void entry() { leaf(); } }\n"
    files = []
    for path, source in (("demo/Pair.java", definitions), ("Caller.java", caller)):
        graph = call_graph.extract_call_graph_java(source).to_dict()
        items = [item.to_dict() for item in extractors.extract_items(path, "java", source)]
        assert graph["classes"] and items, "authentic retained Java grammar required"
        files.append({"path": path, "language": "java", "items": items, "call_graph": graph,
                      "sha256": hashlib.sha256(source.encode("ascii")).hexdigest()})
    inventory = {"files": files}
    source = reach.InternalFunction("Caller.java", "entry", 2)
    target = reach.InternalFunction("demo/Pair.java", "leaf", 3)
    assert reach.callees_of(inventory, source).definitive == (target,)
    assert reach.InternalFunction("demo/Pair.java", "leaf", 2) not in reach.callees_of(inventory, source).definitive


def test_optional_origin_pins_absent(monkeypatch):
    monkeypatch.delenv("ANALYSIS_CURRENT_GRAPH_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_CURRENT_GRAPH_SHA256", raising=False)
    _check_origin()


@pytest.mark.parametrize("missing", ["ANALYSIS_CURRENT_GRAPH_ROOT", "ANALYSIS_CURRENT_GRAPH_SHA256"])
def test_partial_origin_pins_refuse(monkeypatch, missing):
    monkeypatch.setenv("ANALYSIS_CURRENT_GRAPH_ROOT", str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv("ANALYSIS_CURRENT_GRAPH_SHA256", "0" * 64)
    monkeypatch.delenv(missing)
    with pytest.raises(AssertionError, match="partial current-graph"):
        _check_origin()


