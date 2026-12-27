"""Joined unheld source facts retain eager and deferred identities together."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph, extractors, lookup, module_load_abort, sink_discovery


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    for module, relative in (
        (call_graph, "core/inventory/call_graph.py"),
        (extractors, "core/inventory/extractors.py"),
        (lookup, "core/inventory/lookup.py"),
        (module_load_abort, "core/inventory/module_load_abort.py"),
        (sink_discovery, "core/inventory/sink_discovery.py"),
    ):
        assert Path(module.__file__).resolve() == root / relative
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_JOINED_UNHELD_ROOT", "ANALYSIS_JOINED_UNHELD_EXTRACTOR_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial joined-source diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(extractors.__file__).read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source_modules():
    _check_origin()


def test_joined_eager_deferred_source_identity_flows_through_original_apis():
    source = ("import subprocess as sp\n"
              "lambda: sp.run('deferred')\n"
              "def entry(value):\n"
              "    sp.run(value)\n"
              "entry('eager')\n"
              "raise RuntimeError('stop')\n")
    # These are original source-analysis APIs, not imports or execution of source.
    items = extractors.PythonExtractor().extract("sample.py", source)
    rows = [item.to_dict() for item in items]
    graph = call_graph.extract_call_graph_python(source)
    graph_before = copy.deepcopy(graph.to_dict())
    abort = module_load_abort.detect_module_load_abort("python", source)
    sinks = sink_discovery.discover_sinks({"sample.py": graph})
    inventory = {"files": [{"path": "sample.py", "items": rows,
                             "sha256": hashlib.sha256(source.encode()).hexdigest()}]}
    inventory_before = copy.deepcopy(inventory)
    function = lookup.lookup_function(inventory, "sample.py", 4)

    assert [(item.name, item.line_start, item.line_end)
            for item in items if item.kind == extractors.KIND_TOP_LEVEL] == [
                ("top_level:5", 5, 5)]
    assert [(row["line"], row["import_target"])
            for row in graph.scoped_import_calls if row["line"] in (2, 4)] == [
                (2, ""), (4, "subprocess.run")]
    assert abort is None  # entry already has an eager call before the later abort.
    assert [(row.file, row.function, row.line, row.target)
            for row in sinks.direct_sinks] == [("sample.py", "entry", 4, "subprocess.run")]
    assert sinks.dangerous_target_counts == {"subprocess.run": 1}
    assert function is not None
    assert (function["name"], function["line_start"], function["line_end"]) == ("entry", 3, 4)
    assert graph.to_dict() == graph_before
    assert inventory == inventory_before
