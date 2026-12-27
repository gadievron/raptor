"""Java receiver-type facts stop at their local declaration's block."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
from core.inventory import call_graph as producer

import pytest

from core.inventory.call_graph import (
    FileCallGraph, extract_call_graph_java, load_call_graphs,
)


_PREFIX = (
    "class A { void run() {} }\n"
    "class B { void run() {} }\n"
    "class C {\n"
    "    A item;\n"
)
_CASES = [
    (
        "    void caller() {\n"
        "        {\n"
        "            B item = new B();\n"
        "            item.run();\n"
        "        }\n"
        "        item.run();\n"
        "    }\n",
        [(8, "caller", "B"), (10, "caller", "A")],
    ),
    (
        "    void caller() {\n"
        "        { B item = new B(); item.run(); }\n"
        "        { A item = new A(); item.run(); }\n"
        "        item.run();\n"
        "    }\n",
        [(6, "caller", "B"), (7, "caller", "A"), (8, "caller", "A")],
    ),
    (
        "    void caller(A item) {\n"
        "        item.run();\n"
        "        { B other = new B(); other.run(); }\n"
        "        item.run();\n"
        "    }\n",
        [(6, "caller", "A"), (8, "caller", "A")],
    ),
    (
        "    void caller() {\n"
        "        B item = new B();\n"
        "        { A other = new A(); other.run(); }\n"
        "        item.run();\n"
        "    }\n",
        [(8, "caller", "B")],
    ),
    (
        "    void caller() {\n"
        "        B item = new B();\n"
        "        class Inner { A item; void inner() { item.run(); } }\n"
        "        item.run();\n"
        "    }\n",
        [(7, "inner", "A"), (8, "caller", "B")],
    ),
    (
        "    void caller() {\n"
        "        Runnable action = () -> {\n"
        "            B item = new B();\n"
        "            item.run();\n"
        "        };\n"
        "        item.run();\n"
        "    }\n",
        [(8, "caller", "B"), (10, "caller", "A")],
    ),
    (
        "    C() {\n"
        "        { B item = new B(); item.run(); }\n"
        "        item.run();\n"
        "    }\n",
        [(6, "C", "B"), (7, "C", "A")],
    ),
]


@pytest.mark.parametrize("body,expected", _CASES)
@pytest.mark.parametrize("api", ["producer", "file-loader"])
def test_declared_receiver_type_obeys_lexical_block(tmp_path, body, expected, api):
    source = _PREFIX + body + "}\n"
    # Fixed physical rows and source spelling accompany the type expectations.
    for line, _caller, _type in expected:
        assert "item.run()" in source.split("\n")[line - 1]
    if api == "producer":
        graph = extract_call_graph_java(source)
    else:
        (tmp_path / "C.java").write_text(source, encoding="utf-8")
        graphs = load_call_graphs(tmp_path, {"files": [{"path": "C.java"}]})
        assert set(graphs) == {"C.java"}
        graph = graphs["C.java"]
    calls = [call for call in graph.calls if call.chain == ["item", "run"]]
    assert [(call.line, call.caller, call.receiver_type) for call in calls] == expected
    assert all(call.receiver_class is None and not call.receiver_unbound for call in calls)
    assert FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    assert graph.imports == {} and graph.indirection == set()


def _check_original_origin(pins):
    root = Path(__file__).resolve().parents[3]
    actual = Path(producer.__file__).resolve()
    assert actual == root / "core/inventory/call_graph.py"
    if any(value is not None for value in pins):
        assert all(pins), "partial Java block-scope diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_module_origin():
    _check_original_origin(tuple(os.environ.get(key) for key in (
        "ANALYSIS_JAVA_BLOCK_SCOPE_ROOT", "ANALYSIS_JAVA_BLOCK_SCOPE_SHA256",
    )))


def test_original_origin_accepts_ordinary_environment_and_exact_pair():
    _check_original_origin((None, None))
    root = Path(__file__).resolve().parents[3]
    actual = Path(producer.__file__).resolve()
    _check_original_origin((str(root), hashlib.sha256(actual.read_bytes()).hexdigest()))


@pytest.mark.parametrize("pins", [("", None), (None, ""), ("/unused", None), (None, "0" * 64)])
def test_partial_diagnostic_origin_pins_fail(pins):
    with pytest.raises(AssertionError, match="partial Java block-scope"):
        _check_original_origin(pins)
