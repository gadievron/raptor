"""A receiver type hint requires a declared reference-type kind."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as producer


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(producer.__file__).resolve()
    assert actual == root / "core/inventory/call_graph.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_JAVA_TYPE_KIND_ROOT", "ANALYSIS_JAVA_TYPE_KIND_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial declared-type-kind diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


_PREFIX = (
    "class A { void run() {} }\n"
    "class B { void run() {} }\n"
    "class T { void run() {} }\n"
)
_CASES = [
    (
        _PREFIX + "class C {\n A item;\n void caller() {\n"
        "  var item = new B();\n  item.run();\n }\n}\n",
        [(8, "run", None)],
    ),
    (
        _PREFIX + "class C {\n A item;\n <T extends A> void caller(T item) {\n"
        "  item.run();\n }\n}\n",
        [(7, "run", None)],
    ),
    (
        _PREFIX + "class C<T extends A> {\n T item;\n void caller() {\n"
        "  item.run();\n }\n}\n",
        [(7, "run", None)],
    ),
    (
        _PREFIX + "class C {\n <T extends A> void caller(T source) {\n"
        "  T item = source;\n  item.run();\n }\n}\n",
        [(7, "run", None)],
    ),
    (
        _PREFIX + "class C<U> {\n T item;\n void caller() {\n"
        "  item.run();\n }\n}\n",
        [(7, "run", "T")],
    ),
    (
        _PREFIX + "class C {\n T item;\n void caller() {\n"
        "  item.run();\n }\n}\n",
        [(7, "run", "T")],
    ),
    (
        _PREFIX + "class C<T> {\n void caller(java.util.List<T> item) {\n"
        "  item.size();\n }\n}\n",
        [(6, "size", "List")],
    ),
    (
        _PREFIX + "class C {\n A item;\n void caller() {\n"
        "  { var item = new B(); item.run(); }\n  item.run();\n }\n}\n",
        [(7, "run", None), (8, "run", "A")],
    ),
    (
        "package example;\n" + _PREFIX + "class C<T extends A> {\n example.T item;\n"
        " void caller() {\n  item.run();\n }\n}\n",
        [(8, "run", "T")],
    ),
]


@pytest.mark.parametrize("source,expected", _CASES)
@pytest.mark.parametrize("api", ["producer", "file-loader"])
def test_unknown_kind_does_not_mint_or_borrow_receiver_type(tmp_path, source, expected, api):
    for line, method, _type in expected:
        assert "item." + method + "()" in source.split("\n")[line - 1]
    if api == "producer":
        graph = producer.extract_call_graph_java(source)
    else:
        (tmp_path / "C.java").write_text(source, encoding="utf-8")
        graphs = producer.load_call_graphs(tmp_path, {"files": [{"path": "C.java"}]})
        assert set(graphs) == {"C.java"}
        graph = graphs["C.java"]
    calls = [call for call in graph.calls if len(call.chain) == 2 and call.chain[0] == "item"]
    assert [(call.line, call.chain[-1], call.receiver_type) for call in calls] == expected
    assert all(call.caller == "caller" and call.receiver_class is None
               and not call.receiver_unbound for call in calls)
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
    assert graph.indirection == set()
