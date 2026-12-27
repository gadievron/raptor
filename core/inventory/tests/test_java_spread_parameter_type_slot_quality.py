"""Prospective original-API contract for declared spread-parameter slots."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as producer


@pytest.fixture(autouse=True)
def _original_module_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(producer.__file__).resolve()
    assert actual == root / "core/inventory/call_graph.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_JAVA_SPREAD_SLOT_ROOT", "ANALYSIS_JAVA_SPREAD_SLOT_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial spread-slot diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


_PREFIX = (
    "class A { public A clone() { return this; } }\n"
    "class B { public B clone() { return this; } }\n"
    "class T { public T clone() { return this; } }\n"
    "class C {\n"
)


@pytest.mark.parametrize("field,header,expected", [
    ("A item;", "<T extends A> void caller(T... item)", None),
    ("B item;", "void caller(A... item)", "A"),
    ("B item;", "void caller(A item)", "A"),
    ("", "<T extends A> void caller(T... item)", None),
    ("B item;", "void caller(T... item)", "T"),
])
@pytest.mark.parametrize("api", ["producer", "file-loader"])
def test_spread_binding_cannot_borrow_outer_field_type(tmp_path, field, header, expected, api):
    source = _PREFIX + " " + field + "\n " + header + " {\n  item.clone();\n }\n}\n"
    assert source.split("\n")[6] == "  item.clone();"
    if api == "producer":
        graph = producer.extract_call_graph_java(source)
    else:
        (tmp_path / "C.java").write_text(source, encoding="utf-8")
        graphs = producer.load_call_graphs(tmp_path, {"files": [{"path": "C.java"}]})
        assert set(graphs) == {"C.java"}
        graph = graphs["C.java"]
    call, = [site for site in graph.calls if site.chain == ["item", "clone"]]
    assert call.line == 7 and call.caller == "caller"
    assert call.receiver_type == expected
    assert call.receiver_class is None and call.receiver_unbound is False
    assert graph.imports == {} and graph.indirection == set()
    assert producer.FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()
