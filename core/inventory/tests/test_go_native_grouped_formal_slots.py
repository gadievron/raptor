"""Prospective native Go formal-slot contract; no fallback expansion."""
from __future__ import annotations

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_GO_GROUPED_ROOT", "ANALYSIS_GO_GROUPED_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial Go grouped-formal diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _check_origin()


def _one(source, api):
    cache = {}
    if api == "native":
        items = extractors.TreeSitterExtractor("go").extract("sample.go", source, _tree_cache=cache)
    else:
        items = extractors.extract_items("sample.go", "go", source, _tree_cache=cache)
    assert "tree" in cache and not cache["tree"].root_node.has_error, "original retained Go grammar required"
    item, = [item for item in items if item.kind == "function"]
    assert item.name == "Pair" and item.line_start == 2 and item.line_end == 2
    assert item.metadata is not None
    row = item.to_dict()
    assert extractors.FunctionInfo.from_dict(copy.deepcopy(row)).to_dict() == row
    return item


@pytest.mark.parametrize("api", ["native", "factory"])
@pytest.mark.parametrize("declaration,expected", [
    ("func Pair(first, second int) {}", [("first", "int"), ("second", "int")]),
    ("func Pair(first, second int, third string) {}", [("first", "int"), ("second", "int"), ("third", "string")]),
    ("func Pair[T any](first, second T) {}", [("first", "T"), ("second", "T")]),
])
def test_grouped_formals_keep_every_declared_name_in_source_order(api, declaration, expected):
    item = _one("package p\n" + declaration + "\n", api)
    assert item.metadata.parameters == expected


@pytest.mark.parametrize("api", ["native", "factory"])
@pytest.mark.parametrize("declaration,expected", [
    ("func Pair(first int, second string) {}", [("first", "int"), ("second", "string")]),
    ("func Pair(int, string) {}", [("_anon", "int"), ("_anon", "string")]),
    ("func Pair(rest ...int) {}", [("rest", "int")]),
    ("func Pair[T any](first T) {}", [("first", "T")]),
])
def test_existing_single_unnamed_variadic_and_type_parameter_slots(api, declaration, expected):
    item = _one("package p\n" + declaration + "\n", api)
    assert item.metadata.parameters == expected


@pytest.mark.parametrize("api", ["native", "factory"])
def test_receiver_legacy_metadata_is_preserved(api):
    source = "package p\nfunc (recv *Server) Pair(first int) {}\ntype Server struct{}\n"
    item = _one(source, api)
    assert item.metadata.class_name == "Server"
    # Existing extractor includes the receiver parameter-list in metadata.
    # This prospective grouped-slot correction does not change that policy.
    assert item.metadata.parameters == [("recv", "*Server"), ("first", "int")]


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_GO_GROUPED_ROOT", "ANALYSIS_GO_GROUPED_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial Go grouped-formal"):
        _check_origin()


@pytest.mark.parametrize("api", ["native", "factory"])
def test_self_receiver_preserves_existing_nonjava_name_filter(api):
    source = "package p\nfunc (self *Server) Pair(first int) {}\ntype Server struct{}\n"
    item = _one(source, api)
    assert item.metadata.class_name == "Server"
    # Existing shared parameter extractor deliberately filters self outside Java.
    assert item.metadata.parameters == [("first", "int")]
