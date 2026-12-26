"""Anonymous Java bodies retain methods without borrowing a named class owner."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_JAVA_ANON_EXPECTED_ROOT", "ANALYSIS_JAVA_ANON_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty anonymous-owner diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source):
    cache = {}
    result = extractors.extract_functions("Outer.java", "java", source, _tree_cache=cache)
    assert "tree" in cache, "authentic Java grammar required; regex is not owner proof"
    assert not cache["tree"].root_node.has_error
    return result


def _at(items, source, marker):
    line = next(i for i, text in enumerate(source.splitlines(), 1) if marker in text)
    matches = [item for item in items if item.line_start <= line <= item.line_end]
    assert len(matches) == 1
    item = matches[0]
    assert item.name == "run"
    assert item.line_start == item.line_end == line
    return item


@pytest.mark.parametrize("creation", ["new Runnable()", "new Base(1)"])
def test_anonymous_body_does_not_borrow_named_owner_or_stereotypes(creation):
    source = ('@interface Controller {}\n@Controller\nclass Outer {\n'
              f' Object value = {creation} {{\n'
              '  @Deprecated public void run() { /* anonymous-body */ }\n'
              ' };\n public void run() { /* named-body */ }\n}\n')
    items = _extract(source)
    anonymous = _at(items, source, "anonymous-body")
    named = _at(items, source, "named-body")
    assert anonymous.metadata.class_name is None  # unknown anonymous owner, not global
    assert anonymous.metadata.class_attributes == []
    assert "Deprecated" in anonymous.metadata.attributes
    assert named.metadata.class_name == "Outer"
    assert "Controller" in named.metadata.class_attributes
    serialized = anonymous.to_dict()
    assert serialized["metadata"]["class_name"] is None
    assert serialized["metadata"]["class_attributes"] == []
    assert serialized["line_start"] == anonymous.line_start
    assert serialized["signature"] == anonymous.signature


def test_named_class_inside_anonymous_body_restores_its_own_identity():
    source = ('@interface Controller {}\n@Controller class Outer {\n'
              ' Object value = new Object() {\n'
              '  class Local { public void run() { /* local-body */ } }\n'
              '  public void run() { /* anonymous-body */ }\n'
              ' };\n public void run() { /* named-body */ }\n}\n')
    items = _extract(source)
    assert _at(items, source, "local-body").metadata.class_name == "Local"
    assert _at(items, source, "local-body").metadata.class_attributes == []
    assert _at(items, source, "anonymous-body").metadata.class_name is None
    assert _at(items, source, "named-body").metadata.class_name == "Outer"


def test_enum_constant_body_does_not_borrow_enum_owner():
    source = ('enum Outer {\n FIRST {\n'
              ' public void run() { /* anonymous-body */ }\n'
              ' };\n public void run() { /* named-body */ }\n}\n')
    items = _extract(source)
    assert _at(items, source, "anonymous-body").metadata.class_name is None
    assert _at(items, source, "named-body").metadata.class_name == "Outer"


def test_named_nested_classes_and_constructor_header_arguments_remain_named():
    source = ('class Outer {\n'
              ' class Named { public void run() { /* nested-body */ } }\n'
              ' Object value = new Base(new Helper() {\n'
              '  public void run() { /* argument-body */ }\n'
              ' }) { public void run() { /* anonymous-body */ } };\n'
              ' public void run() { /* named-body */ }\n}\n')
    items = _extract(source)
    assert _at(items, source, "nested-body").metadata.class_name == "Named"
    assert _at(items, source, "argument-body").metadata.class_name is None
    assert _at(items, source, "anonymous-body").metadata.class_name is None
    assert _at(items, source, "named-body").metadata.class_name == "Outer"


def test_python_named_class_owner_is_unchanged():
    items = extractors.extract_functions("sample.py", "python", "class Outer:\n def run(self): pass\n")
    assert len(items) == 1
    assert items[0].name == "run"
    assert items[0].metadata.class_name == "Outer"


def test_diagnostic_pins_are_optional_in_an_ordinary_environment(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()
