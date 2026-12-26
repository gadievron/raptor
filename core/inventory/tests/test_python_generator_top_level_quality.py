"""Generator creation observes only its first iterable's written calls."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors
from core.inventory.extractors import KIND_FUNCTION, KIND_TOP_LEVEL, PythonExtractor

_PINS = ("ANALYSIS_PY_GENERATOR_TOP_ROOT", "ANALYSIS_PY_GENERATOR_TOP_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial generator-top-level diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _origin()


@pytest.mark.parametrize("expression", [
    "(unknown(value) for value in values)",
    "(value for value in values if unknown(value))",
    "(other for value in values for other in unknown(value))",
    "(other for value in values for other in others if unknown(other))",
    "[(unknown(value) for value in values)]",
    "(value for value in (unknown(other) for other in others))",
    "lambda value=(unknown(other) for other in others): value",
    "(value for value in [lambda: unknown()])",
])
def test_deferred_generator_components_cannot_create_top_level_unit(expression):
    source = expression + "\ndef ordinary():\n    return 1\n"
    items = PythonExtractor().extract("sample.py", source)
    assert not [item for item in items if item.kind == KIND_TOP_LEVEL]
    assert [(item.name, item.line_start, item.line_end)
            for item in items if item.kind == KIND_FUNCTION] == [("ordinary", 2, 3)]


@pytest.mark.parametrize("expression", [
    "(value for value in factory())",
    "(unknown(value) for value in factory() if unknown(value))",
    "(value for value in (other for other in factory()))",
    "lambda value=(other for other in factory()): value",
    "lambda *, value=(other for other in factory()): value",
    "consume(unknown(value) for value in values)",
    "(lambda: (unknown(value) for value in values))()",
    "[unknown(value) for value in values]",
    "{unknown(value) for value in values}",
    "{value: unknown(value) for value in values}",
    "[value for value in values if unknown(value)]",
    "[other for value in values for other in unknown(value)]",
    "unknown()",
])
def test_first_iterable_and_other_existing_immediate_call_units_remain(expression):
    items = PythonExtractor().extract("sample.py", expression + "\n")
    assert [item.to_dict() for item in items if item.kind == KIND_TOP_LEVEL] == [{
        "name": "top_level:1", "kind": KIND_TOP_LEVEL,
        "line_start": 1, "line_end": 1, "checked_by": [],
    }]


def test_shadowed_callable_name_in_deferred_element_remains_deferred():
    source = "def unknown(value):\n    return value\n(unknown(value) for value in values)\n"
    items = PythonExtractor().extract("sample.py", source)
    assert not [item for item in items if item.kind == KIND_TOP_LEVEL]
    assert [(item.name, item.line_start) for item in items
            if item.kind == KIND_FUNCTION] == [("unknown", 1)]


def test_multiline_first_iterable_call_keeps_complete_source_span():
    source = "(\n    value\n    for value in factory()\n)\n"
    items = PythonExtractor().extract("sample.py", source)
    assert [(item.name, item.line_start, item.line_end) for item in items
            if item.kind == KIND_TOP_LEVEL] == [("top_level:1", 1, 4)]


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for name, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)
    with pytest.raises(AssertionError, match="partial generator-top-level"):
        _origin()
