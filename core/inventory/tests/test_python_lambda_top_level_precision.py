"""Lambda bodies do not make eager top-level inventory units."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors as extractor_module

from core.inventory.extractors import KIND_FUNCTION, KIND_TOP_LEVEL, PythonExtractor


@pytest.mark.parametrize("expression", [
    "lambda: unknown()",
    "(lambda: unknown())",
    "[lambda: unknown()]",
    "lambda value=(lambda: unknown()): value",
    "lambda *, value=(lambda: unknown()): value",
])
def test_deferred_lambda_body_cannot_create_top_level_item(expression):
    content = expression + "\ndef ordinary():\n    return 1\n"
    items = PythonExtractor().extract("sample.py", content)
    assert not [item for item in items if item.kind == KIND_TOP_LEVEL]
    assert [(item.name, item.line_start, item.line_end)
            for item in items if item.kind == KIND_FUNCTION] == [("ordinary", 2, 3)]


@pytest.mark.parametrize("expression", [
    "unknown()",
    "lambda value=unknown(): value",
    "lambda *, value=unknown(): value",
    "lambda value=(lambda nested=unknown(): nested): value",
    "(lambda: unknown())()",
    "consume(lambda: unknown())",
])
def test_eager_calls_and_lambda_defaults_retain_top_level_unit(expression):
    items = PythonExtractor().extract("sample.py", expression + "\n")
    assert [item.to_dict() for item in items if item.kind == KIND_TOP_LEVEL] == [{
        "name": "top_level:1", "kind": KIND_TOP_LEVEL,
        "line_start": 1, "line_end": 1, "checked_by": [],
    }]


def test_shadowed_name_and_unknown_lambda_body_stay_deferred():
    content = "def unknown():\n    return 1\n(lambda unknown: unknown())\n"
    items = PythonExtractor().extract("sample.py", content)
    assert not [item for item in items if item.kind == KIND_TOP_LEVEL]
    assert [(item.name, item.line_start) for item in items
            if item.kind == KIND_FUNCTION] == [("unknown", 1)]


def _check_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractor_module.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_PY_LAMBDA_TOP_ROOT", "ANALYSIS_PY_LAMBDA_TOP_SHA256",
    ))
    if any(value is not None for value in pins):
        assert all(pins), "partial lambda-top-level diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _check_origin()


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_PY_LAMBDA_TOP_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_PY_LAMBDA_TOP_SHA256", raising=False)
    _check_origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_PY_LAMBDA_TOP_ROOT", "ANALYSIS_PY_LAMBDA_TOP_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial lambda-top-level"):
        _check_origin()
