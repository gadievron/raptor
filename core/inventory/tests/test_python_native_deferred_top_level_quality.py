"""Native Python units reuse original AST admission for deferred expressions."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_PY_NATIVE_TOP_ROOT", "ANALYSIS_PY_NATIVE_TOP_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial native-top-level diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _origin()


def _native(expression, *, suffix=""):
    source = expression + "\ndef ordinary():\n    return 1\n" + suffix
    cache = {}
    items = extractors.extract_items("sample.py", "python", source, _tree_cache=cache)
    assert "tree" in cache, "actual retained native Python frontend required"
    root = cache["tree"].root_node
    assert root.type == "module" and not root.has_error
    assert root.text == source.encode("utf-8")
    ordinary, = [item for item in items
                 if item.kind == extractors.KIND_FUNCTION and item.name == "ordinary"]
    assert (ordinary.line_start, ordinary.line_end) == (2, 3)
    # The named native function prevents extract_items replacing top-level
    # units with its no-function AST fallback; cache proves the actual tree.
    return source, root, items


def _top(items):
    return [item.to_dict() for item in items if item.kind == extractors.KIND_TOP_LEVEL]


@pytest.mark.parametrize("expression", [
    "lambda: unknown()",
    "lambda value=(lambda: unknown()): value",
    "(unknown(value) for value in values)",
    "(value for value in values if unknown(value))",
    "(other for value in values for other in unknown(value))",
    "(other for value in values for other in others if unknown(other))",
])
def test_original_native_inventory_excludes_deferred_body_candidates(expression):
    source, _, items = _native(expression)
    assert not _top(items)
    assert not _top(extractors.PythonExtractor().extract("sample.py", source))


@pytest.mark.parametrize("expression", [
    "unknown()",
    "lambda value=unknown(): value",
    "lambda *, value=unknown(): value",
    "(lambda: unknown())()",
    "(value for value in factory())",
    "consume(unknown(value) for value in values)",
    "[unknown(value) for value in values]",
])
def test_native_immediate_call_candidates_preserve_native_source_units(expression):
    _, _, items = _native(expression)
    assert _top(items) == [{"name": "top_level:1", "kind": extractors.KIND_TOP_LEVEL,
                            "line_start": 1, "line_end": 1, "checked_by": []}]


def test_missing_or_stale_source_cannot_prove_native_lambda_deferred():
    source, root, items = _native("lambda: unknown()")
    assert not _top(items)
    legacy = _top(extractors._extract_top_level_ts(root, "python"))
    assert len(legacy) == 1 and legacy[0]["line_start"] == 1
    assert _top(extractors._extract_top_level_ts(root, "python", _content=source + "# stale\n")) == legacy
    assert _top(extractors._extract_top_level_ts(root, "python", _content="")) == legacy



def test_actual_native_error_root_cannot_prove_deferred_unit_absent():
    source = "lambda: unknown()\ndef ordinary():\n    return 1\n$\n"
    cache = {}
    extractors.extract_items("sample.py", "python", source, _tree_cache=cache)
    assert "tree" in cache, "actual retained native Python frontend required"
    root = cache["tree"].root_node
    assert root.type == "module" and root.has_error
    legacy = _top(extractors._extract_top_level_ts(root, "python"))
    assert len(legacy) == 1 and legacy[0]["line_start"] == 1
    assert _top(extractors._extract_top_level_ts(root, "python", _content=source)) == legacy


def test_over_cap_actual_native_source_retains_legacy_candidate():
    suffix = "#" + "x" * (256 * 1024) + "\n"
    source, root, items = _native("lambda: unknown()", suffix=suffix)
    assert len(source.encode("utf-8")) > extractors._PYTHON_TOP_LEVEL_AST_MAX_BYTES
    assert _top(items) == _top(extractors._extract_top_level_ts(root, "python"))
    assert len(_top(items)) == 1
    assert not _top(extractors.PythonExtractor().extract("sample.py", source))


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
    with pytest.raises(AssertionError, match="partial native-top-level"):
        _origin()


def _native_source(source):
    cache = {}
    items = extractors.extract_items("sample.py", "python", source, _tree_cache=cache)
    assert "tree" in cache, "actual retained native Python frontend required"
    root = cache["tree"].root_node
    assert root.type == "module" and not root.has_error
    assert root.text == source.encode("utf-8")
    row, = [at for at, text in enumerate(source.split("\n"), 1)
            if text.startswith("def ordinary():")]
    ordinary, = [item for item in items
                 if item.kind == extractors.KIND_FUNCTION and item.name == "ordinary"]
    assert (ordinary.line_start, ordinary.line_end) == (row, row + 1)
    return root, items


@pytest.mark.parametrize("expression,expected_units", [
    ("lambda: hidden(); eager()", 1),
    ("eager(); lambda: hidden()", 1),
    ("(hidden(value) for value in values); eager()", 1),
    ("eager(); (hidden(value) for value in values)", 1),
    ("lambda: hidden(); (hidden(value) for value in values)", 0),
    ("lambda value=eager(): hidden(); (hidden(value) for value in values)", 1),
    ('"π"; lambda: hidden(); eager()', 1),
    ('"πλ"; (hidden(value) for value in values); eager()', 1),
    ('lambda value="π": hidden(); eager()', 1),
])
def test_exact_byte_span_separates_same_line_native_candidates(expression, expected_units):
    source = expression + "\ndef ordinary():\n    return 1\n"
    root, items = _native_source(source)
    legacy = _top(extractors._extract_top_level_ts(root, "python"))
    assert len(legacy) > expected_units
    assert len(_top(items)) == expected_units
    assert all(item["line_start"] == item["line_end"] == 1 for item in _top(items))


@pytest.mark.parametrize("expression,expected", [
    ("(hidden(value)\n for value in values)\neager()", [(3, 3)]),
    ("lambda: \\\n    hidden()\neager()", [(3, 3)]),
    ("(value for value in \\\n factory())", [(1, 2)]),
    ('"π"; (hidden(value)\n for value in values)\neager()', [(3, 3)]),
])
def test_multiline_and_continuation_byte_spans_preserve_eager_neighbors(expression, expected):
    source = expression + "\ndef ordinary():\n    return 1\n"
    _, items = _native_source(source)
    assert [(item["line_start"], item["line_end"]) for item in _top(items)] == expected


def test_crlf_unicode_exact_source_spans_do_not_share_line_decisions():
    source = '"π"; lambda: hidden(); eager()\r\ndef ordinary():\r\n    return 1\r\n'
    root, items = _native_source(source)
    assert len(_top(extractors._extract_top_level_ts(root, "python"))) == 2
    assert len(_top(items)) == 1
    assert _top(items)[0]["line_start"] == _top(items)[0]["line_end"] == 1


@pytest.mark.parametrize("expression", [
    "lambda: hidden(); eager()",
    "(hidden(value) for value in values); eager()",
], ids=["lambda-and-eager-neighbor", "generator-and-eager-neighbor"])
def test_fixed_only_native_helper_and_public_units_agree_on_same_real_root(expression):
    # FIXED ONLY: _content is the new optional production-helper argument.
    # The original before witness remains an existing public extract_items
    # selector; no old-signature helper invocation belongs in that baseline.
    source = expression + "\ndef ordinary():\n    return 1\n"
    root, items = _native_source(source)
    expected = [{"name": "top_level:1", "kind": extractors.KIND_TOP_LEVEL,
                 "line_start": 1, "line_end": 1, "checked_by": []}]
    native = _top(extractors._extract_top_level_ts(root, "python", _content=source))
    assert native == expected
    assert _top(items) == expected
    assert _top(items) == native
