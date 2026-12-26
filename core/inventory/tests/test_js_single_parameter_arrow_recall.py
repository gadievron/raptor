"""Closed single-parameter JS arrow declarations are original fallback functions."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_JS_ARROW_EXPECTED_ROOT", "ANALYSIS_JS_ARROW_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty JS arrow diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, api="direct"):
    if api == "direct":
        return extractors.JavaScriptExtractor().extract("sample.js", source)
    with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
        return extractors.extract_functions("sample.js", "javascript", source)


@pytest.mark.parametrize("api", ["direct", "public-regex-fallback"])
@pytest.mark.parametrize("declaration", ["const", "let", "var"])
@pytest.mark.parametrize("asynchronous", ["", "async "])
def test_single_identifier_arrow_is_retained_with_actual_source_span(api, declaration, asynchronous):
    source = f"// header\nexport {declaration} inc = {asynchronous}value => value + 1;\n"
    items = _extract(source, api)
    assert len(items) == 1
    item = items[0]
    assert item.name == "inc"
    assert item.line_start == item.line_end == 2
    assert item.metadata.visibility == "exported"
    assert item.metadata.parameters == []  # Existing regex metadata contract.
    assert item.to_dict()["name"] == "inc"


@pytest.mark.parametrize("header", ["const inc = value => {", "const inc = async value => {"])
def test_block_body_span_uses_original_shared_events(header):
    items = _extract(header + "\n return value;\n};\n")
    assert [item.name for item in items] == ["inc"]
    assert items[0].line_start == 1 and items[0].line_end == 3
    assert items[0].metadata.visibility is None


@pytest.mark.parametrize("source", [
    'const text = "const ghost = value => value;";\n',
    "const text = 'const ghost = value => value;';\n",
    '/* documentation\nconst ghost = value => value;\n*/\n',
    '// const ghost = value => value;\n',
    'const text = `template\nconst ghost = value => value;\n`;\n',
    'const text = `template ${\nconst ghost = value => value;\n}`;\n',
    'const regex = /const ghost = value => value;/;\n',
    'const text = "escaped\\\nconst ghost = value => value;";\n',
])
def test_new_shape_does_not_promote_noncode_or_deferred_template_text(source):
    assert _extract(source) == []


@pytest.mark.parametrize("source,name", [
    ('function retained(x) { return x; }\n', 'retained'),
    ('const retained = (x) => x;\n', 'retained'),
    ('const retained = async (x) => x;\n', 'retained'),
    ('const retained = function(x) { return x; };\n', 'retained'),
])
def test_existing_original_function_patterns_keep_identity(source, name):
    assert [item.name for item in _extract(source)] == [name]


def test_event_scanner_called_once_for_many_new_functions(monkeypatch):
    original = extractors.JavaScriptExtractor._scan_events
    calls = []

    def counted(lines):
        calls.append(len(lines))
        return original(lines)

    monkeypatch.setattr(extractors.JavaScriptExtractor, "_scan_events", staticmethod(counted))
    source = "\n".join(f"const fn{i} = value => value;" for i in range(120))
    assert len(_extract(source)) == 120
    assert calls == [120]


def test_unknown_private_scan_context_does_not_admit_new_shape(monkeypatch):
    monkeypatch.setattr(extractors.JavaScriptExtractor, "_scan_events", staticmethod(lambda _lines: []))
    assert _extract("const inc = value => value;\n") == []


def test_existing_raw_line_cap_stays_in_force():
    assert _extract("const inc = " + " " * 17000 + "value => value;\n") == []


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("", None), ("/unused", None), (None, "abc"), ("", "abc")])
def test_partial_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        monkeypatch.delenv(key, raising=False)
        if value is not None:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("source", [
    'const view = <div>\nconst ghost = x => x;\n</div>;\n',
    'const render = value => <div/>;\n',
    'const smaller = x => x < 2;\n',
])
def test_coarse_unsupported_angle_subset_declines_only_new_shape(source):
    assert _extract(source) == []


def test_unsupported_angle_subset_does_not_remove_legacy_function():
    source = 'function retained(x) { return x < 2; }\nconst newShape = x => x;\n'
    assert [item.name for item in _extract(source)] == ["retained"]


def test_rejected_overcap_headerless_input_never_invokes_lexical_pass(monkeypatch):
    def forbidden(_lines):
        raise AssertionError("rejected headerless text must not allocate lexical events")

    monkeypatch.setattr(extractors.JavaScriptExtractor, "_scan_events", staticmethod(forbidden))
    source = "{" * (extractors.JavaScriptExtractor._MAX_JS_LINE + 1)
    assert _extract(source) == []


def test_overcap_neighbor_declines_only_new_shape_without_scanning(monkeypatch):
    def forbidden(_lines):
        raise AssertionError("new capability declines an overcap source before lexing")

    monkeypatch.setattr(extractors.JavaScriptExtractor, "_scan_events", staticmethod(forbidden))
    source = "{" * (extractors.JavaScriptExtractor._MAX_JS_LINE + 1) + "\nconst inc = x => x;\n"
    assert _extract(source) == []


def test_new_and_legacy_same_name_keeps_original_legacy_seen_choice():
    source = "const same = x => x;\nfunction same(x) { return x; }\nconst other = y => y;\n"
    items = _extract(source)
    assert [item.name for item in items] == ["same", "other"]
    assert [item.line_start for item in items] == [2, 3]


@pytest.mark.parametrize("body,legacy_name", [
    ('function inner() { return x; }', 'inner'),
    ('({ retained: function(x) { return x; } })', 'retained'),
])
def test_adding_outer_does_not_replace_existing_same_line_function(body, legacy_name):
    source = "const outer = x => " + body + ";\nfunction later() {}\n"
    items = _extract(source)
    assert [item.name for item in items] == [legacy_name, "outer", "later"]
    assert [item.line_start for item in items] == [1, 1, 2]
    assert all(item.line_end == item.line_start for item in items)
    assert all(item.metadata.visibility is None for item in items)
