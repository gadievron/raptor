"""Unsupported Ruby receivers must not become phantom bare method names."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors
from core.testing.module_state import isolated_module_state

_PINS = ("ANALYSIS_RUBY_RECEIVER_EXPECTED_ROOT", "ANALYSIS_RUBY_RECEIVER_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Ruby receiver diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


def _extract(source, api):
    if api == "direct":
        return extractors.RubyExtractor().extract("sample.rb", source)
    with isolated_module_state(extractors, {"_TS_AVAILABLE": False}):
        return extractors.extract_functions("sample.rb", "ruby", source)


@pytest.mark.parametrize("api", ["direct", "public-regex-fallback"])
@pytest.mark.parametrize("header", ["object.work", "object .work", "object\t.work", "Foo::work", "self.[]", "self.[]=", "self.object.work"])
def test_unsupported_receiver_does_not_mint_bare_prefix(api, header):
    items = _extract("def " + header + "\n end\n", api)
    if header in {"self.[]", "self.[]="}:
        name = header[len("self."):]
        assert [item.name for item in items] == [name]
        assert items[0].line_start == 1
        assert items[0].line_end is None
        assert items[0].signature == "def " + name
        assert items[0].metadata is None
        assert items[0].to_dict()["name"] == name
        assert extractors.FunctionInfo.from_dict(items[0].to_dict()).to_dict() == items[0].to_dict()
        assert all(item.name != "self" for item in items)
    else:
        assert items == []


@pytest.mark.parametrize("api", ["direct", "public-regex-fallback"])
@pytest.mark.parametrize("unsupported,bare", [("object.work", "object"), ("self.[]", "self"), ("Foo::work", "Foo")])
def test_unsupported_receiver_cannot_poison_seen_for_later_real_method(api, unsupported, bare):
    source = "def " + unsupported + "\nend\ndef " + bare + "\nend\n"
    items = _extract(source, api)
    if unsupported == "self.[]":
        # The new operator is a distinct source declaration, never a phantom
        # bare self. The real later bare method must still survive at row3.
        assert [item.name for item in items] == ["[]", bare]
        assert items[0].line_start == 1
        assert items[0].line_end is None
        assert items[0].signature == "def []"
        assert items[0].metadata is None
        assert items[0].to_dict()["name"] == "[]"
        assert extractors.FunctionInfo.from_dict(items[0].to_dict()).to_dict() == items[0].to_dict()
        assert all(item.name != "self" for item in items[:1])
        items = items[1:]  # Keep every original bare-record assertion below.
    assert [item.name for item in items] == [bare]
    assert items[0].line_start == 3
    assert items[0].line_end is None
    assert items[0].signature == "def " + bare
    assert items[0].to_dict()["name"] == bare
    assert extractors.FunctionInfo.from_dict(items[0].to_dict()).to_dict() == items[0].to_dict()


@pytest.mark.parametrize("header,name", [
    ("self.normal?", "normal?"), ("ordinary", "ordinary"),
    ("ordinary(value)", "ordinary"), ("ordinary(value = object.work)", "ordinary"),
    ("ordinary # .comment", "ordinary"), ("writer=(value)", "writer="),
    ("ready!", "ready!"), ("ordinary = object.work", "ordinary"),
])
def test_supported_ordinary_singleton_and_trailing_source_contract_is_retained(header, name):
    items = _extract("def " + header + "\nend\n", "direct")
    assert [item.name for item in items] == [name]
    assert items[0].signature == "def " + name
    assert items[0].line_start == 1 and items[0].line_end is None
    assert items[0].metadata is None


def test_existing_seen_first_method_policy_is_retained():
    items = _extract("def ordinary\nend\ndef ordinary(value)\nend\n", "direct")
    assert [item.name for item in items] == ["ordinary"]
    assert items[0].line_start == 1


def test_nonruby_neighbor_is_unchanged():
    items = extractors.GoExtractor().extract("sample.go", "package sample\nfunc Real() {}\n")
    assert [item.name for item in items] == ["Real"]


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


@pytest.mark.parametrize("api", ["direct", "public-regex-fallback"])
def test_source_valid_defined_receiver_never_becomes_phantom_bare_method(api):
    # This is valid self-authored Ruby source, not a Ruby runtime probe.
    # The fallback does not represent arbitrary singleton receiver identity;
    # refusing it is not evidence that object.work is absent from the source.
    source = "object = Object.new\ndef object.work\n  42\nend\n"
    assert _extract(source, api) == []
