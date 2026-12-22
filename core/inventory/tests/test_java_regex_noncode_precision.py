"""Regex fallback must not mint source functions from Java lexical noncode."""

import hashlib
import os
from pathlib import Path

import pytest

from core.inventory import extractors

_PINS = ("ANALYSIS_JAVA_REGEX_EXPECTED_ROOT", "ANALYSIS_JAVA_REGEX_EXTRACTORS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(extractors.__file__).resolve()
    assert actual == root / "core/inventory/extractors.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Java regex diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _real_original_module():
    _origin()


@pytest.mark.parametrize("noncode", [
    ' String text = "public void ghost() {}";',
    ' String text = "class Fake";',
    ' /* documentation\n public void ghost() {}\n class Fake {}\n */',
    ' // public void ghost() {} class Fake',
    ' String text = """\n public void ghost() {}\n class Fake {}\n """;',
    ' String text = "// /* class Fake public void ghost() {}";',
    ' String text = "escaped \\"; public void ghost() {}";',
])
def test_original_regex_does_not_inventory_noncode_identity(noncode):
    source = 'class Real {\n' + noncode + '\n public void real() {}\n}\n'
    items = extractors.JavaExtractor().extract("Real.java", source)
    assert [item.name for item in items] == ["real"]
    assert items[0].line_start == source.splitlines().index(' public void real() {}') + 1
    assert items[0].metadata.class_name == "Real"
    assert items[0].metadata.visibility == "public"
    assert items[0].metadata.return_type == "void"


@pytest.mark.parametrize("prefix", [' String text = "class Fake"; ', ' /* class Fake */ ',
                                   ' String text = "public void ghost() {}"; '])
def test_real_header_after_closed_noncode_on_same_line_is_retained(prefix):
    source = 'class Real {\n' + prefix + 'public void real(String value) {}\n}\n'
    items = extractors.JavaExtractor().extract("Real.java", source)
    assert [item.name for item in items] == ["real"]
    assert items[0].metadata.class_name == "Real"
    assert items[0].metadata.parameters == [("value", "String")]
    assert items[0].line_start == 2


def test_comment_closing_line_retains_following_header():
    source = 'class Real {\n /* documentation\n */ public void real() {}\n}\n'
    items = extractors.JavaExtractor().extract("Real.java", source)
    assert [item.name for item in items] == ["real"]
    assert items[0].line_start == 3
    assert items[0].metadata.class_name == "Real"


def test_textblock_internal_quotes_cannot_end_mask_early():
    source = ('class Real {\n String text = """\n " public void ghost() {}\n'
              ' \\""" public void otherGhost() {}\n """;\n public void real() {}\n}\n')
    assert [item.name for item in extractors.JavaExtractor().extract("Real.java", source)] == ["real"]


def test_raw_line_cap_stays_in_force_even_when_mask_would_blank_most_text():
    source = 'class Real {\n String text = "' + 'x' * 17000 + '"; public void tooLong() {}\n public void real() {}\n}\n'
    assert [item.name for item in extractors.JavaExtractor().extract("Real.java", source)] == ["real"]


def test_unmodelled_unicode_preprocessing_preserves_entire_legacy_input():
    source = 'class Real {\n public void before() {}\n String text = "\\u0061";\n public void after() {}\n}\n'
    assert extractors._java_regex_code_mask(source) is None
    items = extractors.JavaExtractor().extract("Real.java", source)
    assert [item.name for item in items] == ["before", "after"]
    assert [item.line_start for item in items] == [2, 4]
    assert all(item.metadata.class_name == "Real" for item in items)


@pytest.mark.parametrize("prefix", ['String text = "', '/* comment ', 'String text = """\n'])
def test_unicode_decline_discards_any_partial_mask(prefix):
    source = 'class Real {\n String text = "class Fake";\n ' + prefix + '\\u0061'
    assert extractors._java_regex_code_mask(source) is None


def test_nonjava_regex_neighbor_is_unchanged():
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
