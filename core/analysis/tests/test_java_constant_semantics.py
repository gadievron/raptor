"""Primitive character/integer equality uses Java's numeric value comparison."""

import hashlib
import json
import os
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_java")

from core.analysis import const_fold_java as folder  # noqa: E402

_PIN_NAMES = ("ANALYSIS_JAVA_CONST_EXPECTED_ROOT", "ANALYSIS_JAVA_CONST_EXPECTED_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(name) for name in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(value is not None for value in pins), "partial diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    return {"path": str(actual), "sha256": hashlib.sha256(actual.read_bytes()).hexdigest()}


@pytest.fixture(autouse=True)
def _actual_production_module():
    _origin()


def _fold(expression):
    from core.analysis.cfg_builder_java import _get_parser

    source = f"class Example {{ void method() {{ Object result = {expression}; }} }}"
    tree = _get_parser().parse(source.encode())
    assert not tree.root_node.has_error, "Fixture must have valid Java expression syntax"
    pending = [tree.root_node]
    while pending:
        node = pending.pop()
        if node.type == "variable_declarator":
            name = node.child_by_field_name("name")
            if name is not None and name.text == b"result":
                return folder.fold_expr(node.child_by_field_name("value"), lambda *_: folder.REFUSE)
        pending.extend(node.named_children)
    pytest.fail("Missing original fixture expression")


@pytest.mark.parametrize("expression,expected", [
    ("'a' == 97", True), ("97 == 'a'", True),
    ("'a' == 98", False), ("98 == 'a'", False),
    ("'a' != 97", False), ("97 != 'a'", False),
    ("'a' != 98", True), ("'Ω' == 937", True),
])
def test_primitive_character_integer_equality_folds_exact_value(expression, expected):
    assert _fold(expression) is expected


@pytest.mark.parametrize("expression,expected", [
    ("'a' == 97 ? \"selected\" : \"other\"", "selected"),
    ("'a' == 98 ? 1 : 2", 2),
])
def test_exact_primitive_comparison_feeds_original_ternary(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize("expression,expected", [
    ("'a' == 'b'", False), ("1 + 1 == 2", True),
    ("true == false", False), ('"a" + \'b\'', "ab"),
])
def test_existing_value_and_string_operations_are_preserved(expression, expected):
    assert _fold(expression) == expected


@pytest.mark.parametrize("expression", [
    '"a" == "a"', '"ab".substring(0, 1) == "a"',
    "'\\u0061' == 97", "'a' + 'b'",
])
def test_reference_and_unmodelled_character_operations_still_refuse(expression):
    assert _fold(expression) is folder.REFUSE


def test_actual_production_origin_receipt(tmp_path):
    (tmp_path / "actual-module-origin.json").write_text(json.dumps(_origin(), indent=2) + "\n")


@pytest.mark.parametrize("supplied", _PIN_NAMES)
def test_partial_diagnostic_pins_refuse(monkeypatch, supplied):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(supplied, "incomplete")
    with pytest.raises(AssertionError, match="partial diagnostic pins"):
        _origin()


def test_absent_diagnostic_pins_support_ordinary_environment(monkeypatch):
    for name in _PIN_NAMES:
        monkeypatch.delenv(name, raising=False)
    _origin()
