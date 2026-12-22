"""Bounded signed-int highest/lowest set-bit masks only; no Java execution."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

SRC = Path(__file__).resolve().parents[3]
CHARSET_IMPORT = "import java.nio.charset.StandardCharsets;"


def _origin(root=None, sha=None):
    actual = Path(folder.__file__).resolve()
    assert actual == SRC / "core/analysis/const_fold_java.py"
    if root is not None or sha is not None:
        assert root is not None and sha is not None, "partial origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_EXTREME_BIT_ROOT"), os.getenv("ANALYSIS_EXTREME_BIT_SHA"))


def _index(expression, *, imports="import java.lang.Integer;", members="", owner="class C",
           parameters="int unknown",
           deferred=False):
    prefix = imports + "\n" + owner + " { " + members + " void m(" + parameters + ") throws Exception {\n"
    if deferred:
        prefix += "java.util.function.Supplier<Object> deferred = () -> {\n"
    source = prefix + "Object result = " + expression + ";\n"
    source += "return result; };\n" if deferred else ""
    source += "} }\n"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    line = prefix.count("\n") + 1
    if not index.ok:
        assert folder._parser() is not None, "retained original native Java parser required"
        return index, None
    rhs = index.rhs_at(line, "result")
    if rhs is None:
        return index, None  # An unindexed source context supplies no proof.
    assert rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


def _expr(method, argument):
    return 'Integer.' + method + '(' + argument + ')'


def test_original_indexed_set_bit_masks_and_conditions():
    expression = _expr("highestOneBit", "12")
    index, rhs = _index(expression)
    highest = folder.fold_expr_at(None, rhs, rhs, index)
    lowest = _fold(_expr("lowestOneBit", "12"))
    condition = _fold(expression + " == 8")
    negative = _fold(_expr("highestOneBit", "-1"))
    minimum = _fold(_expr("lowestOneBit", "-2147483648"))
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"highestOneBit"
    assert rhs.child_by_field_name("object").text == b"Integer"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 1 and arguments[0].type == "decimal_integer_literal"
    assert arguments[0].text == b"12"
    assert highest == 8 and type(highest) is int
    assert lowest == 4 and type(lowest) is int
    assert negative == -2147483648 and minimum == -2147483648
    assert condition is True


@pytest.mark.parametrize("argument,highest,lowest", [
    ('0', 0, 0), ('1', 1, 1), ('3', 2, 1), ('12', 8, 4),
    ('-1', -2147483648, 1), ('-2', -2147483648, 2),
    ('-2147483648', -2147483648, -2147483648),
    ('2147483647', 1073741824, 1),
    ('0x80000000', -2147483648, -2147483648), ('~0', -2147483648, 1),
], ids=["zero", "one", "three", "twelve", "minus-one", "minus-two", "minimum", "maximum", "high-bit-pattern", "complement"])
@pytest.mark.parametrize("method", ["highestOneBit", "lowestOneBit"], ids=["highest", "lowest"])
def test_manually_known_signed32_mask(argument, highest, lowest, method):
    result = _fold(_expr(method, argument))
    expected = highest if method == "highestOneBit" else lowest
    assert type(result) is int and result == expected


@pytest.mark.parametrize("expression", [
    'Integer.highestOneBit()', 'Integer.lowestOneBit(1,2)',
    'Integer.highestOneBit(1L)', 'Integer.lowestOneBit(-1L)',
    'Integer.highestOneBit(2147483648)',
    'Integer.lowestOneBit(2147483647+1)',
    'Integer.highestOneBit(unknown)', 'Integer.lowestOneBit((Integer)null)',
    'Integer.highestOneBit(1.0)', 'Integer.lowestOneBit((int)1)',
    'Integer.highestOneBit(Integer.MIN_VALUE)',
    'java.lang.Integer.lowestOneBit(1)',
], ids=["arity-zero", "arity-many", "long", "negative-long", "magnitude", "overflow", "unknown", "boxed-null", "double", "cast", "field-width-unproved", "qualified-target-unadmitted"])
def test_unproved_int_width_value_or_arity_refuses(expression):
    assert _fold(expression) is folder.REFUSE
    assert _fold(expression, allow=True) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.Integer;"},
    {"parameters": "Object Integer"}, {"members": "Object Integer;"},
    {"owner": "class C<Integer>"}, {"owner": "class C extends Holder"},
], ids=["missing-import", "wrong-import", "value-parameter", "value-field", "type-parameter", "inherited"])
def test_authentic_integer_owner_required(context):
    assert _fold(_expr("highestOneBit", "12"), **context) is folder.REFUSE


def test_raw_callbacks_and_deferred_source_are_not_owner_proof():
    expression = _expr("highestOneBit", "12")
    _, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: 12) is folder.REFUSE
    assert _fold(expression, deferred=True) is folder.REFUSE


def test_owned_custom_integer_literal_method_keeps_priority(tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    (project / "Integer.java").write_text("package project; public class Integer { public static int highestOneBit(int value) { return 7; } }")
    source = "import project.Integer;\nclass C { void m() {\nObject result = Integer.highestOneBit(12);\n} }\n"
    caller = tmp_path / "C.java"
    caller.write_text(source)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1), java_file_path=str(caller), repo_root=str(tmp_path))
    rhs = index.rhs_at(3, "result")
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert index.ok and index.xfile is not None and rhs is not None
    assert type(result) is int and result == 7


def test_prior_bit_queries_and_arithmetic_unchanged():
    assert _fold("Integer.bitCount(-1)") == 32
    assert _fold("Integer.numberOfLeadingZeros(1)") == 31
    assert _fold("Integer.numberOfTrailingZeros(-2147483648)") == 31
    assert _fold("Integer.compare(-1,1)") == -1
