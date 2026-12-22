"""Bounded direct int-array first-difference index only; no Java execution."""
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
    _origin(os.getenv("ANALYSIS_ARRAY_MISMATCH_ROOT"), os.getenv("ANALYSIS_ARRAY_MISMATCH_SHA"))


def _index(expression, *, imports="import java.util.Arrays;", members="", owner="class C",
           parameters="int unknown, int[] array",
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


def _expr(left, right):
    return 'Arrays.mismatch(new int[]{' + left + '},new int[]{' + right + '})'


def test_original_indexed_mismatch_and_conditions():
    expression = _expr("1,2,3", "1,8,3")
    index, rhs = _index(expression)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    equal = _fold(_expr("1,2", "1,2"))
    prefix_result = _fold(_expr("1,2", "1,2,3"))
    condition = _fold(expression + " == 1")
    false_condition = _fold(expression + " == 0")
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"mismatch"
    assert rhs.child_by_field_name("object").text == b"Arrays"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 2
    for array in arguments:
        assert array.type == "array_creation_expression"
        parts = [n for n in array.named_children if n.type not in {"line_comment", "block_comment"}]
        assert [n.type for n in parts] == ["integral_type", "dimensions", "array_initializer"]
        assert parts[0].text == b"int" and parts[1].text == b"[]"
    assert result == 1 and type(result) is int
    assert equal == -1 and prefix_result == 2
    assert condition is True and false_condition is False


@pytest.mark.parametrize("left,right,expected", [
    ('', '', -1), ('1,-2,1', '1,-2,1', -1),
    ('-1,0', '0,9', 0), ('1,2,3', '1,8,3', 1),
    ('1,2,3', '1,2,8', 2), ('1,2', '1,2,3', 2),
    ('1,2,3', '1,2', 2), ('', '1,2', 0),
], ids=["both-empty", "equal", "first", "middle", "last", "prefix-left", "prefix-right", "empty-prefix"])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_first_difference(left, right, expected, allow):
    result = _fold(_expr(left, right), allow=allow)
    assert type(result) is int and result == expected


@pytest.mark.parametrize("expression", [
    'Arrays.mismatch(array,new int[]{1})', 'Arrays.mismatch(new int[]{1},array)',
    'Arrays.mismatch(null,new int[]{1})', 'Arrays.mismatch(new int[]{1},null)',
    'Arrays.mismatch(new byte[]{1},new byte[]{2})',
    'Arrays.mismatch(new long[]{1},new long[]{2})',
    'Arrays.mismatch(new int[]{0,unknown},new int[]{1,2})',
    'Arrays.mismatch(new int[]{1,2},new int[]{0,unknown})',
    'Arrays.mismatch(new int[]{1L},new int[]{2})',
    'Arrays.mismatch(new int[]{0x1},new int[]{2})',
    'Arrays.mismatch(new int[0],new int[]{})',
    'Arrays.mismatch(new int[]{1},0,1,new int[]{2},0,1)',
], ids=["left-alias", "right-alias", "left-null", "right-null", "byte-arrays", "long-arrays", "late-unknown-left", "late-unknown-right", "long-element", "nondecimal-element", "dimension-only", "range-overload"])
def test_outside_closed_array_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.Arrays;"},
    {"parameters": "Object Arrays"}, {"members": "Object Arrays;"},
    {"owner": "class C<Arrays>"}, {"owner": "class C extends Holder"},
], ids=["missing-import", "wrong-import", "value-parameter", "value-field", "type-parameter", "inherited"])
def test_authentic_arrays_owner_required(context):
    assert _fold(_expr("1", "2"), **context) is folder.REFUSE


def test_both_complete_array_caps_before_difference_or_prefix():
    sixty_four = ','.join(['1'] * 64)
    sixty_five = ','.join(['1'] * 65)
    assert _fold(_expr(sixty_four, sixty_four)) == -1
    assert _fold(_expr(sixty_five, '')) is folder.REFUSE
    assert _fold(_expr('', sixty_five)) is folder.REFUSE
    assert _fold(_expr("2147483648", "0")) is folder.REFUSE
    assert _fold(_expr("0", "-2147483649")) is folder.REFUSE


def test_raw_callbacks_and_deferred_source_are_not_owner_proof():
    expression = _expr("1", "2")
    _, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: 1) is folder.REFUSE
    assert _fold(expression, deferred=True) is folder.REFUSE


def test_existing_array_equality_and_ordering_preserved():
    assert _fold('Arrays.equals(new int[]{1,-2},new int[]{1,-2})') is True
    assert _fold('Arrays.compare(new int[]{-1},new int[]{1})') == -1
    assert _fold('Arrays.compareUnsigned(new int[]{-1},new int[]{1})') == 1
