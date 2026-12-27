"""Prospective direct int-array equality only; no array values or JVM execution."""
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
    _origin(os.getenv("ANALYSIS_ARRAY_EQUALITY_ROOT"), os.getenv("ANALYSIS_ARRAY_EQUALITY_SHA"))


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
    return 'Arrays.equals(new int[]{' + left + '},new int[]{' + right + '})'


def test_original_indexed_two_literal_arrays_equal_by_elements():
    expression = _expr('2,1,2,-3', '2,1,2,-3')
    index, rhs = _index(expression)
    assert index.ok and rhs is not None
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"equals"
    assert rhs.child_by_field_name("object").text == b"Arrays"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children
                 if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 2
    for argument in arguments:
        assert argument.type == "array_creation_expression"
        parts = [n for n in argument.named_children
                 if n.type not in {"line_comment", "block_comment"}]
        assert [n.type for n in parts] == ["integral_type", "dimensions", "array_initializer"]
        assert parts[0].text == b"int" and parts[1].text == b"[]"
        assert len(parts[2].named_children) == 4
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is True


@pytest.mark.parametrize("left,right,expected", [
    ('', '', True), ('1', '1', True), ('1', '2', False),
    ('1,2', '2,1', False), ('1,1', '1,1', True), ('1', '1,0', False),
    ('-2147483648,0,2147483647', '-2147483648,0,2147483647', True),
    ('2,1,2,-3', '2,1,2,-4', False),
], ids=["empty", "single", "different-element", "order-matters", "duplicates",
        "different-length", "signed-int-boundaries", "late-difference"])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_elementwise_relations(left, right, expected, allow):
    result = _fold(_expr(left, right), allow=allow)
    assert result is expected


@pytest.mark.parametrize("expression", [
    'Arrays.equals(array,new int[]{1})',
    'Arrays.equals(new int[]{1},array)',
    'Arrays.equals(null,null)',
    'Arrays.equals(new int[]{unknown},new int[]{1})',
    'Arrays.equals(new int[]{1L},new int[]{1})',
    'Arrays.equals(new int[]{01},new int[]{1})',
    'Arrays.equals(new int[]{0x1},new int[]{1})',
    'Arrays.equals(new int[]{1+0},new int[]{1})',
    'Arrays.equals(new long[]{1},new long[]{1})',
    'Arrays.equals(new int[1],new int[]{0})',
    'Arrays.equals(new int[][]{{1}},new int[][]{{1}})',
    'Arrays.equals(new int[]{1},0,1,new int[]{1},0,1)',
], ids=["left-alias", "right-alias", "null-overload-unproved", "unknown-element", "long-element",
        "octal-outside-domain", "hex-outside-domain", "computed-element", "long-array",
        "dimension-allocation", "multidimensional", "range-overload"])
def test_outside_direct_int_initializer_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.Arrays;"},
    {"imports": "import java.util.Arrays; import static project.Names.*;"},
    {"parameters": "Object Arrays"},
    {"members": "static class Arrays { static boolean equals(int[] a,int[] b){ return false; } }"},
    {"owner": "class C extends Object"}, {"owner": "class C<T>"},
    {"members": "// raw \\u0061\n"},
], ids=["no-import", "foreign-import", "static-wildcard", "value-receiver", "custom-type",
        "inherited-namespace", "generic-owner", "unicode-source-unverified"])
def test_existing_authentic_arrays_target_proof_required(context):
    assert _fold(_expr('1', '1'), **context) is folder.REFUSE


def test_both_initializer_caps_checked_before_any_boolean_shortcut():
    sixty_four = ','.join(['1'] * 64)
    sixty_five = ','.join(['1'] * 65)
    at_cap = _fold(_expr(sixty_four, sixty_four))
    left_over = _fold(_expr(sixty_five, ''))
    right_over = _fold(_expr('', sixty_five))
    unknown_even_with_unequal_lengths = _fold(_expr('unknown', ''))
    assert at_cap is True
    assert left_over is folder.REFUSE and right_over is folder.REFUSE
    assert unknown_even_with_unequal_lengths is folder.REFUSE


def test_comment_trivia_and_existing_arrays_neighbors():
    value = _fold('Arrays.equals(new int[]{1,/* element */2,},/* other */new int[]{1,2})')
    string = _fold('Arrays.toString(new int[]{2,1,2})')
    search = _fold('Arrays.binarySearch(new int[]{1,3},3)')
    assert value is True and string == '[2, 1, 2]' and search == 1


def test_raw_callbacks_do_not_authenticate_standard_arrays():
    index, rhs = _index(_expr('1', '1'))
    assert index.ok and rhs is not None
    result = folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE)
    assert result is folder.REFUSE


def test_partial_diagnostic_pins_refuse():
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(str(SRC), None)
