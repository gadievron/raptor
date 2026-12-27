"""Bounded direct int-array content hash only; no Java execution."""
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
    _origin(os.getenv("ANALYSIS_ARRAY_CONTENT_HASH_ROOT"), os.getenv("ANALYSIS_ARRAY_CONTENT_HASH_SHA"))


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


def _expr(elements):
    return 'Arrays.hashCode(new int[]{' + elements + '})'


def test_original_indexed_array_content_hash_and_condition():
    expression = _expr("1,2")
    index, rhs = _index(expression)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    condition = _fold(expression + " == 994")
    overflow = _fold(_expr("2147483647,2147483647"))
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"hashCode"
    assert rhs.child_by_field_name("object").text == b"Arrays"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 1 and arguments[0].type == "array_creation_expression"
    parts = [n for n in arguments[0].named_children if n.type not in {"line_comment", "block_comment"}]
    assert [n.type for n in parts] == ["integral_type", "dimensions", "array_initializer"]
    assert parts[0].text == b"int" and parts[1].text == b"[]"
    assert result == 994 and type(result) is int
    assert condition is True and overflow == 929


@pytest.mark.parametrize("elements,expected", [('', 1), ('1', 32), ('1,2', 994), ('2,1', 1024), ('0,0', 961), ('-1', 30), ('2147483647', -2147483618), ('2147483647,2147483647', 929), ('-2147483648', -2147483617), ('0,31', 992)], ids=['empty', 'single', 'pair', 'reverse', 'zeroes', 'negative', 'signed-wrap', 'second-wrap', 'minimum', 'collision-content'])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_signed_content_hash(elements, expected, allow):
    result = _fold(_expr(elements), allow=allow)
    assert type(result) is int and result == expected


@pytest.mark.parametrize("expression", [
    'Arrays.hashCode(array)', 'Arrays.hashCode((int[])null)',
    'Arrays.hashCode(new byte[]{1})', 'Arrays.hashCode(new long[]{1})',
    'Arrays.hashCode(new int[]{1,unknown})', 'Arrays.hashCode(new int[]{1L})',
    'Arrays.hashCode(new int[]{0x1})', 'Arrays.hashCode(new int[0])',
    'Arrays.deepHashCode(new Object[]{1})', '(new int[]{1}).hashCode()',
], ids=["array-alias", "null-array", "byte-array", "long-array", "unknown-element", "long-element", "nondecimal", "dimension-only", "deepHashCode", "instance-identity"])
def test_outside_closed_array_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.Arrays;"},
    {"parameters": "Object Arrays"}, {"members": "Object Arrays;"},
    {"owner": "class C<Arrays>"}, {"owner": "class C extends Holder"},
], ids=["missing-import", "wrong-import", "value-parameter", "value-field", "type-parameter", "inherited"])
def test_authentic_arrays_owner_required(context):
    assert _fold(_expr("1"), **context) is folder.REFUSE


def test_complete_array_caps_and_source_proof():
    sixty_four = ','.join(['1'] * 64)
    sixty_five = ','.join(['1'] * 65)
    assert _fold(_expr(sixty_four)) == 1634204673
    assert _fold(_expr(sixty_five)) is folder.REFUSE
    assert _fold(_expr("2147483648")) is folder.REFUSE
    assert _fold(_expr("-2147483649")) is folder.REFUSE
    expression = _expr("1")
    _, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: 1) is folder.REFUSE
    assert _fold(expression, deferred=True) is folder.REFUSE


def test_content_hash_collision_does_not_upgrade_equality_or_identity():
    assert _fold(_expr("0,31")) == 992
    assert _fold(_expr("1,0")) == 992
    assert _fold('Arrays.equals(new int[]{0,31},new int[]{1,0})') is False
    assert _fold('"abc".hashCode()') == 96354
