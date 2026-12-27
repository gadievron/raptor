"""Bounded natural-order list String content only; no Java execution."""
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
    _origin(os.getenv("ANALYSIS_LIST_EXTREMUM_ROOT"), os.getenv("ANALYSIS_LIST_EXTREMUM_SHA"))


def _index(expression, *, imports="import java.util.Arrays; import java.util.Collections;", members="", owner="class C",
           parameters="String unknown, java.util.List<String> list",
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


def _expr(method, elements):
    return 'Collections.' + method + '(Arrays.asList(' + elements + '))'


def test_original_indexed_natural_extremum_and_content_consumers():
    expression = _expr("max", '"blue","red","amber"')
    index, rhs = _index(expression)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    minimum = _fold(_expr("min", '"blue","red","amber"'))
    equal = _fold(expression + '.equals("red")')
    length_condition = _fold(expression + '.length() == 3')
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"max"
    assert rhs.child_by_field_name("object").text == b"Collections"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 1
    factory = arguments[0]
    assert factory.type == "method_invocation"
    assert factory.child_by_field_name("name").text == b"asList"
    assert factory.child_by_field_name("object").text == b"Arrays"
    elements = [n for n in factory.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert [n.text for n in elements] == [b'"blue"', b'"red"', b'"amber"']
    assert all(n.type == "string_literal" for n in elements)
    assert result == "red" and type(result) is str
    assert minimum == "amber"
    assert equal is True and length_condition is True


@pytest.mark.parametrize("elements,minimum,maximum", [
    ('"red"', "red", "red"),
    ('"blue","red","amber"', "amber", "red"),
    ('"red","amber","blue"', "amber", "red"),
    ('"red","red"', "red", "red"),
    ('"","red"', "", "red"),
    ('"Z","a"', "Z", "a"),
], ids=["single", "three", "order", "duplicates", "empty-string", "ascii-case"])
@pytest.mark.parametrize("method", ["min", "max"], ids=["min", "max"])
def test_manually_known_natural_order(elements, minimum, maximum, method):
    result = _fold(_expr(method, elements))
    assert result == (minimum if method == "min" else maximum)
    assert type(result) is str


@pytest.mark.parametrize("expression", [
    'Collections.max(Arrays.asList())',
    'Collections.min(Arrays.asList())',
    'Collections.max(list)',
    'Collections.max(Arrays.asList(null))',
    'Collections.max(Arrays.asList(unknown))',
    'Collections.max(Arrays.asList(new String[]{"red"}))',
    'Collections.max(java.util.List.of("red"))',
    'Collections.max(Arrays.asList(1))',
    'Collections.max(Arrays.asList("red"), comparator)',
    'Collections.max(Arrays.asList("red"),Arrays.asList("blue"))',
], ids=["empty-max", "empty-min", "list-alias", "null", "unknown", "array-varargs", "other-factory", "non-string", "comparator", "wrong-overload"])
def test_outside_closed_natural_order_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": "import java.util.Arrays;"},
    {"imports": "import java.util.Collections;"},
    {"imports": "import project.Arrays; import java.util.Collections;"},
    {"imports": "import java.util.Arrays; import project.Collections;"},
    {"parameters": "Object Collections"}, {"parameters": "Object Arrays"},
], ids=["missing-collections", "missing-arrays", "wrong-arrays", "wrong-collections", "value-collections", "value-arrays"])
def test_authentic_standard_owner_required(context):
    assert _fold(_expr("max", '"red"'), **context) is folder.REFUSE


def test_complete_input_caps_and_reference_boundary():
    at_cap = '"' + 'x' * 1024 + '"'
    beyond = '"' + 'x' * 1025 + '"'
    assert _fold(_expr("max", ','.join(['"x"'] * 8))) == "x"
    assert _fold(_expr("min", ','.join(['"x"'] * 9))) is folder.REFUSE
    assert _fold(_expr("max", at_cap)) == "x" * 1024
    assert _fold(_expr("max", '"z",' + beyond)) is folder.REFUSE
    assert _fold(_expr("min", '"",' + beyond)) is folder.REFUSE
    assert _fold(_expr("max", '"é"')) is folder.REFUSE
    assert _fold(_expr("max", '"red"') + ' == "red"') is folder.REFUSE


def test_raw_callbacks_and_deferred_context_do_not_authenticate_owners():
    expression = _expr("max", '"red"')
    _, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: "red") is folder.REFUSE
    assert _fold(expression, deferred=True) is folder.REFUSE


def test_prior_frequency_disjoint_and_math_relations_remain():
    assert _fold('Collections.frequency(Arrays.asList("red","red"),"red")') == 2
    assert _fold('Collections.disjoint(Arrays.asList("red"),Arrays.asList("blue"))') is True
    assert _fold('Math.max(1,2)', imports="import java.lang.Math;") == 2
