"""Bounded literal-list multiplicity only; no collection values or Java execution."""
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
    _origin(os.getenv("ANALYSIS_LIST_FREQUENCY_ROOT"), os.getenv("ANALYSIS_LIST_FREQUENCY_SHA"))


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


def _expr(elements, sought):
    return 'Collections.frequency(Arrays.asList(' + elements + '),' + sought + ')'


def test_original_indexed_frequency_and_condition_are_known():
    expression = _expr('"red","blue","red"', '"red"')
    index, rhs = _index(expression)
    condition_index, condition = _index(expression + " == 2")
    result = folder.fold_expr_at(None, rhs, rhs, index)
    truth = folder.fold_expr_at(None, condition, condition, condition_index)
    false_index, false_condition = _index(expression + " == 1")
    false_truth = folder.fold_expr_at(None, false_condition, false_condition, false_index)
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"frequency"
    assert rhs.child_by_field_name("object").text == b"Collections"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 2 and arguments[1].type == "string_literal"
    factory = arguments[0]
    assert factory.type == "method_invocation"
    assert factory.child_by_field_name("name").text == b"asList"
    assert factory.child_by_field_name("object").text == b"Arrays"
    elements = [n for n in factory.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert [n.text for n in elements] == [b'"red"', b'"blue"', b'"red"']
    assert all(n.type == "string_literal" for n in elements)
    assert result == 2 and type(result) is int
    assert truth is True and false_truth is False


@pytest.mark.parametrize("elements,sought,expected", [
    ('', '"red"', 0), ('"red"', '"red"', 1), ('"blue"', '"red"', 0),
    ('"red","blue","red"', '"red"', 2),
    ('"red","red","blue"', '"red"', 2),
    ('"Red","red"', '"red"', 1),
    ('"","red",""', '""', 2),
    ('"x","x","x","x","x","x","x","x"', '"x"', 8),
], ids=["empty", "single", "absent", "duplicate", "order", "case", "empty-string", "max-elements"])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_multiplicity(elements, sought, expected, allow):
    result = _fold(_expr(elements, sought), allow=allow)
    assert type(result) is int and result == expected


@pytest.mark.parametrize("expression", [
    'Collections.frequency(list,"red")',
    'Collections.frequency(Arrays.asList(),unknown)',
    'Collections.frequency(Arrays.asList(unknown),"red")',
    'Collections.frequency(Arrays.asList(null),"red")',
    'Collections.frequency(Arrays.asList("red"),null)',
    'Collections.frequency(Arrays.asList(new String[]{"red"}),"red")',
    'Collections.frequency(java.util.List.of("red"),"red")',
    'Collections.frequency(Arrays.asList(1),"red")',
    'Collections.frequency(Arrays.asList("red"),1)',
    'Collections.frequency(Arrays.asList("red"),"r"+"ed")',
    'Collections.frequency(Arrays.asList("red"))',
    'Collections.frequency(Arrays.asList("red"),"red","red")',
], ids=["list-alias", "unknown-even-empty", "unknown-element", "null-element", "null-needle", "array-varargs", "other-factory", "non-string-element", "non-string-needle", "computed-needle", "arity-short", "arity-long"])
def test_outside_closed_factory_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": "import java.util.Arrays;"},
    {"imports": "import java.util.Collections;"},
    {"imports": "import project.Arrays; import java.util.Collections;"},
    {"imports": "import java.util.Arrays; import project.Collections;"},
    {"parameters": "Object Collections"}, {"parameters": "Object Arrays"},
], ids=["missing-collections", "missing-arrays", "wrong-arrays", "wrong-collections", "value-collections", "value-arrays"])
def test_authentic_standard_owner_required(context):
    assert _fold(_expr('"red"', '"red"'), **context) is folder.REFUSE


def test_caps_validate_both_inputs_and_keep_original_relations():
    assert _fold(_expr(','.join(['"x"'] * 9), '"x"')) is folder.REFUSE
    at_cap = '"' + 'x' * 1024 + '"'
    beyond = '"' + 'x' * 1025 + '"'
    assert _fold(_expr(at_cap, at_cap)) == 1
    assert _fold(_expr('', beyond)) is folder.REFUSE
    assert _fold(_expr(beyond, '"x"')) is folder.REFUSE
    assert _fold(_expr('"\351"', '"x"')) is folder.REFUSE
    assert _fold('Collections.disjoint(Arrays.asList("a"),Arrays.asList("b"))') is True
    assert _fold('"red".equals("red")') is True


def test_deferred_context_does_not_invent_static_owner_proof():
    assert _fold(_expr('"red"', '"red"'), deferred=True) is folder.REFUSE
