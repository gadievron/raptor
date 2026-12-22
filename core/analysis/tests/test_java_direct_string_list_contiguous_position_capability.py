"""Bounded contiguous-list positions only; no Java execution."""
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
    _origin(os.getenv("ANALYSIS_LIST_POSITION_ROOT"), os.getenv("ANALYSIS_LIST_POSITION_SHA"))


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


def _expr(method, source, target):
    return 'Collections.' + method + '(Arrays.asList(' + source + '),Arrays.asList(' + target + '))'


def test_original_indexed_contiguous_positions_and_conditions():
    source = '"red","blue","green","blue","green"'
    target = '"blue","green"'
    expression = _expr("indexOfSubList", source, target)
    index, rhs = _index(expression)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    last = _fold(_expr("lastIndexOfSubList", source, target))
    condition = _fold(expression + " == 1")
    absent_condition = _fold(expression + " == -1")
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"indexOfSubList"
    assert rhs.child_by_field_name("object").text == b"Collections"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 2
    for factory in arguments:
        assert factory.type == "method_invocation"
        assert factory.child_by_field_name("name").text == b"asList"
        assert factory.child_by_field_name("object").text == b"Arrays"
        elements = [n for n in factory.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
        assert all(n.type == "string_literal" for n in elements)
    assert result == 1 and type(result) is int
    assert last == 3 and type(last) is int
    assert condition is True and absent_condition is False


@pytest.mark.parametrize("source,target,first,last", [
    ('', '', 0, 0), ('"a","b","c"', '', 0, 3), ('', '"x"', -1, -1),
    ('"a","a","a"', '"a","a"', 0, 1),
    ('"a","b","a","b"', '"a","b"', 0, 2),
    ('"a","b"', '"b","a"', -1, -1),
    ('"","a",""', '""', 0, 2),
    ('"a"', '"a","a"', -1, -1),
], ids=["both-empty", "empty-target", "empty-source", "overlap", "duplicates", "wrong-order", "empty-string", "target-longer"])
@pytest.mark.parametrize("method", ["indexOfSubList", "lastIndexOfSubList"], ids=["first", "last"])
def test_manually_known_contiguous_positions(source, target, first, last, method):
    result = _fold(_expr(method, source, target))
    expected = first if method == "indexOfSubList" else last
    assert type(result) is int and result == expected


@pytest.mark.parametrize("expression", [
    'Collections.indexOfSubList(list,Arrays.asList("a"))',
    'Collections.indexOfSubList(Arrays.asList("a"),list)',
    'Collections.indexOfSubList(Arrays.asList(unknown),Arrays.asList())',
    'Collections.indexOfSubList(Arrays.asList(),Arrays.asList(unknown))',
    'Collections.indexOfSubList(Arrays.asList(null),Arrays.asList())',
    'Collections.lastIndexOfSubList(Arrays.asList(),Arrays.asList(null))',
    'Collections.indexOfSubList(Arrays.asList(new String[]{"a"}),Arrays.asList())',
    'Collections.indexOfSubList(java.util.List.of("a"),Arrays.asList())',
    'Collections.indexOfSubList(Arrays.asList(1),Arrays.asList())',
    'Collections.indexOfSubList(Arrays.asList(),Arrays.asList("a"+"b"))',
    'Collections.indexOfSubList(Arrays.asList("a"))',
    'Collections.indexOfSubList(Arrays.asList(),Arrays.asList(),Arrays.asList())',
], ids=["source-alias", "target-alias", "unknown-source-even-empty-target", "unknown-target-even-empty-source", "null-source", "null-target", "array-varargs", "other-factory", "non-string", "computed-element", "arity-short", "arity-long"])
def test_outside_closed_list_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": "import java.util.Arrays;"},
    {"imports": "import java.util.Collections;"},
    {"imports": "import project.Arrays; import java.util.Collections;"},
    {"imports": "import java.util.Arrays; import project.Collections;"},
    {"parameters": "Object Collections"}, {"parameters": "Object Arrays"},
], ids=["missing-collections", "missing-arrays", "wrong-arrays", "wrong-collections", "value-collections", "value-arrays"])
def test_authentic_standard_owner_required(context):
    assert _fold(_expr("indexOfSubList", '"a"', '"a"'), **context) is folder.REFUSE


def test_both_complete_input_caps_precede_empty_shortcuts():
    eight = ','.join(['"a"'] * 8)
    nine = ','.join(['"a"'] * 9)
    assert _fold(_expr("lastIndexOfSubList", eight, '"a"')) == 7
    assert _fold(_expr("indexOfSubList", nine, '')) is folder.REFUSE
    assert _fold(_expr("lastIndexOfSubList", '', nine)) is folder.REFUSE
    at_cap = '"' + 'x' * 1024 + '"'
    beyond = '"' + 'x' * 1025 + '"'
    assert _fold(_expr("indexOfSubList", at_cap, at_cap)) == 0
    assert _fold(_expr("indexOfSubList", beyond, '')) is folder.REFUSE
    assert _fold(_expr("indexOfSubList", '', beyond)) is folder.REFUSE
    assert _fold(_expr("indexOfSubList", '"é"', '')) is folder.REFUSE


def test_complete_source_and_prior_relations_remain_required():
    expression = _expr("indexOfSubList", '"a"', '"a"')
    assert _fold(expression, members="// é\n") is folder.REFUSE
    assert _fold(expression, deferred=True) is folder.REFUSE
    assert _fold('Collections.frequency(Arrays.asList("a","a"),"a")') == 2
    assert _fold('Collections.max(Arrays.asList("blue","red"))') == "red"


def test_raw_scalar_callbacks_cannot_authenticate_library_owners():
    expression = _expr("indexOfSubList", '"a"', '"a"')
    _, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: "a") is folder.REFUSE
