"""Prospective two literal-list content intersection only; no list values or JVM execution."""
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
    _origin(os.getenv("ANALYSIS_LIST_DISJOINT_ROOT"), os.getenv("ANALYSIS_LIST_DISJOINT_SHA"))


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


def _expr(left, right):
    return 'Collections.disjoint(Arrays.asList(' + left + '),Arrays.asList(' + right + '))'


def test_original_indexed_two_literal_lists_share_an_element():
    expression = _expr('"safe","shared"', '"other","shared"')
    index, rhs = _index(expression)
    assert index.ok and rhs is not None
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"disjoint"
    assert rhs.child_by_field_name("object").text == b"Collections"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children
                 if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 2
    for argument in arguments:
        assert argument.type == "method_invocation"
        assert argument.child_by_field_name("name").text == b"asList"
        assert argument.child_by_field_name("object").text == b"Arrays"
        elements = argument.child_by_field_name("arguments").named_children
        assert len(elements) == 2 and all(n.type == "string_literal" for n in elements)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is False


@pytest.mark.parametrize("left,right,expected", [
    ('', '', True), ('', '"a"', True), ('"a"', '', True),
    ('"a"', '"b"', True), ('"a"', '"a"', False),
    ('"a","b"', '"b","a"', False),
    ('"a","a"', '"b","b"', True),
    ('"","a"', '""', False),
], ids=["both-empty", "left-empty", "right-empty", "disjoint", "common",
        "order-insensitive", "duplicates", "empty-string-common"])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_content_intersection(left, right, expected, allow):
    result = _fold(_expr(left, right), allow=allow)
    assert result is expected


@pytest.mark.parametrize("expression", [
    'Collections.disjoint(list,Arrays.asList("a"))',
    'Collections.disjoint(Arrays.asList("a"),list)',
    'Collections.disjoint(Arrays.asList(unknown),Arrays.asList())',
    'Collections.disjoint(Arrays.asList(),Arrays.asList(unknown))',
    'Collections.disjoint(Arrays.asList(null),Arrays.asList("a"))',
    'Collections.disjoint(Arrays.asList(new String[]{"a"}),Arrays.asList("a"))',
    'Collections.disjoint(java.util.List.of("a"),Arrays.asList("a"))',
    'Collections.disjoint(Arrays.asList(1),Arrays.asList(1))',
    'Collections.disjoint(Arrays.asList("a"+"b"),Arrays.asList("ab"))',
    r'Collections.disjoint(Arrays.asList("\351"),Arrays.asList("x"))',
    'Collections.disjoint(Arrays.asList("a"))',
    'Collections.disjoint(Arrays.asList("a"),Arrays.asList("b"),Arrays.asList())',
], ids=["left-alias", "right-alias", "unknown-even-right-empty", "unknown-even-left-empty",
        "null-varargs-unproved", "array-varargs-unproved", "other-factory", "non-string-elements",
        "computed-string", "nonascii-decoded", "arity-short", "arity-long"])
def test_unknown_or_outside_factory_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": "import java.util.Arrays;"},
    {"imports": "import java.util.Collections;"},
    {"imports": "import project.Arrays; import java.util.Collections;"},
    {"imports": "import java.util.Arrays; import project.Collections;"},
    {"parameters": "Object Collections"}, {"parameters": "Object Arrays"},
    {"owner": "class C<T>"},
    {"imports": "import java.util.Arrays; import java.util.Collections; import static project.Names.*;"},
], ids=["missing-collections-import", "missing-arrays-import", "foreign-arrays", "foreign-collections",
        "outer-value-receiver", "factory-value-receiver", "generic-owner", "static-wildcard"])
def test_both_existing_standard_target_proofs_are_required(context):
    assert _fold(_expr('"a"', '"b"'), **context) is folder.REFUSE


def test_both_full_input_caps_checked_before_empty_shortcut():
    eight = ','.join(['"a"'] * 8)
    nine = ','.join(['"a"'] * 9)
    bound_literal = '"' + 'x' * 1024 + '"'
    over_literal = '"' + 'x' * 1025 + '"'
    at_count = _fold(_expr(eight, eight))
    at_literal = _fold(_expr(bound_literal, bound_literal))
    left_count_over = _fold(_expr(nine, ''))
    right_count_over = _fold(_expr('', nine))
    left_literal_over = _fold(_expr(over_literal, ''))
    right_literal_over = _fold(_expr('', over_literal))
    assert at_count is False and at_literal is False
    assert left_count_over is folder.REFUSE and right_count_over is folder.REFUSE
    assert left_literal_over is folder.REFUSE and right_literal_over is folder.REFUSE


def test_trivia_and_prior_terminal_neighbors_remain():
    value = _fold('Collections.disjoint(Arrays.asList(/* left */"a"),Arrays.asList(/* right */"b"))')
    cardinality = _fold('Collections.nCopies(3,"a").size()')
    array_equality = _fold('Arrays.equals(new int[]{1,2},new int[]{1,2})')
    assert value is True and cardinality == 3 and array_equality is True


def test_raw_callbacks_do_not_authenticate_standard_factories():
    index, rhs = _index(_expr('"a"', '"b"'))
    assert index.ok and rhs is not None
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE) is folder.REFUSE


def test_partial_diagnostic_pins_refuse():
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(str(SRC), None)
