"""Prospective direct nullable String predicate only; no reference identity or JVM execution."""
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
    _origin(os.getenv("ANALYSIS_NULLABLE_EQUALITY_ROOT"), os.getenv("ANALYSIS_NULLABLE_EQUALITY_SHA"))


def _index(expression, *, imports="import java.util.Objects;", members="", owner="class C",
           parameters="String unknown, Object object",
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


def test_original_indexed_direct_nulls_compare_equal():
    expression = 'Objects.equals(null,null)'
    index, rhs = _index(expression)
    assert index.ok and rhs is not None
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"equals"
    assert rhs.child_by_field_name("object").text == b"Objects"
    args = rhs.child_by_field_name("arguments").named_children
    assert len(args) == 2 and all(n.type == "null_literal" for n in args)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is True


@pytest.mark.parametrize("expression,expected", [
    ('Objects.equals(null,null)', True),
    ('Objects.equals(null,"safe")', False),
    ('Objects.equals("safe",null)', False),
    ('Objects.equals("safe","safe")', True),
    ('Objects.equals("safe","SAFE")', False),
    ('Objects.equals("","")', True),
    ('Objects.equals("",null)', False),
    (r'Objects.equals("\0","\0")', True),
], ids=["both-null", "left-null", "right-null", "same-content", "case-sensitive",
        "both-empty", "empty-not-null", "nul-content"])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_nullable_predicates(expression, expected, allow):
    assert _fold(expression, allow=allow) is expected


@pytest.mark.parametrize("expression", [
    'Objects.equals(null,unknown)', 'Objects.equals(unknown,null)',
    'Objects.equals("safe",unknown)', 'Objects.equals(object,object)',
    'Objects.equals(1,1)', "Objects.equals('a','a')",
    'Objects.equals(true,true)', 'Objects.equals(new String[]{"a"},new String[]{"a"})',
    'Objects.equals("a"+"b","ab")', r'Objects.equals("\200","\200")',
    'Objects.equals(null)', 'Objects.equals(null,null,null)',
], ids=["unknown-after-null", "unknown-before-null", "unknown-after-known", "objects-unproved",
        "boxed-int", "char", "boxed-bool", "array-identity-unproved", "computed-outside-domain",
        "nonascii-decoded", "arity-short", "arity-long"])
def test_outside_direct_nullable_ascii_string_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.Objects;"},
    {"imports": "import java.util.Objects; import static project.Names.*;"},
    {"parameters": "Object Objects"},
    {"members": "static class Objects { static boolean equals(Object a,Object b){return false;} }"},
    {"owner": "class C extends Object"}, {"owner": "class C<T>"},
    {"members": "// raw \\u0061\n"},
], ids=["no-import", "foreign-import", "static-wildcard", "value-receiver", "custom-type",
        "inherited-namespace", "generic-owner", "unicode-unverified"])
def test_existing_authentic_standard_objects_target_required(context):
    assert _fold('Objects.equals(null,null)', **context) is folder.REFUSE


def test_both_literal_caps_checked_before_null_shortcuts():
    at_cap = '"' + 'x' * 4096 + '"'
    over_cap = '"' + 'x' * 4097 + '"'
    equal_cap = _fold('Objects.equals(' + at_cap + ',' + at_cap + ')')
    left_over = _fold('Objects.equals(' + over_cap + ',null)')
    right_over = _fold('Objects.equals(null,' + over_cap + ')')
    assert equal_cap is True
    assert left_over is folder.REFUSE and right_over is folder.REFUSE


def test_trivia_and_prior_fallback_and_string_neighbors_preserved():
    nullable = _fold('Objects.equals(/*left*/null,/*right*/"safe")')
    fallback = _fold('Objects.requireNonNullElse(null,"safe")')
    string = _fold('"safe".equals("safe")')
    assert nullable is False and fallback == 'safe' and string is True


def test_raw_callbacks_do_not_authenticate_standard_objects():
    index, rhs = _index('Objects.equals(null,null)')
    assert index.ok and rhs is not None
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE) is folder.REFUSE


def test_partial_diagnostic_pins_refuse():
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(str(SRC), None)
