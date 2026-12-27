"""Bounded variadic String.join content through the original native index.

No Java target execution, CFG construction, reaching-defs/gate or array model.
"""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, digest=None):
    actual = Path(folder.__file__).resolve()
    assert actual == SRC / "core/analysis/const_fold_java.py"
    if root is not None or digest is not None:
        assert root is not None and digest is not None, "partial join origin pins"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin(os.getenv("ANALYSIS_STRING_JOIN_ROOT"), os.getenv("ANALYSIS_STRING_JOIN_SHA256"))


def _index(expression, *, imports="import java.lang.String;", parameters="String unknown",
           members="", owner="class C"):
    prefix = imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
    source = prefix + "Object result = " + expression + ";\n} }\n"
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    line = prefix.count("\n") + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source, language="java"), "native Java index required"
        assert folder._parser() is not None, "retained original Java grammar required"
        assert index.rhs_at(line, "result") is None
        return index, None
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


def test_original_indexed_join_has_exact_delimiter_content():
    result = _fold('String.join("-", "safe", "value")')
    assert type(result) is str and result == "safe-value"


@pytest.mark.parametrize("expression,expected", [
    ('String.join("-")', ""),
    ('String.join("-", "solo")', "solo"),
    ('String.join("", "a", "b", "c")', "abc"),
    ('String.join("-", "", "")', "-"),
    ('String.join("::", "", "x", "")', "::x::"),
    ('String.join("--", "a-b", "c")', "a-b--c"),
    ('String.join("%s", "a", "%s")', "a%s%s"),
    ('String.join(/* delimiter */ ":", /* first */ "left", "right")', "left:right"),
    ('String.join("-", "safe", "value").length()', 10),
    ('String.join("-", "safe", "value").equals("safe-value")', True),
    ('String.join(":", "a", String.join("-", "b", "c"))', "a:b-c"),
    ('String.join("-", "a".concat("b"), "c")', "ab-c"),
], ids=["no-elements", "one-element", "empty-delimiter", "empty-elements", "edge-empty-elements",
        "delimiter-in-element", "no-template-expansion", "comments", "length", "equals", "nested-join", "known-content"])
@pytest.mark.parametrize("allow", [False, True], ids=["value", "allow-abstract"])
def test_manual_content_vectors_and_existing_consumers(expression, expected, allow):
    result = _fold(expression, allow=allow)
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize("expression", [
    'String.join()', 'String.join(null,"x")',
    'String.join("-",(CharSequence)null)',
    'String.join("-",(CharSequence[])null)',
    'String.join("-",new String[]{"a","b"})',
    'String.join("-",java.util.List.of("a","b"))',
    'String.join(unknown,"x")', 'String.join("-",unknown)',
    'String.join("-",1)', 'String.join("-",true)', "String.join(\"-\",'x')",
    'String.join("é","x")', 'String.join("-","é")',
    'java.lang.String.join("-","a","b")',
    'String.join("-","a","b") == "a-b"',
    'String.join("-","a","b") != "a-b"',
], ids=["no-delimiter", "null-delimiter", "null-element", "null-array", "array-overload", "iterable-overload",
        "unknown-delimiter", "unknown-element", "integer", "boolean", "char", "nonascii-delimiter", "nonascii-element",
        "unadmitted-qualified-owner", "reference-equal", "reference-unequal"])
def test_unknown_overloads_abstract_and_identity_are_not_promoted(expression):
    observed = [_fold(expression, allow=allow) for allow in (False, True)]
    assert all(value is folder.REFUSE for value in observed)


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import custom.String;"},
    {"imports": "import java.lang.String; import static custom.Names.*;"},
    {"imports": "import java.lang.String; import static custom.Names.String;"},
    {"parameters": "Object String"}, {"members": "Object String;"},
    {"members": "class String {}"}, {"owner": "class C extends Base"}, {"owner": "class C<T>"},
], ids=["no-import", "foreign-import", "static-wildcard", "static-value", "formal", "field", "nested-type", "inherited", "generic-owner"])
def test_standard_string_namespace_proof_is_required(context):
    result = _fold('String.join("-","a","b")', **context)
    assert result is folder.REFUSE


def test_raw_callbacks_cannot_authenticate_the_static_target():
    _native, rhs = _index('String.join("-","a","b")')
    known = folder.fold_expr(rhs, lambda _name, _depth: "known")
    abstract = folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE, allow_taint_free=True)
    assert known is folder.REFUSE and abstract is folder.REFUSE


def test_arity_and_output_bounds_preserve_exact_closed_content():
    eight = _fold('String.join("-",' + ','.join(['"x"'] * 8) + ')')
    ninth = _fold('String.join("-",' + ','.join(['"x"'] * 9) + ')')
    exact = _fold('String.join("#","' + 'a' * 2047 + '","' + 'b' * 2048 + '")')
    excess = _fold('String.join("#","' + 'a' * 2047 + '","' + 'b' * 2049 + '")')
    single = _fold('String.join("-","' + 'x' * 4096 + '")')
    wide = _fold('String.join("-","' + 'x' * 4097 + '")')
    unused_delimiter = _fold('String.join("' + '-' * 4096 + '","x")')
    over_delimiter = _fold('String.join("' + '-' * 4097 + '")')
    assert eight == "x-x-x-x-x-x-x-x" and ninth is folder.REFUSE
    assert exact == 'a' * 2047 + '#' + 'b' * 2048 and excess is folder.REFUSE
    assert single == 'x' * 4096 and wide is folder.REFUSE
    assert unused_delimiter == 'x' and over_delimiter is folder.REFUSE


@pytest.mark.parametrize("members", ["// raw \\u0061\n", "// é\n", "/*" + "x" * 65536 + "*/"],
                         ids=["raw-unicode-introducer", "nonascii-source", "whole-source-cap"])
def test_complete_source_admission_is_required(members):
    result = _fold('String.join("-","a","b")', members=members)
    assert result is folder.REFUSE


def test_deferred_lambda_body_does_not_inherit_the_plain_method_namespace_proof():
    expression = '(java.util.function.Supplier<String>) () -> String.join("-","a","b")'
    index, rhs = _index(expression)
    pending, candidates = [rhs], []
    while pending:
        node = pending.pop()
        if node.type == "method_invocation":
            name = node.child_by_field_name("name")
            if name is not None and name.text == b"join":
                candidates.append(node)
        pending.extend(node.children)
    assert len(candidates) == 1, "genuine indexed native call node required"
    call = candidates[0]
    result = folder.fold_expr_at(None, call, call, index)
    assert result is folder.REFUSE


def test_existing_string_and_integer_content_neighbors_remain():
    observations = [_fold('String.valueOf(7)'), _fold('"a".concat("b")'),
                    _fold('"a".repeat(3)'), _fold('String.format("%s:%s","a","b")'),
                    _fold('Integer.bitCount(-1)', imports='import java.lang.Integer;')]
    assert observations == ["7", "ab", "aaa", "a:b", 32]


def test_ordinary_origin_without_diagnostic_environment():
    _origin()


@pytest.mark.parametrize("values", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_origin_pins_refuse(values):
    with pytest.raises(AssertionError, match="partial join origin pins"):
        _origin(*values)
