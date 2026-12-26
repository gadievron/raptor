"""Known-reference fallback content through the original indexed Java API.

No object/null public value, CFG construction, target Java or supplier execution.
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
        assert root is not None and digest is not None, "partial fallback origin pins"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin(os.getenv("ANALYSIS_REFERENCE_FALLBACK_ROOT"), os.getenv("ANALYSIS_REFERENCE_FALLBACK_SHA256"))


def _index(expression, *, imports="import java.util.Objects; import java.lang.String;",
           parameters="String unknown", members="", owner="class C"):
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


def test_original_indexed_null_reference_selects_known_default_content():
    result = _fold('Objects.requireNonNullElse(null,"safe")')
    assert type(result) is str and result == "safe"


@pytest.mark.parametrize("expression,expected", [
    ('Objects.requireNonNullElse("first","default")', "first"),
    ('Objects.requireNonNullElse("first",null)', "first"),
    ('Objects.requireNonNullElse("","default")', ""),
    ('Objects.requireNonNullElse(null,"")', ""),
    ('Objects.requireNonNullElse("null","default")', "null"),
    ('Objects.requireNonNullElse(/* null */ null, /* fallback */ "safe")', "safe"),
    ('Objects.requireNonNullElse(null,"a".concat("b"))', "ab"),
    ('Objects.requireNonNullElse(null,"safe").length()', 4),
    ('Objects.requireNonNullElse(null,"safe").equals("safe")', True),
    ('Objects.requireNonNullElse(null,"safe").equals("safe") ? "yes" : "no"', "yes"),
    ('Objects.requireNonNullElse(null,String.join("-","safe","value"))', "safe-value"),
    ('String.join(":",Objects.requireNonNullElse(null,"a"),"b")', "a:b"),
], ids=["nonnull-first", "null-unused-default", "empty-first", "empty-default", "literal-null-text",
        "comments", "known-content", "length", "equals", "ternary", "join-default", "join-consumer"])
@pytest.mark.parametrize("allow", [False, True], ids=["value", "allow-abstract"])
def test_manual_fallback_vectors_and_content_consumers(expression, expected, allow):
    result = _fold(expression, allow=allow)
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize("expression", [
    'Objects.requireNonNullElse(null,null)',
    'Objects.requireNonNullElse(unknown,"safe")',
    'Objects.requireNonNullElse(null,unknown)',
    'Objects.requireNonNullElse("known",unknown)',
    'Objects.requireNonNullElse("known",1)',
    'Objects.requireNonNullElse(1,"default")',
    'Objects.requireNonNullElse(true,"default")',
    'Objects.requireNonNullElse(\'x\',"default")',
    'Objects.requireNonNullElse(null,new String[]{"safe"})',
    'Objects.requireNonNullElse(null,java.util.List.of("safe"))',
    'Objects.requireNonNullElse(null,(java.util.function.Supplier<String>)(() -> "safe"))',
    'Objects.requireNonNullElseGet(null,() -> "safe")',
    'Objects.requireNonNullElse((String)null,"safe")',
    'Objects.requireNonNullElse((null),"safe")',
    'Objects.requireNonNullElse()', 'Objects.requireNonNullElse(null)',
    'Objects.requireNonNullElse(null,"a","b")',
    'java.util.Objects.requireNonNullElse(null,"safe")',
    'Objects.requireNonNullElse(null,"safe") == "safe"',
    'Objects.requireNonNullElse("known",null) != "known"',
], ids=["both-null", "unknown-first", "unknown-default", "eager-unknown-default", "eager-nonstring-default",
        "integer-first", "boolean-first", "char-first", "array", "iterable", "supplier", "supplier-api",
        "cast-null-unproved", "parenthesized-null-unproved", "zero-arity", "one-arity", "three-arity",
        "unadmitted-qualified-owner", "reference-equal", "reference-unequal"])
def test_unknown_throwing_unmodeled_and_identity_domains_refuse(expression):
    observed = [_fold(expression, allow=allow) for allow in (False, True)]
    assert all(value is folder.REFUSE for value in observed)


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import custom.Objects;"},
    {"imports": "import java.util.Objects; import static custom.Names.*;"},
    {"imports": "import java.util.Objects; import static custom.Names.Objects;"},
    {"parameters": "Object Objects"}, {"members": "Object Objects;"},
    {"members": "class Objects {}"}, {"owner": "class C extends Base"}, {"owner": "class C<T>"},
], ids=["no-import", "foreign-import", "static-wildcard", "static-value", "formal", "field", "nested-type", "inherited", "generic-owner"])
def test_existing_standard_objects_namespace_proof_is_required(context):
    result = _fold('Objects.requireNonNullElse(null,"safe")', **context)
    assert result is folder.REFUSE


def test_raw_callbacks_and_abstract_values_cannot_authenticate_objects():
    _native, rhs = _index('Objects.requireNonNullElse(null,"safe")')
    concrete = folder.fold_expr(rhs, lambda _name, _depth: "known")
    abstract = folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE, allow_taint_free=True)
    assert concrete is folder.REFUSE and abstract is folder.REFUSE


def test_selected_and_unused_argument_string_bounds_are_both_checked():
    default = _fold('Objects.requireNonNullElse(null,"' + 'x' * 4096 + '")')
    over_default = _fold('Objects.requireNonNullElse(null,"' + 'x' * 4097 + '")')
    first = _fold('Objects.requireNonNullElse("' + 'y' * 4096 + '",null)')
    over_first = _fold('Objects.requireNonNullElse("' + 'y' * 4097 + '","safe")')
    eager_over_default = _fold('Objects.requireNonNullElse("safe","' + 'x' * 4097 + '")')
    assert default == 'x' * 4096 and over_default is folder.REFUSE
    assert first == 'y' * 4096 and over_first is folder.REFUSE
    assert eager_over_default is folder.REFUSE


@pytest.mark.parametrize("members", ["// raw \\u0061\n", "// é\n", "/*" + "x" * 65536 + "*/"],
                         ids=["raw-unicode-introducer", "nonascii-source", "whole-source-cap"])
def test_complete_source_admission_is_required(members):
    result = _fold('Objects.requireNonNullElse(null,"safe")', members=members)
    assert result is folder.REFUSE


def test_existing_nonnull_and_join_content_neighbors_remain():
    result = [_fold('Objects.requireNonNull("known")'),
              _fold('Objects.requireNonNull("known","message")'),
              _fold('Objects.requireNonNull(null)'),
              _fold('String.join("-","safe","value")'),
              _fold('"a".concat("b")')]
    assert result[0:2] == ["known", "known"]
    assert result[2] is folder.REFUSE
    assert result[3:] == ["safe-value", "ab"]


def test_ordinary_origin_without_diagnostic_environment():
    _origin()


@pytest.mark.parametrize("values", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_origin_pins_refuse(values):
    with pytest.raises(AssertionError, match="partial fallback origin pins"):
        _origin(*values)
