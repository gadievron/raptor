"""Closed immutable-copy cardinality through original indexed Java source APIs.

No List/null object export, target execution, CFG, get/contains or new binder.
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
        assert root is not None and digest is not None, "partial copy-cardinality origin pins"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == digest


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin(os.getenv("ANALYSIS_COPY_CARDINALITY_ROOT"), os.getenv("ANALYSIS_COPY_CARDINALITY_SHA256"))


def _index(expression, *, imports="import java.util.Collections; import java.lang.String; import java.util.Objects;",
           parameters="String unknown, int count", members="", owner="class C"):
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


def test_original_indexed_factory_terminal_has_exact_cardinality():
    result = _fold('Collections.nCopies(3,"x").size()')
    assert type(result) is int and result == 3


@pytest.mark.parametrize("expression,expected", [
    ('Collections.nCopies(0,"x").size()', 0),
    ('Collections.nCopies(1,"x").size()', 1),
    ('Collections.nCopies(64,"x").size()', 64),
    ('Collections.nCopies(10,null).size()', 10),
    ('Collections.nCopies(0,null).isEmpty()', True),
    ('Collections.nCopies(1,"x").isEmpty()', False),
    ('Collections.nCopies(64,null).isEmpty()', False),
    ('Collections.nCopies(3,"").size()', 3),
    ('Collections.nCopies(3,"a-b").size()', 3),
    ('Collections.nCopies(/* count */ 2, /* pure */ "x").size(/* terminal */)', 2),
], ids=["empty", "one", "count-cap", "null-element", "empty-null", "nonempty", "nonempty-null",
        "empty-string-element", "element-content-not-count", "comments"])
@pytest.mark.parametrize("allow", [False, True], ids=["value", "allow-abstract"])
def test_manual_cardinality_vectors_never_export_the_elements(expression, expected, allow):
    result = _fold(expression, allow=allow)
    assert type(result) is type(expected) and result == expected


@pytest.mark.parametrize("expression", [
    'Collections.nCopies(-1,"x").size()', 'Collections.nCopies(65,"x").size()',
    'Collections.nCopies(2147483647,"x").size()', 'Collections.nCopies(3L,"x").size()',
    'Collections.nCopies(0x3,"x").size()', 'Collections.nCopies(03,"x").size()',
    'Collections.nCopies(3_0,"x").size()', 'Collections.nCopies(count,"x").size()',
    'Collections.nCopies((3),"x").size()',
    'Collections.nCopies(0,unknown).size()', 'Collections.nCopies(3,unknown).size()',
    'Collections.nCopies(0,Objects.requireNonNullElse(null,"known")).size()',
    'Collections.nCopies(3,new String("x")).size()',
    'Collections.nCopies(3,new String[]{"x"}).size()',
    'Collections.nCopies(3,1).size()', 'Collections.nCopies(3,true).size()',
    "Collections.nCopies(3,'x').size()",
    'Collections.nCopies(3).size()', 'Collections.nCopies(3,"x","y").size()',
    'Collections.nCopies(3,"x").size(1)', 'Collections.nCopies(3,"x").isEmpty(1)',
    'Collections.nCopies(3,"x")', 'Collections.nCopies(3,"x").get(0)',
    'Collections.nCopies(3,"x").contains("x")',
    'Collections.nCopies(3,"x") == Collections.nCopies(3,"x")',
    'Collections.nCopies(3,"x").size() == Collections.nCopies(3,"x").size()',
    'java.util.Collections.nCopies(3,"x").size()',
], ids=["negative", "over-count", "huge-count", "long", "hex", "octal", "underscores", "unknown-count",
        "parenthesized-count", "zero-unknown-element", "unknown-element", "zero-known-call-outside-literal-subset",
        "constructor-element", "array-element", "integer-element", "boolean-element", "char-element",
        "missing-element", "extra-element", "size-arity", "empty-arity", "no-terminal", "get-unmodeled",
        "contains-unmodeled", "collection-reference-equality", "no-global-primitive-widening", "unadmitted-qualified-owner"])
def test_outside_closed_factory_terminal_domain_refuses(expression):
    observed = [_fold(expression, allow=allow) for allow in (False, True)]
    assert all(value is folder.REFUSE for value in observed)


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import custom.Collections;"},
    {"imports": "import java.util.Collections; import static custom.Names.*;"},
    {"imports": "import java.util.Collections; import static custom.Names.Collections;"},
    {"parameters": "Object Collections"}, {"members": "Object Collections;"},
    {"members": "class Collections {}"}, {"owner": "class C extends Base"}, {"owner": "class C<T>"},
], ids=["no-import", "foreign-import", "static-wildcard", "static-value", "formal", "field", "nested-type", "inherited", "generic-owner"])
def test_authentic_collections_target_and_source_guards_are_required(context):
    result = _fold('Collections.nCopies(3,"x").size()', **context)
    assert result is folder.REFUSE


def test_raw_callbacks_cannot_authenticate_a_standard_factory():
    _native, rhs = _index('Collections.nCopies(3,"x").size()')
    concrete = folder.fold_expr(rhs, lambda _name, _depth: "known")
    abstract = folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE, allow_taint_free=True)
    assert concrete is folder.REFUSE and abstract is folder.REFUSE


def test_even_zero_copies_requires_a_bounded_known_pure_literal():
    accepted = _fold('Collections.nCopies(64,"' + 'x' * 4096 + '").size()')
    zero = _fold('Collections.nCopies(0,"' + 'x' * 4096 + '").isEmpty()')
    rejected = _fold('Collections.nCopies(0,"' + 'x' * 4097 + '").size()')
    assert accepted == 64 and type(accepted) is int
    assert zero is True and rejected is folder.REFUSE


@pytest.mark.parametrize("members", ["// raw \\u0061\n", "// é\n", "/*" + "x" * 65536 + "*/"],
                         ids=["raw-unicode-introducer", "nonascii-source", "whole-source-cap"])
def test_complete_source_admission_is_required(members):
    result = _fold('Collections.nCopies(3,"x").size()', members=members)
    assert result is folder.REFUSE


def test_custom_string_factory_keeps_the_original_isempty_fallback(tmp_path):
    package = tmp_path / "project"
    package.mkdir()
    (package / "Collections.java").write_text(
        'package project; public class Collections { '
        'public static String nCopies(int n, String value) { return ""; } }\n')
    source = ('import project.Collections;\nclass C { void m() {\n'
              'Object result = Collections.nCopies(3,"x").isEmpty();\n} }\n')
    caller = tmp_path / "C.java"
    caller.write_text(source)
    index = folder.JavaConstIndex(source, (1, 5), java_file_path=str(caller), repo_root=str(tmp_path))
    assert index.ok, "original retained Java index required"
    rhs = index.rhs_at(3, "result")
    assert rhs is not None and rhs.text == b'Collections.nCopies(3,"x").isEmpty()'
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is True


def test_old_string_fallback_and_future_parent_domains_remain():
    values = [_fold('"".isEmpty()'), _fold('String.join("-","a","b").isEmpty()'),
              _fold('Objects.requireNonNullElse(null,"safe")'),
              _fold('Objects.requireNonNull("known")')]
    assert values == [True, False, "safe", "known"]


def test_ordinary_origin_without_diagnostic_environment():
    _origin()


@pytest.mark.parametrize("values", [(str(SRC), None), (None, "0")], ids=["root-only", "digest-only"])
def test_partial_origin_pins_refuse(values):
    with pytest.raises(AssertionError, match="partial copy-cardinality origin pins"):
        _origin(*values)
