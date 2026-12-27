"""Closed explicitly imported Boolean literal parsing through original index API."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_BOOLEAN_PARSE_EXPECTED_ROOT", "ANALYSIS_BOOLEAN_PARSE_FOLDER_SHA256")

def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty Boolean parse diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]

@pytest.fixture(autouse=True)
def _real_original_origin():
    _origin()

def _case(expression, *, imports="import java.lang.Boolean;", parameters="", prefix="", extra="", members=""):
    source = imports + "\nclass C { " + members + " void m(" + parameters + ") {\n" + prefix + "\nObject result = " + expression + ";\n} }\n" + extra
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return index, None
    assert index.ok, "authentic Java grammar required; unavailable not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None
    # No fabricated reaching-definitions backend. Literal calls need no names;
    # unavailable named facts remain unknown through the original API.
    return index, rhs

def _at(expression, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index)

@pytest.mark.parametrize("literal, expected", [("true", True), ("TRUE", True), ("TrUe", True), ("false", False), ("", False), (" true", False), ("true ", False), ("1", False), ("TRUE!", False), ("false true", False)])
def test_original_index_known_ascii_boolean_content(literal, expected):
    result = _at('Boolean.parseBoolean("' + literal + '")')
    assert type(result) is bool and result is expected

@pytest.mark.parametrize("literal, expected", [("TrUe", "yes"), ("false", "no")])
def test_original_branch_consumer_selects_only_known_arm(literal, expected):
    assert _at('Boolean.parseBoolean("' + literal + '") ? "yes" : "no"') == expected

@pytest.mark.parametrize("expression", ['Boolean.parseBoolean(/*arg*/"TrUe"/*end*/)', '(Boolean.parseBoolean("TRUE"))'])
def test_comment_and_parenthesis_neighbors(expression):
    assert _at(expression) is True

@pytest.mark.parametrize("imports", ["", "import other.Boolean;", "import java.lang.*;", "import other.*;"])
def test_unproved_or_foreign_class_identity_refuses(imports):
    assert _at('Boolean.parseBoolean("true")', imports=imports) is folder.REFUSE

@pytest.mark.parametrize("kwargs", [
    {"parameters": "Handler Boolean", "extra": 'class Handler { boolean parseBoolean(String s) { return false; } }'},
    {"prefix": "Handler Boolean = new Handler();", "extra": 'class Handler { boolean parseBoolean(String s) { return false; } }'},
    {"members": 'static class Boolean { static boolean parseBoolean(String s) { return false; } }'},
])
def test_authentic_source_value_or_type_shadow_refuses(kwargs):
    assert _at('Boolean.parseBoolean("true")', **kwargs) is folder.REFUSE

@pytest.mark.parametrize("argument", ['null', "'t'", "true", "1", '"trüe"', '"İ"', '"😀"', "unknown"])
def test_unknown_nonstring_nonascii_values_refuse(argument):
    assert _at('Boolean.parseBoolean(' + argument + ')') is folder.REFUSE

@pytest.mark.parametrize("arguments", ["", '\"true\", \"false\"'])
def test_unsupported_arity_refuses(arguments):
    assert _at('Boolean.parseBoolean(' + arguments + ')') is folder.REFUSE

def test_input_bound_before_case_conversion():
    assert _at('Boolean.parseBoolean("' + 'x' * 4096 + '")') is False
    assert _at('Boolean.parseBoolean("' + 'x' * 4097 + '")') is folder.REFUSE

def test_raw_fold_without_index_binding_facts_remains_unknown():
    _, rhs = _case('Boolean.parseBoolean("true")')
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.REFUSE) is folder.REFUSE

def test_existing_known_string_and_boolean_operators_unchanged():
    assert _at('"abc".startsWith("a")') is True
    assert _at('true ^ false') is True

def test_optional_diagnostics(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()

@pytest.mark.parametrize("which", [0, 1])
def test_partial_diagnostics_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], "partial")
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


@pytest.mark.parametrize("static_import", ["import static p.Holder.Boolean;", "import static p.Holder.*;"])
def test_source_backed_static_value_import_cannot_borrow_builtin_identity(tmp_path, static_import):
    # Valid public two-source setup, kept inert: no Java compile/import/execute.
    package = tmp_path / "p"
    package.mkdir()
    holder = package / "Holder.java"
    definition = ("package p; public class Holder { "
                  "public static final Handler Boolean = new Handler(); "
                  "public static class Handler { public boolean parseBoolean(String text) { return false; } } }")
    holder.write_text(definition, encoding="utf-8")
    assert holder.read_text(encoding="utf-8") == definition
    imports = "import java.lang.Boolean; " + static_import
    assert _at('Boolean.parseBoolean("true")', imports=imports) is folder.REFUSE


def test_unrelated_explicit_static_member_does_not_invent_boolean_value_binding():
    assert _at('Boolean.parseBoolean("TRUE")', imports="import java.lang.Boolean; import static java.lang.Math.PI;") is True


def test_comment_trivia_in_static_import_cannot_hide_value_binding():
    imports = "import java.lang.Boolean; import /*kind*/ static p.Holder.Boolean;"
    assert _at('Boolean.parseBoolean("true")', imports=imports) is folder.REFUSE



def _source_at(source):
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return folder.fold_expr_at(None, None, None, index)
    assert index.ok
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None
    return folder.fold_expr_at(None, rhs, rhs, index)


@pytest.mark.parametrize("declarations", [
    ('class C extends Holder { void m() {\nObject result = Boolean.parseBoolean("true");\n} }'
     'class Holder { Handler Boolean = new Handler(); }'),
    ('class C implements Holder { void m() {\nObject result = Boolean.parseBoolean("true");\n} }'
     'interface Holder { Handler Boolean = new Handler(); }'),
    ('class Outer extends Holder { class C { void m() {\nObject result = Boolean.parseBoolean("true");\n} } }'
     'class Holder { Handler Boolean = new Handler(); }'),
])
def test_inherited_or_outer_value_namespace_is_not_assumed_builtin(declarations):
    source = ('import java.lang.Boolean;\n' + declarations +
              'class Handler { boolean parseBoolean(String s) { return false; } }')
    assert _source_at(source) is folder.REFUSE


@pytest.mark.parametrize("header", ["class C<T>", "class C extends Object", "class C implements java.io.Serializable"])
def test_owner_proof_deliberately_refuses_unsupported_headers(header):
    source = 'import java.lang.Boolean;\n' + header + ' { void m() {\nObject result = Boolean.parseBoolean("true");\n} }'
    assert _source_at(source) is folder.REFUSE


def test_direct_field_receiver_is_not_builtin_type_name():
    source = ('import java.lang.Boolean;\nclass C { Handler Boolean = new Handler(); void m() {\n'
              'Object result = Boolean.parseBoolean("true");\n} }'
              'class Handler { boolean parseBoolean(String s) { return false; } }')
    assert _source_at(source) is folder.REFUSE


def test_generic_method_type_binding_is_deliberately_unsupported():
    source = 'import java.lang.Boolean;\nclass C { <T> void m() {\nObject result = Boolean.parseBoolean("true");\n} }'
    assert _source_at(source) is folder.REFUSE



@pytest.mark.parametrize("parameters, wrapper, helper", [
    ('', 'try (Handler Boolean = new Handler()) {\n%s\n}',
     'class Handler implements AutoCloseable { public void close() {} boolean parseBoolean(String s) { return false; } }'),
    ('', 'try { throw new Handler(); } catch (Handler Boolean) {\n%s\n}',
     'class Handler extends Exception { boolean parseBoolean(String s) { return false; } }'),
    ('Object value', 'if (value instanceof Handler Boolean) {\n%s\n}',
     'class Handler { boolean parseBoolean(String s) { return false; } }'),
    ('Handler[] values', 'for (Handler Boolean : values) {\n%s\n}',
     'class Handler { boolean parseBoolean(String s) { return false; } }'),
    ('', 'Runnable action = () -> {\n%s\n};', ''),
    ('', 'Object action = new Object() { void nested() {\n%s\n} };', ''),
])
def test_original_index_source_binding_contexts_remain_unknown(parameters, wrapper, helper):
    statement = 'Object result = Boolean.parseBoolean("true");'
    source = ('import java.lang.Boolean;\nclass C { void m(' + parameters + ') {\n' +
              wrapper % statement + '\n} }\n' + helper)
    assert _source_at(source) is folder.REFUSE



def test_terminating_negated_pattern_guard_keeps_later_value_receiver_unknown():
    source = ('import java.lang.Boolean;\nclass C { void m(Object value) {\n'
              'if (!(value instanceof Handler Boolean)) return;\n'
              'Object result = Boolean.parseBoolean("true");\n} }\n'
              'class Handler { boolean parseBoolean(String s) { return false; } }')
    assert _source_at(source) is folder.REFUSE


@pytest.mark.parametrize("declaration", [
    r'Handler \u0042oolean = new Handler();',
    r'// hidden declaration\u000a Handler Boolean = new Handler();',
])
def test_raw_java_preprocessing_cannot_hide_a_value_binding(declaration):
    source = ('import java.lang.Boolean;\nclass C { ' + declaration + '\nvoid m() {\n'
              'Object result = Boolean.parseBoolean("true");\n} }\n'
              'class Handler { boolean parseBoolean(String s) { return false; } }')
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
    # The retained grammar may reject raw Unicode identifiers. That is a
    # genuine original-API refusal, not evidence for compiler admission.
    if not index.ok:
        assert folder.fold_expr_at(None, None, None, index) is folder.REFUSE
        return
    line = source[:source.index('Object result')].count('\n') + 1
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE


def test_pattern_free_plain_method_positive_remains_known():
    assert _at('Boolean.parseBoolean("TrUe")') is True


def test_unrelated_switch_context_is_deliberately_outside_closed_capability():
    source = ('import java.lang.Boolean;\nclass C { void m(int n) {\n'
              'switch (n) { case 0: break; default: break; }\n'
              'Object result = Boolean.parseBoolean("true");\n} }')
    assert _source_at(source) is folder.REFUSE


@pytest.mark.parametrize("comment", [r'// raw\u000a hidden', '// ordinary nonASCII é'])
def test_unproved_preprocessed_or_identifier_character_context_refuses(comment):
    source = ('import java.lang.Boolean;\nclass C { ' + comment + '\nvoid m() {\n'
              'Object result = Boolean.parseBoolean("true");\n} }')
    assert _source_at(source) is folder.REFUSE


@pytest.mark.parametrize("size, expected", [(65536, True), (65537, folder.REFUSE)])
def test_original_program_byte_bound_precedes_raw_copy(size, expected):
    prefix = 'import java.lang.Boolean;\nclass C { /*'
    suffix = '*/ void m() {\nObject result = Boolean.parseBoolean("true");\n} }'
    source = prefix + 'x' * (size - len((prefix + suffix).encode())) + suffix
    assert len(source.encode()) == size
    result = _source_at(source)
    assert result is expected


def test_method_scan_cap_refuses_without_flow_or_binding_guesses():
    source = ('import java.lang.Boolean;\nclass C { void m() {\n' + ';' * 2200 + '\n'
              'Object result = Boolean.parseBoolean("true");\n} }')
    assert _source_at(source) is folder.REFUSE
