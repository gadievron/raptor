"""One fresh literal StringBuilder terminal-content capability; no mutable IR."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_FRESH_BUILDER_ROOT", "ANALYSIS_FRESH_BUILDER_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial fresh builder diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _case(expression, *, imports="import java.lang.StringBuilder;", parameters="", members="", prefix="", extra="", owner="class C"):
    source = (imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
              + prefix + "\nObject result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "original retained Java grammar required; missing is not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and not rhs.has_error
    assert rhs.text == expression.encode("utf-8") and rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index)


def test_original_indexed_fresh_builder_terminal_content():
    expression = 'new StringBuilder("a").append("b").toString()'
    index, rhs = _case(expression)
    assert rhs.type == "method_invocation" and rhs.child_by_field_name("name").text == b"toString"
    append = rhs.child_by_field_name("object")
    assert append.type == "method_invocation" and append.child_by_field_name("name").text == b"append"
    creation = append.child_by_field_name("object")
    assert creation.type == "object_creation_expression"
    assert creation.child_by_field_name("type").text == b"StringBuilder"
    seed = creation.child_by_field_name("arguments").named_children
    suffix = append.child_by_field_name("arguments").named_children
    assert len(seed) == len(suffix) == 1 and seed[0].text == b'"a"' and suffix[0].text == b'"b"'
    value = folder.fold_expr_at(None, rhs, rhs, index)
    assert value == "ab"
    assert type(value) is str


@pytest.mark.parametrize("expression,expected", [
    ('new StringBuilder().toString()', ''),
    ('new StringBuilder("seed").toString()', 'seed'),
    ('new StringBuilder().append("b").toString()', 'b'),
    ('new StringBuilder("a").append("").toString()', 'a'),
    ('new StringBuilder("a").append("b").append("c").toString()', 'abc'),
    ('new StringBuilder(/*seed*/"a").append(/*piece*/"b").toString()', 'ab'),
], ids=["empty", "seed", "empty-base-append", "empty-append", "two-appends", "comment-trivia"])
def test_manually_known_terminal_contents(expression, expected):
    value = _at(expression)
    assert type(value) is str and value == expected


@pytest.mark.parametrize("expression", [
    'new StringBuilder(1).toString()', 'new StringBuilder(null).toString()',
    'new StringBuilder("a","b").toString()', 'new StringBuffer("a").toString()',
    'new java.lang.StringBuilder("a").toString()', 'new StringBuilder(unknown).toString()',
    'new StringBuilder("a").append(1).toString()', 'new StringBuilder("a").append(null).toString()',
    'new StringBuilder("a").append(unknown).toString()', 'new StringBuilder("a").append("b"+"c").toString()',
    'new StringBuilder("a").append("b","c").toString()', 'new StringBuilder("a").toString(1)',
    'new StringBuilder("a").append("b").append("c").append("d").toString()',
    'new StringBuilder("a").reverse().toString()', 'new StringBuilder("a").setLength(0).toString()',
    'new StringBuilder("a").append("b")', 'new StringBuilder("a")',
    'new StringBuilder("a\\nb").toString()',
    'new StringBuilder("é").toString()', 'builder.append("b").toString()',
], ids=["capacity", "null", "constructor-arity", "StringBuffer", "qualified-type", "unknown-seed",
        "int-append", "null-append", "unknown-append", "nonliteral-append", "append-arity", "terminal-arity",
        "third-append", "other-mutator", "void-mutator", "builder-result", "constructor-result",
        "escaped-literal", "nonASCII", "named-alias"])
def test_unproved_or_other_overloads_refuse(expression):
    assert _at(expression, parameters="String unknown, StringBuilder builder") is folder.REFUSE


def test_raw_unicode_source_policy_refuses_before_native_indexing():
    # The clean original API is the native-grammar positive control. A policy
    # refusal for a different source must never stand in for that premise.
    clean_index, clean_rhs = _case('new StringBuilder("a").append("b").toString()')
    assert clean_index.ok and clean_rhs.type == "method_invocation"
    from core.source.java_unicode import java_unicode_unverified
    source = ('import java.lang.StringBuilder;\nclass C { void m() {\n'
              'Object result = new StringBuilder("\\u0061").toString();\n} }\n')
    assert "\\u0061" in source
    assert java_unicode_unverified(source, language="java") is True
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok is False
    assert index.rhs_at(3, "result") is None


@pytest.mark.parametrize("context", [
    {"imports":""}, {"imports":"import project.StringBuilder;"},
    {"extra":"class StringBuilder {}"}, {"parameters":"Object StringBuilder"},
    {"members":"Object StringBuilder;"}, {"prefix":"Object StringBuilder = null;"},
    {"owner":"class C<T>"}, {"owner":"class C extends Base", "extra":"class Base {}"},
    {"imports":"import java.lang.StringBuilder; import static other.Values.StringBuilder;"},
], ids=["missing-import", "foreign-import", "source-type", "value-parameter", "value-field", "value-local", "generic-owner", "inherited-owner", "static-value-import"])
def test_authentic_constructor_owner_required(context):
    assert _at('new StringBuilder("a").append("b").toString()', **context) is folder.REFUSE


def test_complete_output_bound_and_late_unknown_are_not_shortcuts():
    assert _at('new StringBuilder("' + 'a'*4096 + '").toString()') == 'a'*4096
    assert _at('new StringBuilder("' + 'a'*4096 + '").append("b").toString()') is folder.REFUSE
    assert _at('new StringBuilder("' + 'a'*4097 + '").toString()') is folder.REFUSE
    assert _at('new StringBuilder().append("").append(unknown).toString()', parameters="String unknown") is folder.REFUSE


@pytest.mark.parametrize("expression,wrappers,expected", [
    ('new StringBuilder("a").append("b").append("c").toString()', 4, 'abc'),
    ('new StringBuilder("a").append("b").append("c").toString()', 5, None),
    ('new StringBuilder().toString()', 6, ''),
    ('new StringBuilder().toString()', 7, None),
], ids=["two-appends-at-depth8", "two-appends-depth9", "empty-slot-at-depth8", "empty-slot-depth9"])
def test_physical_chain_and_empty_literal_slot_charge_existing_depth(expression, wrappers, expected):
    value = _at('('*wrappers + expression + ')'*wrappers)
    assert value is folder.REFUSE if expected is None else value == expected


@pytest.mark.parametrize("kind", ["config", "conduit"], ids=["config-owned-inner", "conduit-owned-inner"])
def test_hook_presence_preserves_old_inner_owned_string_and_callback_order(kind):
    index, rhs = _case('new StringBuilder("a").append("b").toString()')
    trace = []
    def verdict(node):
        name = node.child_by_field_name("name").text.decode("ascii")
        trace.append(name)
        return "owned" if name == "append" else None
    if kind == "config":
        value = folder.fold_expr_at(None, rhs, rhs, index, config_resolver=lambda node, depth: verdict(node))
    else:
        value = folder.fold_expr_at(None, rhs, rhs, index, conduit_resolver=lambda node, refold, depth: verdict(node))
    assert value == "owned" and trace == ["toString", "append"]


def test_outer_owned_hook_verdict_and_refusal_keep_precedence():
    index, rhs = _case('new StringBuilder("a").append("b").toString()')
    for result in ("outer-owned", folder.REFUSE):
        trace = []
        def owned(node, refold, depth):
            trace.append(node.child_by_field_name("name").text.decode("ascii"))
            return result
        assert folder.fold_expr_at(None, rhs, rhs, index, conduit_resolver=owned) is result
        assert trace == ["toString"]


def test_array_or_declining_hook_skips_new_projection_without_forced_calls():
    index, rhs = _case('new StringBuilder("a").append("b").toString()')
    trace = []
    def array(*args):
        trace.append("array")
        return folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index, array_resolver=array) is folder.REFUSE
    assert trace == []
    def decline(node, depth):
        trace.append(node.child_by_field_name("name").text.decode("ascii"))
        return None
    assert folder.fold_expr_at(None, rhs, rhs, index, config_resolver=decline) is folder.REFUSE
    assert trace == ["toString", "append"]


def test_xfile_presence_and_raw_callbacks_do_not_authenticate_fresh_model():
    index, rhs = _case('new StringBuilder("a").append("b").toString()')
    index.xfile = object()  # No protocol methods; old fallback refuses unchanged.
    assert folder.fold_expr_at(None, rhs, rhs, index) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda name, depth: "a") is folder.REFUSE


def test_existing_string_and_fresh_terminal_projections_stay_separate():
    assert _at('"a".concat("b").toString()') == "ab"
    assert _at('new StringBuilder("a").toString() == "a"') is folder.REFUSE
    assert _at('new StringBuilder("a").append("b").toString().equals("ab")') is True


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")], ids=["root-only", "digest-only", "empty-root", "empty-digest"])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial fresh builder"):
        _origin()
