"""Runtime String escape translation, separate from quoted source-literal decoding."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_TRANSLATE_ESCAPES_ROOT", "ANALYSIS_TRANSLATE_ESCAPES_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial runtime escape diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _case(expression, *, result_type="java.lang.String", parameters="", prefix="", extra=""):
    source = ("class C { void f(" + parameters + ") {\n" + prefix + "\n"
              + result_type + " result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "clean original Java index/parser required"
    line = source[:source.index(result_type + " result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index)


def test_original_index_translates_runtime_backslash_n_after_literal_decode():
    expression = '"\\\\n".translateEscapes()'
    index, rhs = _case(expression)
    assert rhs.type == "method_invocation"
    receiver = rhs.child_by_field_name("object")
    assert receiver is not None and receiver.type == "string_literal"
    assert list(receiver.text) == [34, 92, 92, 110, 34]
    assert rhs.child_by_field_name("name").text == b"translateEscapes"
    arguments = rhs.child_by_field_name("arguments")
    assert arguments is not None and not arguments.named_children
    input_value = folder.fold_expr_at(None, receiver, receiver, index)
    assert type(input_value) is str and list(map(ord, input_value)) == [92, 110]
    value = folder.fold_expr_at(None, rhs, rhs, index)
    assert value is not folder.REFUSE, "marked indexed runtime escape translation refusal"
    assert value == "\n" and list(map(ord, value)) == [10]


@pytest.mark.parametrize("expression,expected", [('"\\n".translateEscapes()', '\n'), ('"\\\\n".translateEscapes()', '\n'), ('"\\\\t".translateEscapes()', '\t'), ('"\\\\b".translateEscapes()', '\x08'), ('"\\\\f".translateEscapes()', '\x0c'), ('"\\\\r".translateEscapes()', '\r'), ('"\\\\s".translateEscapes()', ' '), ('"\\\\\\"".translateEscapes()', '"'), ('"\\\\\\\'".translateEscapes()', "'"), ('"\\\\\\\\".translateEscapes()', '\\'), ('"\\\\141".translateEscapes()', 'a'), ('"\\\\377".translateEscapes()', 'ÿ'), ('"\\\\400".translateEscapes()', ' 0'), ('"\\\\777".translateEscapes()', '?7'), ('"\\\\134n".translateEscapes()', '\\n'), ('"\\\\\\\\n".translateEscapes()', '\\n'), ('"\\\\\\n".translateEscapes()', ''), ('"\\\\\\r".translateEscapes()', ''), ('"\\\\\\r\\n".translateEscapes()', ''), ('"".translateEscapes()', ''), ('"plain".translateEscapes()', 'plain')], ids=['plain-LF-already-decoded', 'runtime-newline', 'runtime-tab', 'runtime-backspace', 'runtime-formfeed', 'runtime-CR', 'runtime-space', 'runtime-doublequote', 'runtime-singlequote', 'runtime-backslash', 'runtime-octal141', 'runtime-octal377', 'octal-first4-two-digits', 'octal-first7-two-digits', 'octal-backslash-not-recursive', 'escaped-backslash-not-recursive', 'LF-continuation', 'CR-continuation', 'CRLF-continuation', 'empty', 'plain'])
def test_manual_single_pass_runtime_escape_examples(expression, expected):
    value = _at(expression)
    assert type(value) is str and value == expected


@pytest.mark.parametrize("expression", ['"\\\\q".translateEscapes()', '"\\\\8".translateEscapes()', '"\\\\".translateEscapes()', '"abc\\\\q".translateEscapes()', '"abc\\\\".translateEscapes()', '"\\134u0041".translateEscapes()', '"\\377".translateEscapes()', '"é".translateEscapes()'], ids=['unknown-q', 'unknown-eight', 'dangling', 'late-invalid', 'late-dangling', 'runtime-u-not-preprocessing', 'nonASCII-runtime', 'nonASCII-literal'])
def test_malformed_late_or_nonASCII_runtime_values_refuse(expression):
    assert _at(expression) is folder.REFUSE


@pytest.mark.parametrize("expression", [
    '"x".translateEscapes(1)', '"x".translateEscapes("q")',
    'value.translateEscapes()', 'custom.translateEscapes()',
    'new java.lang.String("x").translateEscapes()',
    '("a" + "b").translateEscapes()',
], ids=["int-argument", "String-argument", "named-String", "custom-owner", "constructor", "nonliteral-expression"])
def test_only_direct_indexed_literal_zero_arg_receiver_is_admitted(expression):
    extra = "class Handler { java.lang.String translateEscapes(){return \"owned\";} }"
    assert _at(expression, parameters="java.lang.String value, Handler custom", extra=extra) is folder.REFUSE


def test_raw_unindexed_api_cannot_borrow_new_indexed_projection():
    _, rhs = _case('"x".translateEscapes()')
    assert folder.fold_expr(rhs, lambda _name, _depth: "x") is folder.REFUSE


@pytest.mark.parametrize("kind,refuse", [("config", False), ("config", True), ("conduit", False), ("conduit", True)],
                         ids=["config-owned", "config-refused", "conduit-owned", "conduit-refused"])
def test_existing_outer_callback_ownership_precedes_translation(kind, refuse):
    index, rhs = _case('"x".translateEscapes()')
    seen = []
    def config(node, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return folder.REFUSE if refuse else "owned"
    def conduit(node, _refold, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return folder.REFUSE if refuse else "owned"
    kwargs = {"config_resolver": config} if kind == "config" else {"conduit_resolver": conduit}
    value = folder.fold_expr_at(None, rhs, rhs, index, **kwargs)
    assert value is folder.REFUSE if refuse else value == "owned"
    assert seen == [(rhs.start_byte, rhs.end_byte, 1)]


def test_source_literal_decoder_is_not_silently_run_twice():
    assert _at('"\\\\n"') == "\\n"
    assert _at('"\\n"') == "\n"
    assert _at('"\\141"') == "a"


def test_real_String_consumers_observe_only_translated_content():
    assert _at('"\\\\141".translateEscapes().length()', result_type="int") == 1
    assert _at('"\\\\n".translateEscapes().equals("\\n")', result_type="boolean") is True


def test_input_output_and_depth_work_bounds_do_not_truncate():
    assert _at('"' + "x" * 4097 + '".translateEscapes()') is folder.REFUSE
    expression = "(" * 10 + '"x"' + ")" * 10 + ".translateEscapes()"
    assert _at(expression) is folder.REFUSE
    assert _at('"x".translateEscapes()', prefix="/*" + "x" * 65537 + "*/") is folder.REFUSE


def test_raw_source_unicode_policy_refuses_before_native_indexing():
    # First reach clean native/source admission; the raw-policy refusal is
    # deliberately a separate original-index contract, never a fallback skip.
    index, _rhs = _case('"x"')
    assert index.ok
    from core.source.java_unicode import java_unicode_unverified
    source = r'class C { void f(){ java.lang.String result = "\u0041".translateEscapes(); } }'
    assert java_unicode_unverified(source, language="java")
    refused = folder.JavaConstIndex(source, (1, 1))
    assert not refused.ok and refused.rhs_at(1, "result") is None


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")],
                         ids=["root-only", "digest-only", "empty-root", "empty-digest"])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial runtime escape diagnostic pins"):
        _origin()


@pytest.mark.parametrize("kind", ["config", "conduit"], ids=["declining-config", "declining-conduit"])
def test_refused_nonliteral_receiver_preserves_only_outer_callback_trace(kind):
    index, rhs = _case('"a".concat("b").translateEscapes()')
    assert rhs.type == "method_invocation"
    inner = rhs.child_by_field_name("object")
    assert inner is not None and inner.type == "method_invocation"
    assert inner.child_by_field_name("name").text == b"concat"
    assert rhs.child_by_field_name("name").text == b"translateEscapes"
    seen = []
    def config(node, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return None
    def conduit(node, _refold, depth):
        seen.append((node.start_byte, node.end_byte, depth))
        return None
    kwargs = {"config_resolver": config} if kind == "config" else {"conduit_resolver": conduit}
    value = folder.fold_expr_at(None, rhs, rhs, index, **kwargs)
    assert value is folder.REFUSE
    # The unadmitted nonliteral receiver must never be refolded. Returning
    # None from the original outer hook does not authorise an extra call.
    assert seen == [(rhs.start_byte, rhs.end_byte, 1)]
