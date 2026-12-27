"""Closed literal String incidental indentation through the original indexed API."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = (os.environ.get("ANALYSIS_STRIP_INDENT_ROOT"),
            os.environ.get("ANALYSIS_STRIP_INDENT_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial incidental indentation source pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _literal(text):
    # Encode fixture data as ordinary Java source; this is not the strip algorithm.
    return '"' + ''.join(chr(92) * 2 if c == chr(92) else '\\' + c if c == '"'
                         else '\\' + format(ord(c), '03o') if ord(c) < 32 or ord(c) == 127
                         else c for c in text) + '"'


def _case(expression, *, parameters="", extra="", result_type="java.lang.String"):
    source = ("class C { void m(" + parameters + ") {\n"
              + result_type + " result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "original retained Java grammar required"
    rhs = index.rhs_at(2, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == 1
    return index, rhs


def _fold(expression, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index)


def test_original_index_removes_common_margin_preserving_relative_indent():
    expression = '"  a\\n    b".stripIndent()'
    index, rhs = _case(expression)
    assert rhs.type == "method_invocation"
    receiver = rhs.child_by_field_name("object")
    assert receiver.type == "string_literal" and receiver.text == b'"  a\\n    b"'
    assert folder.fold_expr_at(None, receiver, receiver, index) == "  a\n    b"
    result = folder.fold_expr_at(None, rhs, rhs, index)
    assert result is not folder.REFUSE, "closed ASCII incidental indentation refused"
    assert type(result) is str and result == "a\n  b"


@pytest.mark.parametrize("text,expected", [
    ("", ""), ("plain", "plain"), ("  a", "a"),
    ("  a  \n    b  ", "a\n  b"),
    ("  a\n    b\n", "  a\n    b\n"),
    ("  a\n ", " a\n"),
    ("  a\n    ", "a\n"),
    ("\n  a\n    b", "\na\n  b"),
    ("  a\n \n    b", "a\n\n  b"),
    ("  a  \r\n    b\r", "  a\n    b\n"),
    ("  a\rb", "  a\nb"),
    ("  a\r\n    b", "a\n  b"),
    ("\r\n", "\n"), ("\n\n", "\n\n"),
    ("\tA\n  B", "A\n B"),
    ("\t A\n \tB", "A\nB"),
    (" \v\f\x1c\x1d\x1e\x1fa \t\v\f", "a"),
    ("   ", ""), (" \n \n ", "\n\n"),
    ("\x00a", "\x00a"), (" a\x00 ", "a\x00"),
    ("\x1ba", "\x1ba"), ("\x7fa", "\x7fa"),
])
def test_explicit_multiline_last_line_and_ascii_whitespace_contract(text, expected):
    result = _fold(_literal(text) + ".stripIndent()")
    assert type(result) is str and result == expected


@pytest.mark.parametrize("expression", [
    '"x".stripIndent(1)', '"x".stripIndent(null)',
    'unknown.stripIndent()', 'custom.stripIndent()', 'null.stripIndent()',
    "' '.stripIndent()", 'new java.lang.String(" x").stripIndent()',
    '(" a" + " b").stripIndent()',
    '"é".stripIndent()', '"\u00a0".stripIndent()', '"\u2003".stripIndent()',
])
def test_nonliteral_unknown_nonascii_char_and_wrong_arity_refuse(expression):
    extra = 'class Handler { java.lang.String stripIndent(){return "owned";} }'
    assert _fold(expression, parameters="java.lang.String unknown, Handler custom",
                 extra=extra) is folder.REFUSE


def test_text_block_source_admission_is_not_runtime_literal_admission():
    assert _fold('"""\nx\n""".stripIndent()') is folder.REFUSE


def test_whole_input_cap_and_trivia_do_not_truncate():
    assert _fold(_literal(" " * 4096) + ".stripIndent()") == ""
    assert _fold(_literal(" " * 4096 + "x") + ".stripIndent()") is folder.REFUSE
    assert _fold('(" x ").stripIndent(/* no arguments */)') == "x"






def test_original_value_consumers_and_existing_string_models():
    assert _fold('"  a\\n    b".stripIndent().length()', result_type="int") == 5
    assert _fold('"  a".stripIndent().equals("a")', result_type="boolean") is True
    assert _fold('"\\000".trim().isEmpty()', result_type="boolean") is True
    assert _fold('"\\000".isBlank()', result_type="boolean") is False
    assert _fold('"abc".substring(1)') == "bc"
