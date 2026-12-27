"""Default ASCII-byte hex formatting only; no Java execution."""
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
    _origin(os.getenv("ANALYSIS_HEX_FORMAT_ROOT"), os.getenv("ANALYSIS_HEX_FORMAT_SHA"))


def _index(expression, *, imports="import java.util.HexFormat;", members="", owner="class C",
           parameters="String unknown, String charset, byte[] bytes, HexFormat hex",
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


def _expr(literal):
    return 'HexFormat.of().formatHex(' + literal + '.getBytes("UTF-8"))'


def test_original_indexed_default_hex_and_content_consumers():
    expression = _expr('"Az"')
    index, rhs = _index(expression)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    equal = _fold(expression + '.equals("417a")')
    condition = _fold(expression + '.length() == 4')
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"formatHex"
    factory = rhs.child_by_field_name("object")
    assert factory.type == "method_invocation"
    assert factory.child_by_field_name("name").text == b"of"
    assert factory.child_by_field_name("object").text == b"HexFormat"
    assert not factory.child_by_field_name("arguments").named_children
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children if n.type not in {"line_comment", "block_comment"}]
    assert len(arguments) == 1
    conversion = arguments[0]
    assert conversion.type == "method_invocation"
    assert conversion.child_by_field_name("name").text == b"getBytes"
    assert conversion.child_by_field_name("object").type == "string_literal"
    assert conversion.child_by_field_name("object").text == b'"Az"'
    charset_args = conversion.child_by_field_name("arguments").named_children
    assert len(charset_args) == 1 and charset_args[0].type == "string_literal"
    assert charset_args[0].text == b'"UTF-8"'
    assert result == "417a" and type(result) is str
    assert equal is True and condition is True


@pytest.mark.parametrize("literal,expected", [('""', ''), ('"A"', '41'), ('"Az"', '417a'), ('"A B"', '412042'), ('"09"', '3039'), ('"~"', '7e'), ('"\\n"', '0a'), ('"\\000"', '00')], ids=['empty', 'letter', 'case', 'space', 'digits', 'tilde', 'newline', 'nul'])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "abstract-opt-in"])
def test_manually_known_default_hex(literal, expected, allow):
    result = _fold(_expr(literal), allow=allow)
    assert type(result) is str and result == expected


@pytest.mark.parametrize("expression", [
    'HexFormat.of().formatHex(bytes)',
    'HexFormat.of().formatHex("A".getBytes(java.nio.charset.StandardCharsets.UTF_8))',
    'HexFormat.of().formatHex("".getBytes("US-ASCII"))',
    'HexFormat.of().formatHex("A".getBytes("utf-8"))',
    'HexFormat.of().formatHex("".getBytes(charset))',
    'HexFormat.of().formatHex("é".getBytes("UTF-8"))',
    'HexFormat.of().formatHex(("A"+"B").getBytes("UTF-8"))',
    'HexFormat.of().formatHex("A".getBytes())',
    'HexFormat.ofDelimiter(":").formatHex("A".getBytes("UTF-8"))',
    'HexFormat.of().withUpperCase().formatHex("A".getBytes("UTF-8"))',
    'HexFormat.of().withDelimiter(":").formatHex("A".getBytes("UTF-8"))',
    'HexFormat.of().withPrefix("0x").formatHex("A".getBytes("UTF-8"))',
    'HexFormat.of().withSuffix("x").formatHex("A".getBytes("UTF-8"))',
    'HexFormat.of().formatHex("A".getBytes("UTF-8"),0,1)',
    'hex.formatHex("A".getBytes("UTF-8"))',
    'HexFormat.of().formatHex(new byte[]{1})',
], ids=["byte-alias", "field-charset-unqualified", "wrong-charset-even-empty", "noncanonical-charset", "unknown-charset-even-empty", "nonascii", "computed-input", "default-charset", "other-factory", "uppercase", "delimiter", "prefix", "suffix", "range-overload", "formatter-alias", "byte-constructor"])
def test_outside_default_literal_adapter_domain_refuses(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import project.HexFormat;"},
    {"parameters": "Object HexFormat"}, {"members": "Object HexFormat;"},
    {"owner": "class C<HexFormat>"}, {"owner": "class C extends Holder"},
], ids=["missing-import", "wrong-import", "value-parameter", "value-field", "type-parameter", "inherited"])
def test_authentic_default_formatter_owner_required(context):
    assert _fold(_expr('"A"'), **context) is folder.REFUSE


def test_full_output_cap_and_inherited_depth_guard():
    at_cap = '"' + 'x' * 2048 + '"'
    beyond = '"' + 'x' * 2049 + '"'
    assert _fold(_expr(at_cap)) == "78" * 2048
    assert _fold(_expr(beyond)) is folder.REFUSE
    assert _fold("(" * 9 + _expr('"A"') + ")" * 9) is folder.REFUSE
    assert _fold(_expr('"A"') + ' == "41"') is folder.REFUSE


def test_raw_callbacks_and_deferred_source_are_not_owner_proof():
    expression = _expr('"A"')
    _, rhs = _index(expression)
    assert folder.fold_expr(rhs, lambda _name, _depth: "A") is folder.REFUSE
    assert _fold(expression, deferred=True) is folder.REFUSE


def test_existing_base64_and_string_consumers_preserved():
    expression = 'Base64.getEncoder().encodeToString("Az".getBytes("UTF-8"))'
    assert _fold(expression, imports="import java.util.Base64;") == "QXo="
    assert _fold('"old".equals("old")') is True
    assert _fold('HexFormat.of(/* factory */).formatHex(/* bytes */ "A".getBytes(/* charset */ "UTF-8"))') == "41"
