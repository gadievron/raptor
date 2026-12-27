"""Prospective UTF-8 encoded-byte count, no byte-array export or JVM execution."""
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
    _origin(os.getenv("ANALYSIS_UTF8_CARDINALITY_ROOT"), os.getenv("ANALYSIS_UTF8_CARDINALITY_SHA"))


def _index(expression, *, imports=CHARSET_IMPORT, members="", owner="class C",
           parameters="String unknown, java.nio.charset.Charset charset, byte[] bytes",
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


def test_original_indexed_utf8_cardinality_differs_from_utf16_unit_length():
    expression = r'"\351".getBytes(StandardCharsets.UTF_8).length'
    index, rhs = _index(expression)
    assert index.ok and rhs is not None
    assert rhs.type == "field_access" and rhs.child_by_field_name("field").text == b"length"
    conversion = rhs.child_by_field_name("object")
    assert conversion.type == "method_invocation"
    assert conversion.child_by_field_name("name").text == b"getBytes"
    assert conversion.child_by_field_name("object").text == br'"\351"'
    result = folder.fold_expr_at(None, rhs, rhs, index)
    utf16 = _fold(r'"\351".length()')
    assert type(result) is int and result == 2
    assert type(utf16) is int and utf16 == 1


@pytest.mark.parametrize("literal,expected", [
    ('""', 0), ('"safe"', 4), (r'"\0"', 1), (r'"\177"', 1),
    (r'"\200"', 2), (r'"\351"', 2), (r'"\377"', 2),
    (r'"a\351z"', 4), (r'"\200\377"', 4), (r'"\n\t"', 2),
    (r'"\400"', 2), (r'"\777"', 2),
], ids=["empty", "ascii", "nul", "ascii-last", "two-byte-first", "e-acute",
        "latin1-last", "mixed", "two-high", "basic-escapes", "octal-two-digit-four", "octal-two-digit-seven"])
@pytest.mark.parametrize("allow", [False, True], ids=["concrete", "allow-abstract"])
def test_manually_known_encoded_byte_counts(literal, expected, allow):
    result = _fold(literal + ".getBytes(StandardCharsets.UTF_8).length", allow=allow)
    assert type(result) is int and result == expected


def test_comments_and_existing_primitive_literal_comparison_are_preserved():
    commented = _fold(r'"\351".getBytes(/* charset */ StandardCharsets.UTF_8).length')
    condition = _fold(r'"\351".getBytes(StandardCharsets.UTF_8).length == 2')
    assert type(commented) is int and commented == 2
    assert condition is True


@pytest.mark.parametrize("expression", [
    'unknown.getBytes(StandardCharsets.UTF_8).length',
    '"x".getBytes(charset).length',
    '"x".getBytes(StandardCharsets.US_ASCII).length',
    '"x".getBytes(StandardCharsets.ISO_8859_1).length',
    '"x".getBytes("UTF-8").length',
    '"x".getBytes().length',
    '"x".getBytes(StandardCharsets.UTF_8)',
    '"x".getBytes(StandardCharsets.UTF_8)[0]',
    '"x".getBytes(StandardCharsets.UTF_8).clone().length',
    'bytes.length',
    '"x".getBytes(StandardCharsets.UTF_8) == "x".getBytes(StandardCharsets.UTF_8)',
    '"x".getBytes(StandardCharsets.UTF_8).length == "x".getBytes(StandardCharsets.UTF_8).length',
    r'"\uD800".getBytes(StandardCharsets.UTF_8).length',
    r'"\uD800\uDC00".getBytes(StandardCharsets.UTF_8).length',
    '"é".getBytes(StandardCharsets.UTF_8).length',
], ids=["unknown-string", "unknown-charset", "other-ascii-charset", "other-latin1-charset",
        "unadmitted-string-overload", "platform-default", "no-array-export", "no-element-export",
        "unknown-terminal-chain", "unknown-array", "no-array-reference-identity", "no-global-primitive-widening",
        "unpaired-surrogate-source", "unicode-preprocessing-unproved", "nonascii-whole-source"])
def test_outside_closed_literal_charset_terminal_domain_refuses(expression):
    result = _fold(expression)
    assert result is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import custom.StandardCharsets;"},
    {"imports": CHARSET_IMPORT + " import static custom.Names.*;"},
    {"imports": CHARSET_IMPORT + " import static custom.Names.StandardCharsets;"},
    {"parameters": "java.nio.charset.StandardCharsets StandardCharsets"},
    {"members": "java.nio.charset.StandardCharsets StandardCharsets;"},
    {"members": "class StandardCharsets { static java.nio.charset.Charset UTF_8; }"},
    {"owner": "class C extends Base"}, {"owner": "class C<T>"},
], ids=["no-import", "foreign-import", "static-wildcard", "static-value", "formal-value", "field-value",
        "nested-custom-type", "inherited-namespace", "generic-owner"])
def test_existing_authentic_standard_charset_field_proof_is_required(context):
    assert _fold(r'"\351".getBytes(StandardCharsets.UTF_8).length', **context) is folder.REFUSE


def test_raw_callbacks_do_not_authenticate_standard_charset():
    _native, rhs = _index(r'"\351".getBytes(StandardCharsets.UTF_8).length')
    concrete = folder.fold_expr(rhs, lambda _name, _depth: "known")
    abstract = folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE, allow_taint_free=True)
    assert concrete is folder.REFUSE and abstract is folder.REFUSE


def test_decoded_and_encoded_work_caps_are_independent():
    """Historical ID: inherited namespace budget can precede size guards."""
    ascii_cap = _fold('"' + 'x' * 4096 + '".getBytes(StandardCharsets.UTF_8).length')
    # One escape node keeps namespace proof cheap while isolating UTF8 byte size.
    mixed_byte_cap = _fold('"' + 'x' * 4094 + r'\351' + '".getBytes(StandardCharsets.UTF_8).length')
    mixed_over_byte_cap = _fold('"' + 'x' * 4095 + r'\351' + '".getBytes(StandardCharsets.UTF_8).length')
    small_octal = _fold('"' + r'\351' * 16 + '".getBytes(StandardCharsets.UTF_8).length')
    too_many_units = _fold('"' + 'x' * 4097 + '".getBytes(StandardCharsets.UTF_8).length')
    too_many_bytes = _fold('"' + r'\351' * 2049 + '".getBytes(StandardCharsets.UTF_8).length')
    large_expression = '"' + r'\351' * 2048 + '".getBytes(StandardCharsets.UTF_8).length'
    large_index, large_rhs = _index(large_expression)
    conversion = large_rhs.child_by_field_name("object") if large_rhs is not None else None
    large_literal = conversion.child_by_field_name("object") if conversion is not None else None
    escape_count = (sum(child.type == "escape_sequence" for child in large_literal.children)
                    if large_literal is not None else 0)
    namespace_budget = folder.fold_expr_at(None, large_rhs, large_rhs, large_index)
    assert type(ascii_cap) is int and ascii_cap == 4096
    assert type(mixed_byte_cap) is int and mixed_byte_cap == 4096
    assert mixed_over_byte_cap is folder.REFUSE
    assert type(small_octal) is int and small_octal == 32
    assert too_many_units is folder.REFUSE and too_many_bytes is folder.REFUSE
    # Authentic native geometry closes the inherited method-walk cap premise.
    assert large_index.ok and large_rhs is not None
    assert large_literal is not None and large_literal.type == "string_literal"
    assert escape_count >= 2048
    assert namespace_budget is folder.REFUSE
    # These large-octal refusals do not isolate the later encoded-size branch.


@pytest.mark.parametrize("members", ["// raw \\u0061\n", "// é\n", "/*" + "x" * 65536 + "*/"],
                         ids=["unicode-introducer", "nonascii-source", "whole-source-cap"])
def test_existing_complete_source_admission_stays_required(members):
    assert _fold(r'"\351".getBytes(StandardCharsets.UTF_8).length', members=members) is folder.REFUSE


def test_deferred_receiver_namespace_is_not_newly_proven():
    assert _fold(r'"\351".getBytes(StandardCharsets.UTF_8).length', deferred=True) is folder.REFUSE


def test_old_literal_string_and_charset_name_neighbors():
    text = _fold(r'"\351".length()')
    charset_name = _fold('StandardCharsets.UTF_8.name()')
    assert type(text) is int and text == 1
    assert charset_name == "UTF-8" and type(charset_name) is str


def test_plain_origin_contract():
    _origin()


@pytest.mark.parametrize("root,sha", [(str(SRC), None), (None, "0" * 64)], ids=["root-only", "sha-only"])
def test_partial_diagnostic_pins_refused(root, sha):
    with pytest.raises(AssertionError, match="partial origin pin"):
        _origin(root, sha)
