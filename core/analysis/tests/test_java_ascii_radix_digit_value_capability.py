"""Bounded indexed ASCII radix digit values; no Java execution."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

SRC = Path(__file__).resolve().parents[3]


def _origin(root=None, sha=None):
    actual = Path(folder.__file__).resolve()
    assert actual == SRC / "core/analysis/const_fold_java.py"
    if root is not None or sha is not None:
        assert root and sha, "partial or empty origin pin"
        assert Path(root).resolve() == SRC
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == sha


@pytest.fixture(autouse=True)
def _owned_origin():
    _origin(os.getenv("ANALYSIS_ASCII_DIGIT_ROOT"), os.getenv("ANALYSIS_ASCII_DIGIT_SHA"))


def _index(expression, *, imports="import java.lang.Character;", members="", owner="class C",
           parameters="int unknown",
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



def _expr(argument, radix):
    return 'Character.digit(' + argument + ',' + radix + ')'


def test_original_indexed_ascii_digit_value_and_condition():
    expression = _expr("'A'", "16")
    index, rhs = _index(expression)
    result = folder.fold_expr_at(None, rhs, rhs, index)
    condition = _fold(expression + " == 10")
    integer = _fold(_expr("65", "16"))
    assert index.ok and rhs is not None and rhs.type == "method_invocation"
    assert rhs.child_by_field_name("name").text == b"digit"
    assert rhs.child_by_field_name("object").text == b"Character"
    arguments = [n for n in rhs.child_by_field_name("arguments").named_children
                 if n.type not in {"line_comment", "block_comment"}]
    assert [n.type for n in arguments] == ["character_literal", "decimal_integer_literal"]
    assert [n.text for n in arguments] == [b"'A'", b"16"]
    assert result == 10 and type(result) is int
    assert integer == 10 and type(integer) is int and condition is True


@pytest.mark.parametrize("argument,radix,expected", [
    ("'0'", "10", 0), ("'9'", "10", 9),
    ("'a'", "16", 10), ("'A'", "16", 10),
    ("'f'", "16", 15), ("'F'", "16", 15), ("'g'", "16", -1),
    ("'z'", "36", 35), ("'Z'", "36", 35), ("'z'", "35", -1),
    ("'1'", "2", 1), ("'2'", "2", -1), ("'/'", "36", -1),
    ("' '", "10", -1), ("'\\t'", "10", -1), ("'\\0'", "10", -1),
    ("'\\101'", "16", 10), ("65", "16", 10), ("48", "10", 0), ("127", "36", -1),
], ids=["zero", "nine", "lower-a", "upper-a", "lower-f", "upper-f", "g-outside-radix",
        "lower-z", "upper-z", "z-outside-radix", "binary-one", "binary-two-invalid",
        "punctuation", "space", "tab", "nul", "octal-source-A", "int-A", "int-zero", "int-del"])
def test_manually_known_ascii_radix_values(argument, radix, expected):
    result = _fold(_expr(argument, radix))
    assert type(result) is int and result == expected


@pytest.mark.parametrize("radix", ["0", "1", "-1", "37", "2147483647", "-2147483648"],
                         ids=["zero", "one", "negative", "above-max", "int-max", "int-min"])
def test_known_invalid_radix_is_known_negative_one(radix):
    result = _fold(_expr("'A'", radix))
    assert type(result) is int and result == -1


@pytest.mark.parametrize("expression", [
    "Character.digit()", "Character.digit('A')", "Character.digit('A',16,0)",
    "Character.digit(unknown,16)", "Character.digit('A',unknown)",
    "Character.digit(unknown,1)", "Character.digit('?',unknown)",
    "Character.digit('A',16L)", "Character.digit(65L,16)",
    "Character.digit('A',(int)16)", "Character.digit((int)'A',16)",
    "Character.digit('A',2+14)", "Character.digit(64+1,16)",
    "Character.digit('A',0x10)", "Character.digit(0x41,16)",
    "Character.digit(true,16)", "Character.digit('A',true)",
    "Character.digit(\"A\",16)", "Character.digit('A','x')",
    "Character.digit(null,16)", "Character.digit('A',null)",
    "Character.digit('\\200',16)", "Character.digit(128,16)",
    "Character.digit(-1,16)", "Character.digit('\\200',1)",
], ids=["no-args", "one-arg", "three-args", "unknown-code", "unknown-radix",
        "unknown-even-invalid-radix", "unknown-even-nondigit", "long-radix", "long-code",
        "cast-radix", "cast-code", "sum-radix", "sum-code", "hex-radix", "hex-code",
        "bool-code", "bool-radix", "string-code", "char-radix", "null-code", "null-radix",
        "nonascii-char", "nonascii-int", "negative-code", "nonascii-even-invalid-radix"])
def test_unknown_overload_domain_or_operand_never_shortcuts(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize("context", [
    {"imports": ""}, {"imports": "import other.Character;"},
    {"imports": "import java.lang.*;"},
    {"imports": "import java.lang.Character; import static other.Holder.*;"},
    {"parameters": "Object Character"}, {"members": "Object Character;"},
    {"members": "class Character {}"}, {"owner": "class C extends Base"},
    {"owner": "class C<T>"}, {"members": "// raw \\u0061\n"},
    {"members": "// nonascii é\n"}, {"deferred": True},
], ids=["no-import", "foreign-import", "wildcard-import", "static-wildcard", "formal-shadow",
        "field-shadow", "nested-type", "inherited", "generic", "unicode-unverified", "nonascii-source", "deferred"])
def test_existing_authentic_character_target_proof_required(context):
    assert _fold(_expr("'A'", "16"), **context) is folder.REFUSE


def test_raw_callbacks_comments_and_existing_character_operations():
    _, rhs = _index(_expr("'A'", "16"))
    assert folder.fold_expr(rhs, lambda name: 65) is folder.REFUSE
    result = _fold("Character.digit(/*c*/'F',/*r*/16)")
    assert type(result) is int and result == 15
    assert _fold("Character.isDigit('9')") is True
    assert _fold("Character.isLetter('A')") is True
    assert _fold("Character.toLowerCase('A')") == 'a'


def test_previous_source_budgets_are_not_widened():
    assert _fold(_expr("'A'", "16"), members="//" + "x" * 65537 + "\n") is folder.REFUSE


def test_generic_collection_needs_no_task_diagnostic_environment(monkeypatch):
    monkeypatch.delenv("ANALYSIS_ASCII_DIGIT_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_ASCII_DIGIT_SHA", raising=False)
    _origin(os.getenv("ANALYSIS_ASCII_DIGIT_ROOT"), os.getenv("ANALYSIS_ASCII_DIGIT_SHA"))


def test_partial_or_empty_diagnostic_pins_refuse():
    for root, sha in ((str(SRC), None), (None, "0" * 64),
                      ("", "0" * 64), (str(SRC), ""), ("", "")):
        with pytest.raises(AssertionError, match="partial or empty origin pin"):
            _origin(root, sha)
