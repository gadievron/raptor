"""One authentic indexed Boolean.hashCode primitive literal capability."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_BOOLEAN_HASH_ROOT", "ANALYSIS_BOOLEAN_HASH_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(k) for k in _PINS)
    if any(v is not None for v in pins):
        assert all(pins), "partial Boolean hash diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _case(expression, *, imports="import java.lang.Boolean;", parameters="", members="", prefix="", extra="", owner="class C"):
    source = (imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
              + prefix + "\nObject result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    assert index.ok, "original retained Java grammar required; unavailable is not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and not rhs.has_error
    assert rhs.text == expression.encode("utf-8") and rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index)


def test_original_indexed_boolean_hash_value():
    index, rhs = _case("Boolean.hashCode(true)")
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("object").text == b"Boolean"
    assert rhs.child_by_field_name("name").text == b"hashCode"
    args = rhs.child_by_field_name("arguments")
    operands = [c for c in args.named_children if c.type not in {"line_comment", "block_comment"}]
    assert len(operands) == 1 and operands[0].type == "true" and operands[0].text == b"true"
    value = folder.fold_expr_at(None, rhs, rhs, index)
    assert value == 1231
    assert type(value) is int


@pytest.mark.parametrize("operand,expected", [
    ("true",1231), ("false",1237), ("(true)",1231), ("((false))",1237),
    ("/* input */ true",1231), ("false /* input */",1237),
], ids=["true", "false", "parens-true", "parens-false", "comment", "trailing-comment"])
def test_manually_known_primitive_hash_constants(operand, expected):
    value = _at("Boolean.hashCode(" + operand + ")")
    assert type(value) is int and value == expected


@pytest.mark.parametrize("operand", [
    "0", "1L", "1.0", "'a'", '\"true\"', "null", "unknown", "boxed",
    "Boolean.TRUE", "!false", "true && false", "1 == 1", "(boolean) true",
    "Boolean.parseBoolean(\"true\")",
], ids=["int", "long", "double", "char", "string", "null", "unknown", "boxed",
        "boxed-field", "negation", "boolean-expression", "comparison", "cast", "method-result"])
def test_unproved_primitive_literal_domain_refuses(operand):
    assert _at("Boolean.hashCode(" + operand + ")", parameters="boolean unknown, Boolean boxed") is folder.REFUSE


@pytest.mark.parametrize("expression", [
    "Boolean.hashCode()", "Boolean.hashCode(true,false)", "Integer.hashCode(1)",
    "java.lang.Boolean.hashCode(true)", "hashCode(true)",
], ids=["zero-args", "two-args", "other-static-owner", "qualified-shape", "bare-call"])
def test_wrong_arity_or_unsupported_static_shape_refuses(expression):
    assert _at(expression) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"imports":""}, {"imports":"import other.Boolean;"}, {"imports":"import java.lang.*;"},
    {"parameters":"Object Boolean"}, {"members":"Object Boolean;"},
    {"prefix":"Object Boolean = null;"}, {"extra":"class Boolean {}"},
    {"owner":"class C<T>"}, {"owner":"class C extends Base", "extra":"class Base {}"},
    {"imports":"import java.lang.Boolean; import static other.Values.Boolean;"},
], ids=["missing-import", "wrong-import", "wildcard-import", "parameter-shadow", "member-shadow",
        "local-shadow", "source-type", "generic-owner", "inherited-owner", "static-value-import"])
def test_authentic_static_owner_required(kwargs):
    assert _at("Boolean.hashCode(true)", **kwargs) is folder.REFUSE


def test_unindexed_callbacks_cannot_authenticate_owner():
    _, rhs = _case("Boolean.hashCode(true)")
    assert folder.fold_expr(rhs, lambda _name, _depth: True) is folder.REFUSE


def test_existing_hash_and_boolean_arms_and_scalar_use_stay_distinct():
    assert _at('"abc".hashCode()') == 96354
    assert _at("Arrays.hashCode(new int[]{1,2})", imports="import java.util.Arrays;") == 994
    assert _at("Boolean.logicalAnd(true,false)") is False
    assert _at('Boolean.hashCode(false) == 1237 ? "known" : "wrong"') == "known"


def test_parenthesis_budget_is_not_widened():
    assert _at("Boolean.hashCode(" + "("*10 + "true" + ")"*10 + ")") is folder.REFUSE


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x",None),(None,"x"),("","x"),("x","")], ids=["root-only", "digest-only", "empty-root", "empty-digest"])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch,pins):
    for key,value in zip(_PINS,pins):
        if value is None: monkeypatch.delenv(key,raising=False)
        else: monkeypatch.setenv(key,value)
    with pytest.raises(AssertionError,match="partial Boolean hash"):
        _origin()
