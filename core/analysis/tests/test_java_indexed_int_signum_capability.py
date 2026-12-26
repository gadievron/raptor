"""One closed authentic indexed Integer.signum(int) source-API capability."""
import pytest

from core.analysis import const_fold_java as folder


def _case(expression, *, imports="import java.lang.Integer;", parameters="", members="", prefix="", extra="", owner="class C"):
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


def test_original_indexed_integer_signum_value():
    index, rhs = _case("Integer.signum(-7)")
    assert rhs.type == "method_invocation"
    assert rhs.child_by_field_name("object").text == b"Integer"
    assert rhs.child_by_field_name("name").text == b"signum"
    args = rhs.child_by_field_name("arguments")
    operands = [child for child in args.named_children
                if child.type not in {"line_comment", "block_comment"}]
    assert len(operands) == 1 and operands[0].type == "unary_expression"
    assert operands[0].text == b"-7"
    value = folder.fold_expr_at(None, rhs, rhs, index)
    assert value == -1
    assert type(value) is int


@pytest.mark.parametrize("operand, expected", [
    ("-2147483648", -1), ("2147483647", 1), ("0", 0),
    ("-1", -1), ("1", 1), ("-17", -1), ("17", 1),
    ("0x80000000", -1), ("0xffffffff", -1), ("0x7fffffff", 1),
    ("(0)", 0), ("1 - 2", -1), ("7 / 3", 1), ("1 << 31", -1),
], ids=["min", "max", "zero", "minus-one", "one", "negative", "positive",
        "hex-min", "all-bits", "hex-max", "parenthesized", "subtract", "divide", "int-shift"])
def test_manually_known_signed_int_signs(operand, expected):
    value = _at("Integer.signum(" + operand + ")")
    assert type(value) is int and value == expected


@pytest.mark.parametrize("operand", [
    "1L", "1.0", "'a'", "true", '"1"', "null", "boxed",
    "point", "unknown", "(long) 1", "(int) 1", "2147483648",
    "2147483647 + 1", "Integer.compare(-7, 0)",
], ids=["long", "double", "char", "boolean", "string", "null", "boxed",
        "parameter", "unknown", "long-cast", "int-cast", "wide-literal",
        "overflow", "unproved-method-return-type"])
def test_other_type_width_or_unknown_inputs_refuse(operand):
    assert _at("Integer.signum(" + operand + ")", parameters="int point, Integer boxed") is folder.REFUSE


@pytest.mark.parametrize("expression", [
    "Integer.signum()", "Integer.signum(1, 2)", "Long.signum(1)",
    "Math.signum(1)", "java.lang.Integer.signum(1)", "signum(1)",
], ids=["no-arg", "two-args", "long-owner", "math-owner", "qualified-owner", "bare"])
def test_wrong_arity_or_unsupported_target_shape_refuses(expression):
    assert _at(expression) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"imports": ""}, {"imports": "import other.Integer;"},
    {"imports": "import java.lang.*;"}, {"parameters": "Object Integer"},
    {"members": "Object Integer;"}, {"prefix": "Object Integer = null;"},
    {"extra": "class Integer {}"}, {"owner": "class C<T>"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"imports": "import java.lang.Integer; import static other.Values.Integer;"},
], ids=["no-explicit-import", "wrong-import", "wildcard-import", "value-parameter",
        "value-member", "value-local", "source-type", "generic-owner", "inherited-owner", "static-value-import"])
def test_source_owner_and_binding_uncertainties_refuse(kwargs):
    assert _at("Integer.signum(-7)", **kwargs) is folder.REFUSE


def test_comments_and_existing_scalar_consumers():
    assert _at("Integer.signum(/* operand */ -7)") == -1
    assert _at('Integer.signum(-7) < 0 ? "negative" : "wrong"') == "negative"
    assert _at('"ab".substring(Integer.signum(7))') == "b"
    assert _at("Integer.compare(-7, 0)") == -1
    assert _at("Integer.compareUnsigned(-1, 0)") == 1
    assert _at("Math.abs(-7)", imports="import java.lang.Math;") == 7


def test_unindexed_scalar_callbacks_cannot_authenticate_integer_owner():
    _, rhs = _case("Integer.signum(-7)")
    assert folder.fold_expr(rhs, lambda _name, _depth: 0) is folder.REFUSE
