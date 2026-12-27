"""One fixed-width int bit-shape query domain via authentic original APIs."""
import pytest
from core.analysis import const_fold_java as folder


def _case(expression, *, imports="import java.lang.Integer;", parameters="", members="", prefix="", extra="", owner="class C"):
    source = (imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
              + prefix + "\nObject result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return index, None
    assert index.ok, "original retained Java grammar required; unavailable not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, *, allow=False, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


# Explicit fixed-width Java oracles. These are not Python negative magnitude.
_ROWS = [
    ("0", 0, 32, 32), ("1", 1, 31, 0), ("2", 1, 30, 1),
    ("3", 2, 30, 0), ("4", 1, 29, 2), ("8", 1, 28, 3),
    ("16", 1, 27, 4), ("255", 8, 24, 0), ("256", 1, 23, 8),
    ("-1", 32, 0, 0), ("-2", 31, 0, 1), ("-3", 31, 0, 0),
    ("-2147483648", 1, 0, 31), ("2147483647", 31, 1, 0),
    ("0x80000000", 1, 0, 31), ("0xffffffff", 32, 0, 0),
    ("0xf0f0f0f0", 16, 0, 4), ("0x00ff0000", 8, 8, 16),
]


@pytest.mark.parametrize("operand,count,leading,trailing", _ROWS)
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_models_fixed_width_signed_int_bits(operand, count, leading, trailing, allow):
    for method, expected in (("bitCount", count), ("numberOfLeadingZeros", leading),
                             ("numberOfTrailingZeros", trailing)):
        value = _at(f"Integer.{method}({operand})", allow=allow)
        assert type(value) is int and value == expected


@pytest.mark.parametrize("expression,expected", [
    ("Integer.bitCount(/*operand*/ -1)", 32),
    ("Integer.bitCount(1 | 2 | 4)", 3),
    ("Integer.numberOfLeadingZeros(1 << 31)", 0),
    ("Integer.numberOfTrailingZeros((1 << 30))", 30),
    ("Integer.bitCount(~0)", 32),
    ("Integer.numberOfTrailingZeros(16 / 2)", 3),
    ("Integer.numberOfLeadingZeros(1 >>> 1)", 32),
])
def test_source_proven_int_expression_subset_keeps_original_arithmetic(expression, expected):
    value = _at(expression)
    assert type(value) is int and value == expected


def test_string_index_and_branch_consumers_observe_genuine_int_result():
    assert _at('"abcdef".substring(Integer.numberOfTrailingZeros(8))') == "def"
    assert _at('Integer.bitCount(-1) == 32 ? "all" : "wrong"') == "all"
    leading = _at("Integer.numberOfLeadingZeros(0)")
    trailing = _at("Integer.numberOfTrailingZeros(0)")
    assert type(leading) is int and leading == 32
    assert type(trailing) is int and trailing == 32
    # The existing primitive-width equality proof does not infer a type for
    # either method-return AST; this capability must not silently widen it.
    assert _at("Integer.numberOfLeadingZeros(0) == Integer.numberOfTrailingZeros(0)") is folder.REFUSE


@pytest.mark.parametrize("method", ["bitCount", "numberOfLeadingZeros", "numberOfTrailingZeros"])
@pytest.mark.parametrize("operand", [
    "1L", "1.0", "'a'", "true", '"1"', "null", "new Integer(1)",
    "point", "unknown", "(long) 1", "(int) 1", "2147483648",
    "2147483647 + 1", "Math.abs(-1)",
])
def test_other_width_type_and_unknown_operands_are_not_promoted(method, operand):
    assert _at(f"Integer.{method}({operand})", parameters="int point") is folder.REFUSE


@pytest.mark.parametrize("expression", [
    "Integer.bitCount()", "Integer.bitCount(1, 2)",
    "Integer.numberOfLeadingZeros()", "Integer.numberOfTrailingZeros(1, 2)",
    "java.lang.Integer.bitCount(1)", "Long.bitCount(1)",
    "bitCount(1)",
])
def test_unsupported_arity_and_target_shape_refuse(expression):
    assert _at(expression) is folder.REFUSE


@pytest.mark.parametrize("imports", [
    "", "import p.Integer;", "import java.lang.*;",
    "import java.lang.Integer; import static p.Values.Integer;",
    "import java.lang.Integer; import static p.Values.*;",
])
def test_unproved_type_or_static_value_import_cannot_borrow_integer(imports):
    assert _at("Integer.bitCount(-1)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Object Integer"}, {"members": "Object Integer;"},
    {"prefix": "Object Integer = null;"}, {"extra": "class Integer {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Integer) {}"},
])
def test_value_type_owner_and_pattern_uncertainties_refuse(kwargs):
    assert _at("Integer.bitCount(-1)", **kwargs) is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u0049nteger" + "\n", " " * 65537])
def test_new_capability_requires_complete_bounded_ascii_source(prefix):
    assert _at("Integer.bitCount(-1)", prefix=prefix) is folder.REFUSE


def test_unindexed_scalar_callback_cannot_manufacture_int_width_or_static_binding():
    _index, rhs = _case("Integer.bitCount(point)", parameters="int point")
    assert folder.fold_expr(rhs, lambda _name, _depth: -1) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


def test_prior_guard_entries_and_operations_are_preserved():
    assert _at('Boolean.parseBoolean("TRUE")', imports="import java.lang.Boolean;") is True
    assert _at("Math.min(-7, 3)", imports="import java.lang.Math;") == -7
    assert _at("Math.abs(-7)", imports="import java.lang.Math;") == 7
    assert _at("Math.floorDiv(-7, 3)", imports="import java.lang.Math;") == -3
    assert _at("Math.floorMod(-7, 3)", imports="import java.lang.Math;") == 2
    assert _at('"I".toLowerCase(Locale.ROOT)', imports="import java.util.Locale;") == "i"
    assert _at('"i".toUpperCase(Locale.ROOT)', imports="import java.util.Locale;") == "I"
    assert _at('"I".toLowerCase()') is folder.REFUSE
    assert _at('"ABCxyz".toLowerCase()') == "abcxyz"
