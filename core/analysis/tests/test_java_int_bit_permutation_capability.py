"""One fixed-width int permutation capability; explicit literal Java oracles."""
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


@pytest.mark.parametrize("expression,expected", [
    ("Integer.reverse(0)", 0), ("Integer.reverse(-1)", -1),
    ("Integer.reverse(1)", -2147483648), ("Integer.reverse(2)", 1073741824),
    ("Integer.reverse(3)", -1073741824), ("Integer.reverse(-2)", 2147483647),
    ("Integer.reverse(0x80000000)", 1),
    ("Integer.reverse(0x01234567)", -425540480),
    ("Integer.reverseBytes(0)", 0), ("Integer.reverseBytes(-1)", -1),
    ("Integer.reverseBytes(1)", 16777216),
    ("Integer.reverseBytes(-2147483648)", 128),
    ("Integer.reverseBytes(0x01234567)", 1732584193),
    ("Integer.reverseBytes(0x89abcdef)", -271733879),
    ("Integer.reverseBytes(-2)", -16777217),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_preserves_all_32_bits_and_signed_result(expression, expected, allow):
    value = _at(expression, allow=allow)
    assert type(value) is int and value == expected


# Explicit distance masking and direction oracles, not a copied rotate helper.
@pytest.mark.parametrize("expression,expected", [
    ("Integer.rotateLeft(1, 0)", 1), ("Integer.rotateRight(1, 0)", 1),
    ("Integer.rotateLeft(1, 1)", 2), ("Integer.rotateRight(1, 1)", -2147483648),
    ("Integer.rotateLeft(1, 31)", -2147483648), ("Integer.rotateRight(1, 31)", 2),
    ("Integer.rotateLeft(1, 32)", 1), ("Integer.rotateRight(1, 32)", 1),
    ("Integer.rotateLeft(1, 33)", 2), ("Integer.rotateRight(1, 33)", -2147483648),
    ("Integer.rotateLeft(1, -1)", -2147483648), ("Integer.rotateRight(1, -1)", 2),
    ("Integer.rotateLeft(1, -32)", 1), ("Integer.rotateRight(1, -32)", 1),
    ("Integer.rotateLeft(1, -33)", -2147483648), ("Integer.rotateRight(1, -33)", 2),
    ("Integer.rotateLeft(1, -2147483648)", 1),
    ("Integer.rotateRight(1, 2147483647)", 2),
    ("Integer.rotateLeft(-2147483648, 1)", 1),
    ("Integer.rotateRight(-2147483648, 1)", 1073741824),
    ("Integer.rotateLeft(-2, 1)", -3), ("Integer.rotateRight(-2, 1)", 2147483647),
    ("Integer.rotateLeft(-1, 17)", -1), ("Integer.rotateRight(0, -17)", 0),
    ("Integer.rotateLeft(0x12345678, 8)", 878082066),
    ("Integer.rotateRight(0x12345678, 8)", 2014458966),
])
@pytest.mark.parametrize("allow", [False, True])
def test_rotations_mask_signed_distance_and_retain_unsigned_intermediate(expression, expected, allow):
    value = _at(expression, allow=allow)
    assert type(value) is int and value == expected


@pytest.mark.parametrize("expression,expected", [
    ("Integer.reverse(/*bits*/ 1 << 31)", 1),
    ("Integer.reverseBytes(0x12 | (0x34 << 8))", 305397760),
    ("Integer.rotateLeft(1 | 2, /*distance*/ 1 + 1)", 12),
    ("Integer.rotateRight(-1 / 2, 33)", 0),
])
def test_existing_syntax_width_proof_accepts_bounded_literal_int_expressions(expression, expected):
    value = _at(expression)
    assert type(value) is int and value == expected


def test_string_index_and_branch_consumers_use_actual_constant_results():
    assert _at('"abcdef".substring(Integer.rotateLeft(1, 1))') == "cdef"
    assert _at('Integer.reverse(1) < 0 ? "negative" : "wrong"') == "negative"
    value = _at("Integer.reverseBytes(1) == 16777216")
    assert type(value) is bool and value is True


@pytest.mark.parametrize("expression", [
    "Integer.reverse()", "Integer.reverse(1, 2)",
    "Integer.reverseBytes()", "Integer.reverseBytes(1, 2)",
    "Integer.rotateLeft(1)", "Integer.rotateRight(1, 2, 3)",
    "Integer.reverse(1L)", "Integer.reverse('a')", "Integer.reverse(1.0)",
    "Integer.reverse(true)", 'Integer.reverse("1")', "Integer.reverse(null)",
    "Integer.reverse(new Integer(1))", "Integer.reverse(point)",
    "Integer.reverse((int) 1)", "Integer.reverse(2147483647 + 1)",
    "Integer.reverse(Math.abs(-1))", "Integer.rotateLeft(1L, 1)",
    "Integer.rotateLeft(1, 1L)", "Integer.rotateLeft(1, 'a')",
    "Integer.rotateRight(1, unknown)", "Integer.rotateRight(1, (int) 1)",
    "Integer.rotateRight(1, 2147483648)", "Integer.rotateRight(1, new Integer(1))",
    "Integer.rotateRight(1, true)", "Integer.rotateLeft(1, 1.0)",
    "java.lang.Integer.reverse(1)", "Long.reverse(1)", "reverse(1)",
])
@pytest.mark.parametrize("allow", [False, True])
def test_unsupported_arity_width_type_binding_and_target_refuse(expression, allow):
    assert _at(expression, parameters="int point, int unknown", allow=allow) is folder.REFUSE


@pytest.mark.parametrize("imports", [
    "", "import p.Integer;", "import java.lang.*;",
    "import java.lang.Integer; import static p.Values.Integer;",
    "import java.lang.Integer; import static p.Values.*;",
])
def test_missing_or_unproven_type_value_import_binding_refuses(imports):
    assert _at("Integer.reverse(1)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Object Integer"}, {"members": "Object Integer;"},
    {"prefix": "Object Integer = null;"}, {"extra": "class Integer {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Integer) {}"},
])
def test_closed_value_type_owner_and_pattern_guards_remain_required(kwargs):
    assert _at("Integer.reverse(1)", **kwargs) is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u0049nteger" + "\n", " " * 65537])
def test_new_domain_requires_complete_bounded_ascii_source(prefix):
    assert _at("Integer.reverse(1)", prefix=prefix) is folder.REFUSE


def test_raw_scalar_callback_cannot_manufacture_index_or_java_operand_width():
    _index, rhs = _case("Integer.rotateLeft(point, distance)", parameters="int point, int distance")
    assert folder.fold_expr(rhs, lambda _name, _depth: 1) is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


def test_prior_guard_entries_and_query_call_arms_are_unchanged():
    assert _at("Integer.bitCount(-1)") == 32
    assert _at("Integer.numberOfLeadingZeros(0)") == 32
    assert _at("Integer.numberOfTrailingZeros(0)") == 32
    assert _at('Boolean.parseBoolean("TRUE")', imports="import java.lang.Boolean;") is True
    assert _at("Math.floorDiv(-7, 3)", imports="import java.lang.Math;") == -3
    assert _at("Math.floorMod(-7, 3)", imports="import java.lang.Math;") == 2
    assert _at('"I".toLowerCase(Locale.ROOT)', imports="import java.util.Locale;") == "i"
    assert _at('"i".toUpperCase(Locale.ROOT)', imports="import java.util.Locale;") == "I"
    assert _at('"I".toLowerCase()') is folder.REFUSE
