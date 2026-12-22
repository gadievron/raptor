"""One closed Math signed-floor quotient/modulus capability via original index."""
import pytest
from core.analysis import const_fold_java as folder


def _case(expression, *, imports="import java.lang.Math;", parameters="", members="", prefix="", extra=""):
    source = (imports + "\nclass C { " + members + " void m(" + parameters + ") {\n"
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


# Explicit Java signed-floor oracles. Remainder follows divisor sign, unlike
# Java's ordinary %; quotient has exactly one signed-int overflow exception.
_CASES = [
    (7, 3, 2, 1), (-7, 3, -3, 2), (7, -3, -3, -2), (-7, -3, 2, -1),
    (6, 3, 2, 0), (-6, 3, -2, 0), (6, -3, -2, 0), (-6, -3, 2, 0),
    (0, 3, 0, 0), (0, -3, 0, 0),
    (-2147483648, -1, -2147483648, 0),
    (-2147483648, 1, -2147483648, 0),
    (-2147483648, -2147483648, 1, 0),
    (2147483647, -2147483648, -1, -1),
    (1, -2147483648, -1, -2147483647),
    (-1, -2147483648, 0, -1),
    (-2147483648, 2147483647, -2, 2147483646),
]


@pytest.mark.parametrize("dividend,divisor,quotient,remainder", _CASES)
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_models_both_methods_as_one_signed_floor_domain(dividend, divisor, quotient, remainder, allow):
    for method, expected in (("floorDiv", quotient), ("floorMod", remainder)):
        result = _at(f"Math.{method}({dividend}, {divisor})", allow=allow)
        assert type(result) is int and result == expected


@pytest.mark.parametrize("expression,expected", [
    ("Math.floorDiv(/*x*/ -7, /*y*/ 3)", -3),
    ("Math.floorMod((1 << 31), 3)", 1),
    ("Math.floorDiv(-7 / 3, 2)", -1),
    ("Math.floorMod(0x80000000, -1)", 0),
    ("Math.floorDiv(0x7fffffff, -3)", -715827883),
    ("Math.floorMod(0x7fffffff, -3)", -2),
])
def test_existing_int_expression_width_proof_and_source_arithmetic_compose(expression, expected):
    result = _at(expression)
    assert type(result) is int and result == expected


def test_string_index_and_branch_consumers_observe_only_real_int_results():
    assert _at('"abcdef".substring(Math.floorMod(-7, 3))') == "cdef"
    result = _at('Math.floorDiv(-7, 3) == -3 ? "right" : "wrong"')
    assert type(result) is str and result == "right"
    result = _at("Math.floorMod(-7, 3) == 2")
    assert type(result) is bool and result is True
    # The OLD operators remain truncated toward zero, not silently floored.
    assert _at("-7 / 3") == -2
    assert _at("-7 % 3") == -1


@pytest.mark.parametrize("expression", [
    "Math.floorDiv(1, 0)", "Math.floorMod(-1, 0)",
    "Math.floorDiv(1, 1-1)", "Math.floorMod(-2147483648, 0)",
    "Math.floorDiv()", "Math.floorMod(1)", "Math.floorDiv(1, 2, 3)",
    "Math.floorDiv(1L, 2)", "Math.floorMod(1, -2L)",
    "Math.floorDiv(1.0, 2.0)", "Math.floorMod('a', 2)",
    "Math.floorDiv(true, 2)", 'Math.floorMod("1", 2)',
    "Math.floorDiv(null, 2)", "Math.floorMod(new Integer(1), 2)",
    "Math.floorDiv(point, 2)", "Math.floorMod(1, unknown)",
    "Math.floorDiv((long) 1, 2)", "Math.floorMod((int) 1, 2)",
    "Math.floorDiv(2147483648, 2)", "Math.floorMod(2147483647 + 1, 2)",
    "Math.floorDiv(Math.abs(-7), 3)", "StrictMath.floorDiv(1, 2)",
    "java.lang.Math.floorMod(1, 2)",
])
@pytest.mark.parametrize("allow", [False, True])
def test_unknown_overload_width_zero_and_unimplemented_target_remain_refused(expression, allow):
    assert _at(expression, parameters="int point", allow=allow) is folder.REFUSE


@pytest.mark.parametrize("imports", [
    "", "import p.Math;", "import java.lang.*;",
    "import java.lang.Math; import static p.Holder.Math;",
    "import java.lang.Math; import static p.Holder.*;",
])
def test_missing_or_unproven_type_value_import_binding_never_selects_jdk_math(imports):
    assert _at("Math.floorDiv(-7, 3)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Handler Math"}, {"members": "Handler Math;"},
    {"prefix": "Handler Math = new Handler();"},
])
def test_same_spelled_value_receiver_cannot_supply_static_math_authority(kwargs):
    extra = "class Handler { int floorDiv(int x, int y) { return 99; } }"
    assert _at("Math.floorDiv(-7, 3)", extra=extra, **kwargs) is folder.REFUSE


def test_raw_scalar_values_and_abstract_opt_in_never_replace_indexed_receiver_proof():
    _, rhs = _case("Math.floorDiv(-7, 3)")
    for allow in (False, True):
        assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                                allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize("prefix", [r"/* \u004d is raw preprocessing text */",
                                      "/* nonASCII café */", "/*" + "x" * 65536 + "*/"])
def test_source_unicode_and_full_program_work_bounds_remain_unknown(prefix):
    assert _at("Math.floorMod(-7, 3)", prefix=prefix) is folder.REFUSE


def test_parent_minmax_abs_and_boolean_guards_are_not_changed():
    assert _at("Math.min(-2, 3)") == -2
    assert _at("Math.abs(-2147483648)") == -2147483648
    result = _at('Boolean.parseBoolean("TRUE")', imports="import java.lang.Boolean;")
    assert type(result) is bool and result is True
