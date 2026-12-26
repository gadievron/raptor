"""One signed-int magnitude capability through the original indexed Java API."""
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
    assert rhs is not None and rhs.text == expression.encode()
    return index, rhs


def _at(expression, *, allow=False, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize("expression,expected", [
    ("Math.abs(-5)", 5), ("Math.abs(5)", 5), ("Math.abs(0)", 0),
    ("Math.abs(-0)", 0), ("Math.abs(+1)", 1),
    ("Math.abs(-2147483648)", -2147483648),
    ("Math.abs(0x80000000)", -2147483648),
    ("Math.abs(2147483647)", 2147483647),
    ("Math.abs(-2147483647)", 2147483647),
    ("Math.abs(-7 / 3)", 2), ("Math.abs(-7 % 3)", 1),
    ("Math.abs(-2147483648 / -1)", -2147483648),
    ("Math.abs(1 << 31)", -2147483648), ("Math.abs(~0)", 1),
    ("Math.abs(/* magnitude */ (-2 * 3))", 6),
])
@pytest.mark.parametrize("allow", [False, True])
def test_known_source_int_magnitude_preserves_java_overflow(expression, expected, allow):
    result = _at(expression, allow=allow)
    assert type(result) is int and result == expected


def test_original_string_argument_and_branch_consume_magnitude():
    assert _at('"abcdef".substring(Math.abs(-2))') == "cdef"
    result = _at("Math.abs(-2147483648) < 0")
    assert type(result) is bool and result is True


@pytest.mark.parametrize("expression", [
    "Math.abs()", "Math.abs(1, 2)", "Math.absExact(-1)",
    "Math.abs(-1L)", "Math.abs(1.0)", "Math.abs(1.0f)",
    "Math.abs('a')", "Math.abs(true)", 'Math.abs("-1")',
    "Math.abs(null)", "Math.abs(new Integer(-1))", "Math.abs(point)",
    "Math.abs((int) -1)", "Math.abs((long) -1)",
    "Math.abs(2147483648)", "Math.abs(2147483647 + 1)",
    "Math.abs(1 / 0)", "Math.abs(Math.min(-2, 1))",
])
@pytest.mark.parametrize("allow", [False, True])
def test_unproved_int_overload_value_and_abs_exact_remain_refused(expression, allow):
    assert _at(expression, allow=allow, parameters="int point") is folder.REFUSE


@pytest.mark.parametrize("allow", [False, True])
def test_scalar_callback_or_abstract_mode_cannot_supply_static_target(allow):
    _, rhs = _case("Math.abs(-5)")
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE,
                            allow_taint_free=allow) is folder.REFUSE


@pytest.mark.parametrize("imports", [
    "", "import p.Math;", "import java.lang.*;",
    "import java.lang.Math; import static p.Holder.Math;",
    "import java.lang.Math; import static p.Holder.*;",
])
def test_unproved_or_value_import_math_target_stays_unknown(imports):
    assert _at("Math.abs(-5)", imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Handler Math"}, {"members": "Handler Math;"},
    {"prefix": "Handler Math = new Handler();"},
])
def test_source_value_receiver_math_cannot_borrow_builtin_magnitude(kwargs):
    assert _at("Math.abs(-5)", extra="class Handler { int abs(int n) { return 99; } }",
               **kwargs) is folder.REFUSE


def _source_at(source):
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return folder.fold_expr_at(None, None, None, index)
    assert index.ok
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None
    return folder.fold_expr_at(None, rhs, rhs, index)


def test_inherited_value_namespace_is_unproved():
    source = ("import java.lang.Math;\nclass C extends Holder { void m() {\n"
              "Object result = Math.abs(-5);\n} }\n"
              "class Holder { Handler Math; } class Handler { int abs(int n) { return 99; } }")
    assert _source_at(source) is folder.REFUSE


def test_flow_pattern_receiver_cannot_supply_builtin_magnitude():
    source = ("import java.lang.Math;\nclass C { void m(Object value) {\n"
              "if (!(value instanceof Handler Math)) return;\n"
              "Object result = Math.abs(-5);\n} }\n"
              "class Handler { int abs(int n) { return 99; } }")
    assert _source_at(source) is folder.REFUSE


@pytest.mark.parametrize("comment", [r"// raw\u000a hidden", "// nonASCII é"])
def test_unknown_source_admission_never_becomes_magnitude_constant(comment):
    source = "import java.lang.Math;\nclass C { " + comment + "\nvoid m() {\nObject result = Math.abs(-5);\n} }"
    assert _source_at(source) is folder.REFUSE


def test_parent_minmax_and_boolean_guard_controls_are_preserved():
    assert _at("Math.min(-2, 3)") == -2
    assert _at("Math.max(-2, 3)") == 3
    assert _at('Boolean.parseBoolean("TrUe")', imports="import java.lang.Boolean;") is True
    assert _at('Boolean.parseBoolean("TrUe")', imports="") is folder.REFUSE
