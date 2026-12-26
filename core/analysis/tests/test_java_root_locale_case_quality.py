"""Closed ROOT case-conversion extension; no default-locale assumption."""
import pytest
from core.analysis import const_fold_java as folder


def _case(expression, *, imports="import java.util.Locale;", parameters="", members="", prefix="", extra="", owner="class C"):
    source = (imports + "\n" + owner + " { " + members + " void m(" + parameters + ") {\n"
              + prefix + "\nObject result = " + expression + ";\n} }\n" + extra)
    index = folder.JavaConstIndex(source, (1, source.count("\n") + 1))
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified

        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(source[:source.index('Object result')].count('\n') + 1, 'result') is None
        return index, None
    assert index.ok, "authentic retained Java grammar required; unavailable not a pass"
    line = source[:source.index("Object result")].count("\n") + 1
    rhs = index.rhs_at(line, "result")
    assert rhs is not None and rhs.text == expression.encode("utf-8")
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _at(expression, *, allow=False, **kwargs):
    index, rhs = _case(expression, **kwargs)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


@pytest.mark.parametrize("expression,expected", [
    ('"I".toLowerCase(Locale.ROOT)', "i"),
    ('"i".toUpperCase(Locale.ROOT)', "I"),
    ('"TITLE".toLowerCase(Locale.ROOT)', "title"),
    ('"MiXeD".toUpperCase(Locale.ROOT)', "MIXED"),
    ('"Az_09!".toLowerCase(Locale.ROOT)', "az_09!"),
    ('"Az_09!".toUpperCase(Locale.ROOT)', "AZ_09!"),
    ('"".toLowerCase(Locale.ROOT)', ""),
    ('"".toUpperCase(Locale.ROOT)', ""),
    ('"I".toLowerCase(/*root*/ Locale.ROOT)', "i"),
    ('("i" + "d").toUpperCase(Locale.ROOT)', "ID"),
    ('"TITLE".toLowerCase(Locale.ROOT).substring(1)', "itle"),
    ('"I".toLowerCase(Locale.ROOT).equals("i") ? "yes" : "no"', "yes"),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_proves_explicit_root_ascii_result_and_composition(expression, expected, allow):
    value = _at(expression, allow=allow)
    assert type(value) is str and value == expected


@pytest.mark.parametrize("imports", [
    "", "import p.Locale;", "import java.util.*;",
    "import java.util.Locale; import static p.Values.Locale;",
    "import java.util.Locale; import static p.Values.*;",
])
def test_unproved_locale_type_or_value_import_never_borrows_root(imports):
    assert _at('"I".toLowerCase(Locale.ROOT)', imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Object Locale"},
    {"members": "Object Locale;"},
    {"prefix": "Object Locale = null;"},
    {"extra": "class Locale {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Locale) {}"},
])
def test_closed_value_type_owner_and_pattern_guards_remain_required(kwargs):
    assert _at('"I".toLowerCase(Locale.ROOT)', **kwargs) is folder.REFUSE


@pytest.mark.parametrize("expression", [
    '"I".toLowerCase(java.util.Locale.ROOT)',
    '"I".toLowerCase(Locale.US)', '"I".toLowerCase(Locale.ENGLISH)',
    '"I".toLowerCase(ROOT)', '"I".toLowerCase((Locale.ROOT))',
    '"I".toLowerCase(null)', '"I".toLowerCase(unknown)',
    '"I".toLowerCase(Locale.ROOT, Locale.ROOT)',
    'unknown.toLowerCase(Locale.ROOT)', "'I'.toLowerCase(Locale.ROOT)",
    'new String("I").toLowerCase(Locale.ROOT)',
    '"é".toUpperCase(Locale.ROOT)', '"İ".toLowerCase(Locale.ROOT)',
    '"I".toLowerCase()', '"i".toUpperCase()',
])
@pytest.mark.parametrize("allow", [False, True])
def test_outside_explicit_root_known_ascii_subset_refuses(expression, allow):
    assert _at(expression, parameters="String unknown", allow=allow) is folder.REFUSE


def test_raw_scalar_callback_cannot_manufacture_locale_binding():
    _index, rhs = _case('"I".toLowerCase(Locale.ROOT)')
    assert folder.fold_expr(rhs, lambda _name, _depth: "anything") is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u004cocale" + "\n", " " * 65537])
def test_complete_source_admission_is_required(prefix):
    assert _at('"I".toLowerCase(Locale.ROOT)', prefix=prefix) is folder.REFUSE


def test_known_string_length_bound_is_not_silently_truncated():
    assert _at('"' + "I" * 4097 + '".toLowerCase(Locale.ROOT)') is folder.REFUSE


def test_old_default_locale_subset_and_other_indexed_static_families_stay_exact():
    assert _at('"ABCxyz".toLowerCase()') == "abcxyz"
    assert _at('"ABCxyz".toUpperCase()') == "ABCXYZ"
    assert _at('"I".toUpperCase()') == "I"
    assert _at('"i".toLowerCase()') == "i"
    assert _at('Boolean.parseBoolean("TRUE")', imports="import java.lang.Boolean;") is True
    assert _at('Math.floorDiv(-7, 3)', imports="import java.lang.Math;") == -3
    assert _at('Math.floorMod(-7, 3)', imports="import java.lang.Math;") == 2
    assert _at('Math.min(-7, 3)', imports="import java.lang.Math;") == -7
    assert _at('Math.abs(-7)', imports="import java.lang.Math;") == 7
