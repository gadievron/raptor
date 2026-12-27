"""One closed numeric ASCII String -> primitive int capability via real index."""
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
    ('Integer.parseInt("0")', 0), ('Integer.parseInt("-0")', 0),
    ('Integer.parseInt("+0")', 0), ('Integer.parseInt("00012")', 12),
    ('Integer.parseInt("2147483647")', 2147483647),
    ('Integer.parseInt("-2147483648")', -2147483648),
    ('Integer.parseInt("+2147483647")', 2147483647),
    ('Integer.parseInt("7fffffff", 16)', 2147483647),
    ('Integer.parseInt("-80000000", 16)', -2147483648),
    ('Integer.parseInt("101010", 2)', 42),
    ('Integer.parseInt("17777777777", 8)', 2147483647),
    ('Integer.parseInt("Z", 36)', 35), ('Integer.parseInt("z", 36)', 35),
    ('Integer.parseInt("aBc", 16)', 2748),
    ('Integer.parseInt("+123", 10)', 123),
    ('Integer.parseUnsignedInt("0")', 0),
    ('Integer.parseUnsignedInt("+0")', 0),
    ('Integer.parseUnsignedInt("2147483647")', 2147483647),
    ('Integer.parseUnsignedInt("2147483648")', -2147483648),
    ('Integer.parseUnsignedInt("4294967295")', -1),
    ('Integer.parseUnsignedInt("+4294967295")', -1),
    ('Integer.parseUnsignedInt("ffffffff", 16)', -1),
    ('Integer.parseUnsignedInt("80000000", 16)', -2147483648),
    ('Integer.parseUnsignedInt("37777777777", 8)', -1),
    ('Integer.parseUnsignedInt("11111111111111111111111111111111", 2)', -1),
    ('Integer.parseInt(/*text*/ "2a", /*radix*/ 0x10)', 42),
    ('Integer.parseInt("2a", 020)', 42),
    ('Integer.parseInt("2a", 0b10000)', 42),
    ('Integer.parseInt("4" + "2")', 42),
])
@pytest.mark.parametrize("allow", [False, True])
def test_original_index_signed_and_unsigned_lexical_boundary_oracles(expression, expected, allow):
    value = _at(expression, allow=allow)
    assert type(value) is int and value == expected


def test_branch_string_index_and_prior_bit_domain_consumers():
    assert _at('"abcdef".substring(Integer.parseInt("2"))') == "cdef"
    assert _at('Integer.parseUnsignedInt("ffffffff", 16) < 0 ? "negative" : "wrong"') == "negative"
    value = _at('Integer.parseInt("-2147483648") == -2147483648')
    assert type(value) is bool and value is True
    # A nested parse is a real int result, but the prior literal-width-only
    # bit-query subset must not silently grow a return-type binder.
    assert _at('Integer.bitCount(Integer.parseInt("1"))') is folder.REFUSE


@pytest.mark.parametrize("expression", [
    'Integer.parseInt("")', 'Integer.parseInt("+")', 'Integer.parseInt("-")',
    'Integer.parseInt(" 1")', 'Integer.parseInt("1 ")',
    'Integer.parseInt("1_0")', 'Integer.parseInt("1.0")',
    'Integer.parseInt("0x10", 16)', 'Integer.parseInt("0b10", 2)',
    'Integer.parseInt("++1")', 'Integer.parseInt("+-1")',
    'Integer.parseInt("1+2")', 'Integer.parseInt("2", 2)',
    'Integer.parseInt("g", 16)', 'Integer.parseInt("z", 35)',
    'Integer.parseInt("2147483648")', 'Integer.parseInt("-2147483649")',
    'Integer.parseInt("80000000", 16)', 'Integer.parseInt("-80000001", 16)',
    'Integer.parseUnsignedInt("-0")', 'Integer.parseUnsignedInt("-1")',
    'Integer.parseUnsignedInt("4294967296")',
    'Integer.parseUnsignedInt("100000000", 16)',
    'Integer.parseInt("1", 1)', 'Integer.parseInt("1", 37)',
    'Integer.parseInt("1", -2)', 'Integer.parseInt("1", 0)',
    'Integer.parseInt("1", 16L)', 'Integer.parseInt("1", 16.0)',
    'Integer.parseInt("1", \'a\')', 'Integer.parseInt("1", true)',
    'Integer.parseInt("1", new Integer(10))', 'Integer.parseInt("1", radix)',
    'Integer.parseInt("1", (int) 10)', 'Integer.parseInt("1", 2+8)',
    'Integer.parseInt("1", (10))', 'Integer.parseInt("1", +10)',
    'Integer.parseInt(1)', "Integer.parseInt('1')", 'Integer.parseInt(null)',
    'Integer.parseInt(unknown)', 'Integer.parseInt(new String("1"))',
    'Integer.parseInt()', 'Integer.parseInt("1", 10, 0)',
    'Integer.parseUnsignedInt("1", 10, 0)',
    'Integer.valueOf("1")', 'Integer.decode("0x10")',
    'Long.parseLong("1")', 'java.lang.Integer.parseInt("1")', 'parseInt("1")',
])
@pytest.mark.parametrize("allow", [False, True])
def test_invalid_exceptional_overflow_unknown_and_unmodelled_overloads_refuse(expression, allow):
    assert _at(expression, parameters="String unknown, int radix", allow=allow) is folder.REFUSE


@pytest.mark.parametrize("expression", [
    'Integer.parseInt("١")', 'Integer.parseInt("１")',
    'Integer.parseInt("é", 36)', 'Integer.parseInt("\\t1")',
    'Integer.parseInt("1\\n")',
])
def test_non_ascii_or_non_digit_whitespace_never_uses_python_broader_grammar(expression):
    assert _at(expression) is folder.REFUSE


@pytest.mark.parametrize("imports", [
    "", "import p.Integer;", "import java.lang.*;",
    "import java.lang.Integer; import static p.Values.Integer;",
    "import java.lang.Integer; import static p.Values.*;",
])
def test_closed_type_and_static_value_import_proof_required(imports):
    assert _at('Integer.parseInt("1")', imports=imports) is folder.REFUSE


@pytest.mark.parametrize("kwargs", [
    {"parameters": "Object Integer"}, {"members": "Object Integer;"},
    {"prefix": "Object Integer = null;"}, {"extra": "class Integer {}"},
    {"owner": "class C extends Base", "extra": "class Base {}"},
    {"owner": "class C<T>"},
    {"prefix": "if (new Object() instanceof Object Integer) {}"},
])
def test_value_type_owner_pattern_uncertainties_refuse(kwargs):
    assert _at('Integer.parseInt("1")', **kwargs) is folder.REFUSE


@pytest.mark.parametrize("prefix", ["//é\n", r"//\u0049nteger" + "\n", " " * 65537])
def test_source_admission_is_bounded_and_not_raw_unicode_blind(prefix):
    assert _at('Integer.parseInt("1")', prefix=prefix) is folder.REFUSE


def test_length_budget_and_unindexed_scalar_callbacks_cannot_invent_authority():
    assert _at('Integer.parseInt("' + "0" * 4096 + '")') == 0
    assert _at('Integer.parseInt("' + "0" * 4097 + '")') is folder.REFUSE
    _index, rhs = _case('Integer.parseInt(unknown)', parameters="String unknown")
    assert folder.fold_expr(rhs, lambda _name, _depth: "1") is folder.REFUSE
    assert folder.fold_expr(rhs, lambda _name, _depth: folder.TAINT_FREE) is folder.REFUSE


def test_previous_domains_are_preserved():
    assert _at('Integer.bitCount(-1)') == 32
    assert _at('Integer.reverse(1)') == -2147483648
    assert _at('Integer.rotateRight(1, 33)') == -2147483648
    assert _at('Boolean.parseBoolean("TRUE")', imports="import java.lang.Boolean;") is True
    assert _at('Math.floorDiv(-7, 3)', imports="import java.lang.Math;") == -3
    assert _at('"I".toLowerCase(Locale.ROOT)', imports="import java.util.Locale;") == "i"
    assert _at('"I".toLowerCase()') is folder.REFUSE
