"""Bounded decimal power content, without a BigInteger scalar or object."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _original_origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(folder.__file__).resolve()
    assert actual == root / 'core/analysis/const_fold_java.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_BIGINT_POWER_ROOT', 'ANALYSIS_BIGINT_POWER_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial BigInteger power diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.math.BigInteger;', owner='class C', parameters='int unknown', members='', java=None, root=None):
    prefix = imports + '\n' + owner + ' { ' + members + ' void m(' + parameters + ') throws Exception {\n'
    source = prefix + 'Object result = ' + expression + ';\n} }\n'
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1), java, root)
    line = prefix.count('\n') + 1
    if not index.ok:
        from core.source.java_unicode import java_unicode_unverified
        assert java_unicode_unverified(source, language='java'), 'unexpected source admission failure'
        assert folder._parser() is not None, 'original retained Java grammar required'
        assert index.rhs_at(line, 'result') is None
        return index, None
    rhs = index.rhs_at(line, 'result')
    assert rhs is not None and rhs.text == expression.encode('utf-8')
    assert rhs.start_point[0] == line - 1
    return index, rhs


def _fold(expression, *, allow=False, **context):
    index, rhs = _index(expression, **context)
    return folder.fold_expr_at(None, rhs, rhs, index, allow_taint_free=allow)


def _expr(base, exponent='2'):
    return 'new BigInteger("' + base + '").pow(' + exponent + ').toString()'


@pytest.mark.parametrize('base,exponent,expected', [
    ('65536', '2', '4294967296'),
    ('65536', '4', '18446744073709551616'),
    ('999999999', '2', '999999998000000001'),
    ('10', '8', '100000000'), ('0', '0', '1'),
    ('0', '8', '0'), ('1', '8', '1'), ('123456789', '0', '1'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_power_has_exact_decimal_string_content(base, exponent, expected, allow):
    actual = _fold(_expr(base, exponent), allow=allow)
    assert type(actual) is str and actual == expected


def test_real_content_consumers_and_reference_unknowns():
    expression = _expr('65536', '4')
    assert _fold(expression + '.equals("18446744073709551616")') is True
    assert _fold(expression + '.substring(0,4)') == '1844'
    assert _fold(expression + '.length()') == 20
    assert _fold(expression + '.equals("18446744073709551616") ? 7 : 9') == 7
    assert _fold(expression + ' == "18446744073709551616"') is folder.REFUSE
    assert _fold(expression + ' != ' + expression) is folder.REFUSE


@pytest.mark.parametrize('base', ['', '-1', '+1', '01', '1_0', '1.0', '1e2', '1000000000', 'é', ' 1', '1 '])
def test_outside_canonical_nonnegative_nine_digit_subset_refuses(base):
    assert _fold(_expr(base)) is folder.REFUSE


@pytest.mark.parametrize('exponent', ['9', '-1', '+1', '(2)', '2L', '0x2', '02', 'unknown', "'2'", 'true', '2.0', '1+1'])
@pytest.mark.parametrize('allow', [False, True])
def test_only_direct_canonical_int_zero_through_eight_is_admitted(exponent, allow):
    assert _fold(_expr('2', exponent), allow=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'new BigInteger("2")', 'new BigInteger("2").pow(2)',
    'new BigInteger("2",10).pow(2).toString()',
    'new BigInteger("2").pow().toString()',
    'new BigInteger("2").pow(2,unknown).toString()',
    'new BigInteger("2").pow(2).toString(10)',
    'new java.math.BigInteger("2").pow(2).toString()',
    'new BigInteger("1"+"2").pow(2).toString()',
    'new BigInteger(unknown).pow(2).toString()',
])
def test_no_object_radix_constructor_or_unsupported_chain_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports': ''}, {'imports': 'import project.BigInteger;'},
    {'parameters': 'Object BigInteger'}, {'owner': 'class C extends Object'},
    {'owner': 'class C<T>'},
    {'imports': 'import java.math.BigInteger; import static project.Names.*;'},
    {'members': '// raw \\u0061\n'}, {'members': '// é\n'},
])
def test_actual_constructor_binding_and_source_guards_are_mandatory(context):
    assert _fold(_expr('65536'), **context) is folder.REFUSE


def test_payload_and_complete_source_bounds_and_no_callback_proof():
    actual = _fold(_expr('999999999', '8'))
    assert type(actual) is str and len(actual) == 72
    assert _fold(_expr('9999999999', '8')) is folder.REFUSE
    assert _fold(_expr('2'), members=' ' * 65537) is folder.REFUSE
    index, rhs = _index(_expr('2'))
    assert folder.fold_expr(rhs, lambda _name, _depth: '4') is folder.REFUSE


def test_default_bigdecimal_and_prior_terminal_adapters_unchanged():
    assert _fold('new BigDecimal("1.20").compareTo(new BigDecimal("1.2"))', imports='import java.math.BigDecimal;') == 0
    assert _fold('URI.create("https://example.com/a").getPath()', imports='import java.net.URI;') == '/a'
    assert _fold('UUID.fromString("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF").toString()', imports='import java.util.UUID;') == 'ffffffff-ffff-ffff-ffff-ffffffffffff'
    assert _fold('Pattern.quote("x")', imports='import java.util.regex.Pattern;') == '\\Qx\\E'
    assert _fold('new String(new byte[]{65,66},"US-ASCII")', imports='import java.lang.String;') == 'AB'
    assert _fold('"old".toString()') == 'old'


def test_real_custom_constructor_never_borrows_platform_power(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'BigInteger.java').write_text('package project; public class BigInteger { public BigInteger(String ignored) {} public String pow(int ignored) { return "custom"; } }\n')
    app = tmp_path / 'app'
    app.mkdir()
    caller = app / 'C.java'
    imports = 'package app;\nimport project.BigInteger;'
    expression = _expr('65536')
    source = imports + '\nclass C {  void m(int unknown) throws Exception {\nObject result = ' + expression + ';\n} }\n'
    caller.write_text(source)
    # The original XFile method summary proves this custom String return.
    # Failed platform proof must preserve that value, not compute 4294967296.
    actual = _fold(expression, imports=imports, java=str(caller), root=str(tmp_path))
    assert type(actual) is str and actual == 'custom'
    assert actual != '4294967296'
