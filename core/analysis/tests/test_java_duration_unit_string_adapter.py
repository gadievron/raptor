"""Closed temporal unit text without a Duration object or clock."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_DURATION_UNIT_ROOT', 'ANALYSIS_DURATION_UNIT_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial Duration unit diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.time.Duration;', owner='class C', parameters='int unknown', members='', java=None, root=None):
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



def _expr(amount, unit='ofSeconds'):
    return 'Duration.' + unit + '(' + amount + ').toString()'


@pytest.mark.parametrize('unit,amount,expected', [
    ('ofSeconds','0','PT0S'), ('ofMinutes','0','PT0S'), ('ofHours','0','PT0S'),
    ('ofSeconds','1','PT1S'), ('ofSeconds','59','PT59S'),
    ('ofMinutes','1','PT1M'), ('ofMinutes','59','PT59M'),
    ('ofHours','1','PT1H'), ('ofHours','24','PT24H'), ('ofHours','59','PT59H'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_unit_text(unit, amount, expected, allow):
    actual = _fold(_expr(amount, unit), allow=allow)
    assert type(actual) is str and actual == expected


def test_original_content_and_primitive_predicate_consumers():
    expression = _expr('59','ofMinutes')
    assert _fold(expression + '.equals("PT59M")') is True
    assert _fold(expression + '.substring(2)') == '59M'
    assert _fold(expression + '.length()') == 5
    assert _fold(expression + '.equals("PT59M") ? 7 : 9') == 7
    assert _fold(expression + ' == "PT59M"') is folder.REFUSE
    assert _fold(expression + ' != ' + expression) is folder.REFUSE


@pytest.mark.parametrize('amount', ['60','100','-1','+1','(1)','01','0x1','1L','1_0','unknown',"'1'",'true','1.0','1+1'])
@pytest.mark.parametrize('allow', [False, True])
def test_noncanonical_or_outside_amounts_unknown(amount, allow):
    assert _fold(_expr(amount), allow=allow) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'Duration.ofSeconds(1)', 'Duration.ofSeconds().toString()',
    'Duration.ofSeconds(1,2).toString()', 'Duration.ofSeconds(1).toString(unknown)',
    'Duration.ofMillis(1).toString()', 'Duration.ofDays(1).toString()',
    'java.time.Duration.ofSeconds(1).toString()',
    'Duration.ofSeconds(1).toMillis()', 'Duration.ofSeconds(1).plusSeconds(1).toString()',
])
def test_no_object_arithmetic_or_other_factory_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports':''}, {'imports':'import project.Duration;'},
    {'parameters':'Object Duration'}, {'owner':'class C extends Object'},
    {'owner':'class C<T>'},
    {'imports':'import java.time.Duration; import static project.Names.*;'},
    {'members':'// raw \\u0061\n'}, {'members':'// é\n'},
])
def test_actual_namespace_and_complete_source_proof(context):
    assert _fold(_expr('1'), **context) is folder.REFUSE


def test_source_caps_and_raw_callback_unknown():
    assert _fold(_expr('1'), members=' '*65537) is folder.REFUSE
    index, rhs = _index(_expr('1'))
    assert folder.fold_expr(rhs, lambda _name, _depth:'PT1S') is folder.REFUSE


def test_prior_content_adapters_and_default_helpers():
    assert _fold('StandardCharsets.UTF_8.name()', imports='import java.nio.charset.StandardCharsets;') == 'UTF-8'
    assert _fold('new BigInteger("65536").pow(4).toString()', imports='import java.math.BigInteger;') == '18446744073709551616'
    assert _fold('URI.create("https://example.com/a").getPath()', imports='import java.net.URI;') == '/a'
    assert _fold('new BigDecimal("1.20").compareTo(new BigDecimal("1.2"))', imports='import java.math.BigDecimal;') == 0
    assert _fold('"old".toString()') == 'old'


def test_owned_custom_factory_preserves_old_string_summary(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    (project/'Duration.java').write_text('package project; public class Duration { public static String ofSeconds(int ignored) { return "custom"; } }\n')
    app = tmp_path/'app'
    app.mkdir()
    caller = app/'C.java'
    imports = 'package app;\nimport project.Duration;'
    expression = _expr('1')
    source = imports+'\nclass C {  void m(int unknown) throws Exception {\nObject result = '+expression+';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 'custom'
