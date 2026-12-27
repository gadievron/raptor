"""Direct source-proved ASCII byte initializers model String content only."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_BYTE_STRING_ROOT', 'ANALYSIS_BYTE_STRING_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial byte-string diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.lang.String;', owner='class C', parameters='byte unknown', members=''):
    prefix = imports + '\n' + owner + ' { ' + members + ' void m(' + parameters + ') throws Exception {\n'
    source = prefix + 'Object result = ' + expression + ';\n} }\n'
    index = folder.JavaConstIndex(source, (1, source.count('\n') + 1))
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


def _expression(elements, charset='"US-ASCII"'):
    return 'new String(new byte[]{' + elements + '},' + charset + ')'


@pytest.mark.parametrize('elements,expected', [
    ('', ''), ('65,66', 'AB'), ('48,49,57', '019'),
    ('0,9,10,13,32,127', '\x00\t\n\r \x7f'),
    ('65, /* element comment */ 66,', 'AB'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_constructor_returns_strict_known_string_content(elements, expected, allow):
    actual = _fold(_expression(elements), allow=allow)
    assert type(actual) is str and actual == expected, ascii(actual)


def test_original_string_content_consumers_use_decoded_ascii():
    expression = _expression('65,66')
    assert _fold(expression + '.equals("AB")') is True
    assert _fold(expression + '.substring(1)') == 'B'
    assert _fold(expression + '.length()') == 2


@pytest.mark.parametrize('allow', [False, True])
@pytest.mark.parametrize('right', ['"AB"', 'new String(new byte[]{65,66},"US-ASCII")'])
def test_fresh_constructor_reference_equality_is_not_content_equality(right, allow):
    assert _fold(_expression('65,66') + ' == ' + right, allow=allow) is folder.REFUSE
    assert _fold(_expression('65,66') + ' != ' + right, allow=allow) is folder.REFUSE


@pytest.mark.parametrize('array,charset', [
    ('new byte[]{unknown}', '"US-ASCII"'), ('new byte[]{128}', '"US-ASCII"'),
    ('new byte[]{-1}', '"US-ASCII"'), ('new byte[]{(byte)65}', '"US-ASCII"'),
    ("new byte[]{'A'}", '"US-ASCII"'), ('new byte[]{0x41}', '"US-ASCII"'),
    ('new byte[]{065}', '"US-ASCII"'), ('new byte[]{6_5}', '"US-ASCII"'),
    ('new byte[2]', '"US-ASCII"'), ('new char[]{65}', '"US-ASCII"'),
    ('new byte[]{65}', '"UTF-8"'), ('new byte[]{65}', 'null'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_unproved_bytes_charset_and_width_remain_refused(array, charset, allow):
    assert _fold('new String(' + array + ',' + charset + ')', allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports': ''}, {'imports': 'import example.String;'},
    {'owner': 'class C extends Object'}, {'owner': 'class C<T>'},
    {'parameters': 'Object String'},
    {'imports': 'import java.lang.String; import static example.Names.*;'},
    {'members': '// raw \\u0061\n'}, {'members': '// é\n'},
])
def test_authentic_index_plain_owner_and_explicit_standard_type_proof_required(context):
    assert _fold(_expression('65,66'), **context) is folder.REFUSE


def test_raw_callbacks_unknown_objects_and_source_caps_do_not_gain_authority():
    index, rhs = _index(_expression('65,66'))
    assert folder.fold_expr(rhs, lambda _name, _depth: 'AB') is folder.REFUSE
    assert _fold('new String(new byte[]{65})') is folder.REFUSE
    assert _fold(_expression(','.join(['65'] * 256))) == 'A' * 256
    assert _fold(_expression(','.join(['65'] * 257))) is folder.REFUSE
    assert _fold(_expression('65'), members=' ' * 65537) is folder.REFUSE


def test_existing_bigdecimal_constructor_adapter_retains_two_argument_helper_default():
    expression = 'new BigDecimal("1.20").compareTo(new BigDecimal("1.2"))'
    assert _fold(expression, imports='import java.math.BigDecimal;') == 0


@pytest.mark.parametrize('allow', [False, True])
def test_source_array_alias_unknown_charset_and_long_width_stay_unsupported(allow):
    assert _fold('new String(bytes,"US-ASCII")', parameters='byte[] bytes', allow=allow) is folder.REFUSE
    assert _fold('new String(new byte[]{65},charset)', parameters='String charset', allow=allow) is folder.REFUSE
    assert _fold('new String(new byte[]{65L},"US-ASCII")', allow=allow) is folder.REFUSE
    assert _fold(_expression('65'), imports='', members=(
        'static class String { String(byte[] bytes, java.lang.String charset) {} }'), allow=allow) is folder.REFUSE
