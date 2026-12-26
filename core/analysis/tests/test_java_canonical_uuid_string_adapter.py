"""Canonical UUID literal terminal adapter: source-bound String content only."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_UUID_ROOT', 'ANALYSIS_UUID_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial UUID diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.util.UUID;', owner='class C', parameters='String unknown', members='', java=None, root=None):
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


def _expression(text):
    return 'UUID.fromString("' + text + '").toString()'


_UPPER = '12345678-9ABC-DEF0-1234-ABCDEF012345'
_LOWER = '12345678-9abc-def0-1234-abcdef012345'


@pytest.mark.parametrize('text,expected', [
    (_UPPER, _LOWER), (_LOWER, _LOWER),
    ('00000000-0000-0000-0000-000000000000', '00000000-0000-0000-0000-000000000000'),
    ('FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF', 'ffffffff-ffff-ffff-ffff-ffffffffffff'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_terminal_returns_strict_canonical_content(text, expected, allow):
    actual = _fold(_expression(text), allow=allow)
    assert type(actual) is str and actual == expected


def test_original_string_content_and_primitive_branch_consumers():
    expression = _expression(_UPPER)
    assert _fold(expression + '.equals("' + _LOWER + '")') is True
    assert _fold(expression + '.substring(0,8)') == '12345678'
    assert _fold(expression + '.length()') == 36
    assert _fold(expression + '.equals("' + _LOWER + '") ? 7 : 9') == 7


@pytest.mark.parametrize('right', ['"' + _LOWER + '"', _expression(_UPPER)])
@pytest.mark.parametrize('allow', [False, True])
def test_runtime_string_reference_equality_is_not_canonical_content_equality(right, allow):
    assert _fold(_expression(_UPPER) + ' == ' + right, allow=allow) is folder.REFUSE
    assert _fold(_expression(_UPPER) + ' != ' + right, allow=allow) is folder.REFUSE


@pytest.mark.parametrize('text', [
    '', '1-1-1-1-1', '123456789ABCDEF01234ABCDEF012345',
    '12345678_9ABC-DEF0-1234-ABCDEF012345',
    '12345678-9ABC-DEF0-1234-ABCDEF01234G',
    ' ' + _UPPER, _UPPER + ' ', '{' + _UPPER + '}',
])
def test_noncanonical_uuid_literal_domain_remains_unknown(text):
    assert _fold(_expression(text)) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'UUID.fromString(unknown).toString()', 'UUID.fromString(null).toString()',
    'UUID.randomUUID().toString()', 'UUID.fromString("' + _UPPER + '")',
    'UUID.fromString("' + _UPPER + '",unknown).toString()',
    'UUID.fromString("' + _UPPER + '").toString(unknown)',
    'fromString("' + _UPPER + '").toString()',
    'java.util.UUID.fromString("' + _UPPER + '").toString()',
])
def test_no_uuid_object_value_factory_alias_or_unknown_input_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports': ''}, {'imports': 'import project.UUID;'},
    {'parameters': 'Object UUID'}, {'owner': 'class C extends Object'},
    {'owner': 'class C<T>'},
    {'imports': 'import java.util.UUID; import static project.Names.*;'},
    {'members': '// raw \\u0061\n'}, {'members': '// é\n'},
])
def test_original_index_complete_source_and_standard_target_guards(context):
    assert _fold(_expression(_UPPER), **context) is folder.REFUSE


def test_raw_callbacks_source_caps_and_old_adapters_preserved():
    index, rhs = _index(_expression(_UPPER))
    assert folder.fold_expr(rhs, lambda _name, _depth: _LOWER) is folder.REFUSE
    assert _fold(_expression(_UPPER), members=' ' * 65537) is folder.REFUSE
    assert _fold('"old".toString()') == 'old'
    assert _fold('Pattern.quote("x")', imports='import java.util.regex.Pattern;') == '\\Qx\\E'
    assert _fold('new String(new byte[]{65,66},"US-ASCII")', imports='import java.lang.String;') == 'AB'


def test_owned_custom_uuid_factory_returning_string_keeps_original_summary_priority(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'UUID.java').write_text('package project; public class UUID { public static String fromString(String value) { return "custom"; } }\n')
    app = tmp_path / 'app'
    app.mkdir()
    caller = app / 'C.java'
    imports = 'package app;\nimport project.UUID;'
    expression = _expression(_UPPER)
    source = imports + '\nclass C {  void m(String unknown) throws Exception {\nObject result = ' + expression + ';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 'custom'
