"""Canonical charset names: indexed standard field content, no codec objects."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_CHARSET_ROOT', 'ANALYSIS_CHARSET_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial charset diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.nio.charset.StandardCharsets;', owner='class C', parameters='String unknown', members='', java=None, root=None):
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



@pytest.mark.parametrize('field,expected', [
    ('US_ASCII','US-ASCII'), ('ISO_8859_1','ISO-8859-1'),
    ('UTF_8','UTF-8'), ('UTF_16BE','UTF-16BE'),
    ('UTF_16LE','UTF-16LE'), ('UTF_16','UTF-16'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_indexed_field_name_content(field, expected, allow):
    actual = _fold('StandardCharsets.' + field + '.name()', allow=allow)
    assert type(actual) is str and actual == expected


def test_original_content_and_primitive_branch_consumers():
    expression = 'StandardCharsets.UTF_8.name()'
    assert _fold(expression + '.equals("UTF-8")') is True
    assert _fold(expression + '.substring(0,3)') == 'UTF'
    assert _fold(expression + '.length()') == 5
    assert _fold(expression + '.equals("UTF-8") ? 7 : 9') == 7


@pytest.mark.parametrize('expression', [
    'StandardCharsets.UNKNOWN.name()', 'StandardCharsets.UTF_8.name(unknown)',
    'StandardCharsets.UTF_8', 'charset.name()',
    'java.nio.charset.StandardCharsets.UTF_8.name()',
])
def test_no_objects_aliases_unknown_fields_or_arity_authority(expression):
    assert _fold(expression) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports': ''}, {'imports': 'import project.StandardCharsets;'},
    {'parameters': 'Object StandardCharsets'},
    {'owner': 'class C extends Object'}, {'owner': 'class C<T>'},
    {'imports': 'import java.nio.charset.StandardCharsets; import static project.Names.*;'},
    {'members': '// raw \\u0061\n'}, {'members': '// é\n'},
])
def test_original_closed_source_and_binding_proof(context):
    assert _fold('StandardCharsets.UTF_8.name()', **context) is folder.REFUSE


@pytest.mark.parametrize('allow', [False, True])
def test_content_is_not_reference_identity(allow):
    expression = 'StandardCharsets.UTF_8.name()'
    assert _fold(expression + ' == "UTF-8"', allow=allow) is folder.REFUSE
    assert _fold(expression + ' != "UTF-8"', allow=allow) is folder.REFUSE


def test_raw_callbacks_caps_and_old_operations():
    index, rhs = _index('StandardCharsets.UTF_8.name()')
    assert folder.fold_expr(rhs, lambda _name, _depth: 'UTF-8') is folder.REFUSE
    assert _fold('StandardCharsets.UTF_8.name()', members=' ' * 65537) is folder.REFUSE
    assert _fold('"old".toString()') == 'old'
    assert _fold('Integer.SIZE', imports='import java.lang.Integer;') == 32
    assert _fold('Math.abs(-7)', imports='import java.lang.Math;') == 7


def test_owned_custom_standard_charsets_method_keeps_original_summary(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'StandardCharsets.java').write_text('package project; public class StandardCharsets { public static String name() { return "custom"; } }\n')
    app = tmp_path / 'app'
    app.mkdir()
    caller = app / 'C.java'
    imports = 'package app;\nimport project.StandardCharsets;'
    expression = 'StandardCharsets.name()'
    source = imports + '\nclass C {  void m(String unknown) throws Exception {\nObject result = ' + expression + ';\n} }\n'
    caller.write_text(source)
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) == 'custom'
