"""Closed literal URI components, with no URI object or network operation."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_URI_COMPONENT_ROOT', 'ANALYSIS_URI_COMPONENT_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial URI component diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _index(expression, *, imports='import java.net.URI;', owner='class C', parameters='String unknown', members='', java=None, root=None):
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


def _expr(text, component='getPath'):
    return 'URI.create("' + text + '").' + component + '()'


@pytest.mark.parametrize('text,scheme,host,path', [
    ('https://example.com/a-b_c.~9', 'https', 'example.com', '/a-b_c.~9'),
    ('http://a/', 'http', 'a', '/'),
    ('http://a1.b-c.test/one/TWO', 'http', 'a1.b-c.test', '/one/TWO'),
    ('https://example.com/a/../b//', 'https', 'example.com', '/a/../b//'),
])
@pytest.mark.parametrize('allow', [False, True])
def test_original_index_projects_exact_literal_components(text, scheme, host, path, allow):
    for component, expected in [('getScheme', scheme), ('getHost', host), ('getPath', path)]:
        actual = _fold(_expr(text, component), allow=allow)
        assert type(actual) is str and actual == expected


def test_original_content_and_primitive_condition_consumers():
    expression = _expr('https://example.com/abc')
    assert _fold(expression + '.equals("/abc")') is True
    assert _fold(expression + '.substring(1)') == 'abc'
    assert _fold(expression + '.length()') == 4
    assert _fold(expression + '.equals("/abc") ? 7 : 9') == 7
    assert _fold(expression + ' == "/abc"') is folder.REFUSE
    assert _fold(expression + ' != ' + expression) is folder.REFUSE


@pytest.mark.parametrize('text', [
    'https://example.com', 'HTTPS://example.com/a', 'ftp://example.com/a',
    'https://example.com:443/a', 'https://user@example.com/a',
    'https://127.0.0.1/a', 'https://[::1]/a',
    'https://Example.com/a', 'https://a..com/a', 'https://-a.com/a',
    'https://a-.com/a', 'https://example.com./a',
    'https://example.com/a%20b', 'https://example.com/a?b', 'https://example.com/a#b',
    'https://example.com/a b', 'https://example.com/é',
    'https://example.com/a\\tb',
])
@pytest.mark.parametrize('component', ['getScheme', 'getHost', 'getPath'])
def test_outside_closed_uri_subset_is_unknown_not_invalidity_claim(text, component):
    assert _fold(_expr(text, component)) is folder.REFUSE


@pytest.mark.parametrize('expression', [
    'URI.create(unknown).getPath()', 'URI.create(null).getPath()',
    'URI.create("https://example.com/a" + "b").getPath()',
    'URI.create("https://example.com/a",unknown).getPath()',
    'URI.create("https://example.com/a").getPath(unknown)',
    'URI.create("https://example.com/a")',
    'java.net.URI.create("https://example.com/a").getPath()',
    'URI.create("https://example.com/a").normalize().getPath()',
])
@pytest.mark.parametrize('allow', [False, True])
def test_no_object_factory_alias_or_unsupported_chain_authority(expression, allow):
    assert _fold(expression, allow=allow) is folder.REFUSE


@pytest.mark.parametrize('context', [
    {'imports': ''}, {'imports': 'import project.URI;'},
    {'parameters': 'Object URI'}, {'owner': 'class C extends Object'},
    {'owner': 'class C<T>'},
    {'imports': 'import java.net.URI; import static project.Names.*;'},
    {'members': '// raw \\u0061\n'}, {'members': '// é\n'},
])
def test_authentic_standard_target_and_complete_source_proof_required(context):
    assert _fold(_expr('https://example.com/a'), **context) is folder.REFUSE


def test_fixed_payload_host_label_and_source_caps():
    prefix = 'https://example.com/'
    path = 'a' * (4096 - len(prefix))
    assert _fold(_expr(prefix + path)) == '/' + path
    assert _fold(_expr(prefix + path + 'a')) is folder.REFUSE
    assert _fold(_expr('https://' + 'a' * 63 + '.com/a', 'getHost')) == 'a' * 63 + '.com'
    assert _fold(_expr('https://' + 'a' * 64 + '.com/a')) is folder.REFUSE
    assert _fold(_expr('https://example.com/a'), members=' ' * 65537) is folder.REFUSE
    index, rhs = _index(_expr('https://example.com/a'))
    assert folder.fold_expr(rhs, lambda _name, _depth: '/a') is folder.REFUSE


def test_existing_uuid_regex_byte_and_string_consumers():
    assert _fold('UUID.fromString("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF").toString()', imports='import java.util.UUID;') == 'ffffffff-ffff-ffff-ffff-ffffffffffff'
    assert _fold('Pattern.quote("x")', imports='import java.util.regex.Pattern;') == '\\Qx\\E'
    assert _fold('new String(new byte[]{65,66},"US-ASCII")', imports='import java.lang.String;') == 'AB'
    assert _fold('"old".toString()') == 'old'


def test_custom_owned_uri_class_does_not_gain_platform_projection(tmp_path):
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'URI.java').write_text('package project; public class URI { public static URI create(String ignored) { return new URI(); } public String getPath() { return "custom"; } }\n')
    app = tmp_path / 'app'
    app.mkdir()
    caller = app / 'C.java'
    imports = 'package app;\nimport project.URI;'
    expression = _expr('https://example.com/a')
    source = imports + '\nclass C {  void m(String unknown) throws Exception {\nObject result = ' + expression + ';\n} }\n'
    caller.write_text(source)
    # Existing resolver does not prove a custom instance factory chain.
    # It must not borrow the platform projection or infer custom content.
    assert _fold(expression, imports=imports, java=str(caller), root=str(tmp_path)) is folder.REFUSE
