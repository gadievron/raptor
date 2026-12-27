"""A path-qualified resource cannot borrow an unrelated file's only value."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import config_resolve_java as config
from core.analysis import const_fold_java as folder


@pytest.fixture(autouse=True)
def _origin_and_native_parser():
    root = Path(__file__).resolve().parents[3]
    actual = Path(config.__file__).resolve()
    assert actual == root / 'core/analysis/config_resolve_java.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_CONFIG_PATH_ROOT', 'ANALYSIS_CONFIG_PATH_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial config path diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    assert config._parser() is not None, 'authentic retained Java grammar required'
    assert folder._parser() is not None, 'authentic constant index grammar required'


def _case(tmp_path, resource, files):
    source = ('import java.util.Properties;\nclass C {\nvoid m() throws Exception {\n'
              'Properties props = new Properties();\n'
              'props.load(C.class.getResourceAsStream("' + resource + '"));\n'
              'String result = props.getProperty("alg");\n} }\n')
    java = tmp_path / 'C.java'
    java.write_text(source, encoding='utf-8')
    raw_files = {}
    for relative, value in files.items():
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = value.encode('ascii')
        path.write_bytes(raw)
        raw_files[path] = raw
    index = folder.JavaConstIndex(source, (1, 8))
    assert index.ok
    rhs = index.rhs_at(6, 'result')
    assert rhs is not None and rhs.text == b'props.getProperty("alg")'
    assert rhs.start_point[0] == 5
    resolver = config.ConfigResolver(source, str(java), str(tmp_path))
    return source, index, rhs, resolver, raw_files


def _unchanged(raw_files):
    assert all(path.read_bytes() == raw for path, raw in raw_files.items())


@pytest.mark.parametrize('resource', ['/b/app.properties', 'b/app.properties'])
@pytest.mark.parametrize('missing', ['other=x\n', '', '# no alg key\n'])
def test_qualified_missing_candidate_refuses_unrelated_sole_holder(resource, missing, tmp_path):
    source, index, rhs, resolver, files = _case(tmp_path, resource,
        {'a/app.properties': 'alg=SHA-256\n', 'b/app.properties': missing})
    result = resolver.resolve_call(rhs)
    assert not result.resolved and result.refusal == 'file_ambiguous'
    assert resolver.fold_hook(rhs, 0) is folder.REFUSE
    assert folder.fold_expr_at(None, rhs, rhs, index,
        config_resolver=resolver.fold_hook) is folder.REFUSE
    _unchanged(files)


@pytest.mark.parametrize('value', ['SHA-256', ''])
def test_matching_qualified_holder_keeps_known_value_including_empty(value, tmp_path):
    source, index, rhs, resolver, files = _case(tmp_path, '/b/app.properties',
        {'a/app.properties': 'other=x\n', 'b/app.properties': 'alg=' + value + '\n'})
    result = resolver.resolve_call(rhs)
    assert result.resolved and result.value == value
    assert Path(result.config_file) == tmp_path / 'b/app.properties'
    assert folder.fold_expr_at(None, rhs, rhs, index, config_resolver=resolver.fold_hook) == value
    _unchanged(files)


def test_original_bare_unique_holder_contract_is_preserved(tmp_path):
    source, index, rhs, resolver, files = _case(tmp_path, 'app.properties',
        {'app.properties': 'alg=SHA-256\n', 'conf/app.properties': 'other=x\n'})
    result = resolver.resolve_call(rhs)
    assert result.resolved and result.value == 'SHA-256'
    assert folder.fold_expr_at(None, rhs, rhs, index, config_resolver=resolver.fold_hook) == 'SHA-256'
    _unchanged(files)


@pytest.mark.parametrize('resource', ['app.properties', '/b/app.properties'])
def test_sole_candidate_old_route_and_missing_value_contract_stay(resource, tmp_path):
    source, index, rhs, resolver, files = _case(tmp_path, resource,
        {'b/app.properties': 'alg=\n'})
    assert resolver.resolve_call(rhs).value == ''
    _unchanged(files)


@pytest.mark.parametrize('resource', ['/unknown/app.properties', '/b/../app.properties'])
def test_unmatched_or_unmodeled_qualified_hint_does_not_gain_path_authority(resource, tmp_path):
    source, index, rhs, resolver, files = _case(tmp_path, resource,
        {'a/app.properties': 'alg=SHA-256\n', 'b/app.properties': 'other=x\n'})
    # Explicit unchanged baseline limitation: no complete classpath binder or
    # dot-segment canonicalization is inferred from this negative-only check.
    result = resolver.resolve_call(rhs)
    assert result.resolved and result.value == 'SHA-256'
    _unchanged(files)


@pytest.mark.parametrize('uncertain, expected', [('alg=A\\\nB\n', 'grammar_unsupported'),
    ('alg=A\nalg=B\n', 'file_ambiguous')])
def test_unsupported_and_duplicate_candidate_refusals_are_not_relaxed(uncertain, expected, tmp_path):
    source, index, rhs, resolver, files = _case(tmp_path, '/b/app.properties',
        {'a/app.properties': 'alg=SHA-256\n', 'b/app.properties': uncertain})
    assert resolver.resolve_call(rhs).refusal == expected
    assert resolver.fold_hook(rhs, 0) is folder.REFUSE
    _unchanged(files)
