"""Config constants require this receiver's owned creation, not another p binding."""
import hashlib
import os
from pathlib import Path

import pytest
from core.analysis import config_resolve_java as config
from core.analysis import const_fold_java as folder

_PINS = ("ANALYSIS_PROPERTIES_OWNER_EXPECTED_ROOT", "ANALYSIS_PROPERTIES_OWNER_CONFIG_SHA256", "ANALYSIS_PROPERTIES_OWNER_FOLDER_SHA256")

def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(config.__file__).resolve()
    actual_folder = Path(folder.__file__).resolve()
    assert actual == root / "core/analysis/config_resolve_java.py"
    assert actual_folder == root / "core/analysis/const_fold_java.py"
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty properties ownership diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
        assert hashlib.sha256(actual_folder.read_bytes()).hexdigest() == pins[2]

@pytest.fixture(autouse=True)
def _real_original_origin_and_grammar():
    _origin()
    assert config._parser() is not None, 'authentic Java grammar required; unavailable not a pass'

_LOAD = 'p.load(C.class.getResourceAsStream("/values.properties"));'
_GET = 'String result = p.getProperty("key");'
_FIELD = ('Properties p = new Properties() { '
          'public String getProperty(String key) { return "actual"; } };')


def _source(body, *, field='', params=''):
    return ('import java.util.Properties;\nclass C { ' + field + '\n'
            'void m(' + params + ') throws Exception {\n' + body + '\n} }')


def _resolver(tmp_path, source, *, additional_files=0):
    source_path = tmp_path / 'C.java'
    source_path.write_text(source, encoding='utf-8')
    data = b'key=wrong\n'
    (tmp_path / 'values.properties').write_bytes(data)
    for i in range(additional_files):
        directory = tmp_path / ('candidate-' + str(i))
        directory.mkdir()
        (directory / 'values.properties').write_bytes(data)
    resolver = config.make_config_resolver(source, str(source_path), str(tmp_path))
    assert resolver is not None and not resolver._tree.root_node.has_error
    row = source[:source.index('String result')].count('\n') + 1
    nodes = config._getproperty_nodes_on_row(resolver._tree, row - 1)
    assert len(nodes) == 1
    return resolver, nodes[0], row


@pytest.mark.parametrize('foreign_declaration', [
    'Runnable ignored = () -> { Properties p = new Properties(); };',
    'class Local { Properties p = new Properties(); }',
    'class Local { void deferred() { Properties p = new Properties(); } }',
    'Object ignored = new Object() { Properties p = new Properties(); };',
    '{ Properties p = new Properties(); }',
])
def test_other_binding_cannot_launder_field_override_as_file_value(tmp_path, foreign_declaration):
    source = _source(foreign_declaration + '\n' + _LOAD + '\n' + _GET, field=_FIELD)
    resolver, node, row = _resolver(tmp_path, source)
    result = config.resolve_line(resolver, row)
    assert not result.resolved and result.value is None
    assert result.refusal == 'receiver_not_local'
    assert resolver.fold_hook(node, 0) is folder.REFUSE
    assert (tmp_path / 'values.properties').read_bytes() == b'key=wrong\n'


@pytest.mark.parametrize('body', [
    _LOAD + '\n' + _GET + '\nProperties p = new Properties();',
    _LOAD + '\nProperties p = new Properties();\n' + _GET,
])
def test_future_local_creation_cannot_bind_earlier_field_load(tmp_path, body):
    resolver, _, row = _resolver(tmp_path, _source(body, field=_FIELD))
    result = config.resolve_line(resolver, row)
    assert not result.resolved and result.refusal == 'receiver_not_local'


@pytest.mark.parametrize('wrapper', [
    'Properties p = new Properties();\n%s',
    'try { Properties p = new Properties();\n%s\n} catch (Exception e) {}',
    'for (Properties p = new Properties();;) {\n%s\nbreak; }',
    'java.util.concurrent.Callable<String> deferred = () -> { Properties p = new Properties();\n%s\nreturn result; };',
])
def test_genuine_local_and_deferred_owned_receiver_still_resolve(tmp_path, wrapper):
    source = _source(wrapper % (_LOAD + '\n' + _GET))
    resolver, node, row = _resolver(tmp_path, source)
    result = config.resolve_line(resolver, row)
    assert result.resolved and result.value == 'wrong' and result.key == 'key'
    assert resolver.fold_hook(node, 0) == 'wrong'
    assert Path(result.config_file).resolve() == (tmp_path / 'values.properties').resolve()


def test_actual_capture_of_owned_local_receiver_remains_known(tmp_path):
    source = _source('Properties p = new Properties();\n' + _LOAD + '\n'
                     'java.util.concurrent.Callable<String> deferred = () -> {\n' + _GET + '\nreturn result; };')
    resolver, _, row = _resolver(tmp_path, source)
    result = config.resolve_line(resolver, row)
    assert result.resolved and result.value == 'wrong'


def test_unrelated_different_name_deferred_creation_does_not_poison_local_receiver(tmp_path):
    source = _source('Properties p = new Properties();\n'
                     'Runnable ignored = () -> { Properties q = new Properties(); };\n' + _LOAD + '\n' + _GET)
    resolver, _, row = _resolver(tmp_path, source)
    assert config.resolve_line(resolver, row).value == 'wrong'


@pytest.mark.parametrize('field, params, prefix', [
    (_FIELD, '', ''),
    ('', 'Properties p', ''),
    ('', '', 'Properties p = new Properties() { public String getProperty(String key) { return "actual"; } };\n'),
])
def test_field_parameter_or_anonymous_override_without_owned_proof_refuses(tmp_path, field, params, prefix):
    resolver, _, row = _resolver(tmp_path, _source(prefix + _LOAD + '\n' + _GET, field=field, params=params))
    assert not config.resolve_line(resolver, row).resolved


def test_same_name_sibling_creations_remain_ambiguous_not_guessed(tmp_path):
    source = _source('Properties p = new Properties();\nclass Local { Properties p = new Properties(); }\n' + _LOAD + '\n' + _GET)
    resolver, _, row = _resolver(tmp_path, source)
    result = config.resolve_line(resolver, row)
    assert not result.resolved and result.refusal == 'multiple_loads'


def test_same_line_creation_before_load_keeps_exact_byte_order(tmp_path):
    source = _source('Properties p = new Properties(); ' + _LOAD + '\n' + _GET)
    resolver, _, row = _resolver(tmp_path, source)
    assert config.resolve_line(resolver, row).value == 'wrong'


def test_default_form_keeps_detection_vs_constant_fold_contract(tmp_path):
    get = 'String result = p.getProperty("key", "fallback");'
    source = _source('Properties p = new Properties();\n' + _LOAD + '\n' + get)
    resolver, node, row = _resolver(tmp_path, source)
    result = config.resolve_line(resolver, row)
    assert result.resolved and result.value == 'wrong' and result.default == 'fallback'
    assert resolver.fold_hook(node, 0) is folder.REFUSE
    assert resolver.stats['default_present'] == 1


def test_existing_candidate_cap_stays_unknown(tmp_path):
    source = _source('Properties p = new Properties();\n' + _LOAD + '\n' + _GET)
    resolver, _, row = _resolver(tmp_path, source, additional_files=config._CANDIDATE_CAP)
    result = config.resolve_line(resolver, row)
    assert not result.resolved and result.refusal == 'candidate_cap'


def test_optional_diagnostics(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()

@pytest.mark.parametrize('which', [0, 1, 2])
def test_partial_diagnostics_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], 'partial')
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()
