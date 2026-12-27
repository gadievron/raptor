"""Null package-entry fields do not provide a positive library-mode hint."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from core.inventory import library_detection as detection
from core.inventory.builder import build_inventory


@pytest.fixture(autouse=True)
def _original_origin(monkeypatch):
    root = Path(__file__).resolve().parents[3]
    actual = Path(detection.__file__).resolve()
    assert actual == root / 'core/inventory/library_detection.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_LIBRARY_ROOT', 'ANALYSIS_LIBRARY_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial library diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]
    # Isolate automatic policy from an operator override, never weaken an
    # origin guard or manufacture a parser/provider result.
    monkeypatch.delenv('RAPTOR_TARGET_KIND', raising=False)


def _project(tmp_path, data):
    target = tmp_path / 'target'
    target.mkdir()
    (target / 'package.json').write_text(json.dumps(data), encoding='utf-8')
    return target


@pytest.mark.parametrize('entry', ['main', 'module', 'exports', 'types', 'typings'])
@pytest.mark.parametrize('with_bin', [False, True])
def test_null_entry_has_no_positive_library_signal(tmp_path, entry, with_bin):
    data = {entry: None}
    if with_bin:
        data['bin'] = {'tool': 'cli.js'}
    target = _project(tmp_path, data)
    expected = 'application' if with_bin else 'unknown'
    kind, reason = detection.detect_target_kind(str(target))
    assert kind == expected, (kind, reason)
    assert 'library entry' not in reason
    enabled, wrapper_reason = detection.detect_library_target(str(target))
    assert enabled is False and wrapper_reason == reason
    mode = detection.resolve_library_mode('auto', str(target))
    assert mode == {'enabled': False, 'source': 'auto', 'reason': reason, 'kind': expected}


@pytest.mark.parametrize('entry,value', [
    ('main', 'index.js'), ('module', 'index.mjs'), ('exports', './index.js'),
    ('exports', {'.': './index.js'}), ('types', 'index.d.ts'), ('typings', 'index.d.ts'),
])
@pytest.mark.parametrize('with_bin', [False, True])
def test_nonnull_entry_hints_keep_legacy_classification(tmp_path, entry, value, with_bin):
    data = {entry: value}
    if with_bin:
        data['bin'] = 'cli.js'
    target = _project(tmp_path, data)
    expected = 'hybrid' if with_bin else 'library'
    assert detection.detect_target_kind(str(target))[0] == expected
    assert detection.resolve_library_mode('auto', str(target))['enabled'] is True


def test_null_export_does_not_override_other_positive_hint_or_operator(tmp_path):
    target = _project(tmp_path, {'exports': None, 'main': 'index.js', 'bin': 'cli.js'})
    assert detection.detect_target_kind(str(target))[0] == 'hybrid'
    assert detection.resolve_library_mode(False, str(target))['enabled'] is False
    assert detection.resolve_library_mode(True, str(target))['enabled'] is True


def test_original_builder_records_application_without_null_export_promotion(tmp_path):
    target = _project(tmp_path, {'exports': None, 'bin': 'cli.js'})
    (target / 'app.py').write_text('def public_api():\n    return 1\n', encoding='utf-8')
    inventory = build_inventory(str(target), str(tmp_path / 'inventory'))
    assert inventory['target_kind'] == 'application'
    assert inventory['target_kind_source'] == 'auto'
    assert inventory['treat_exports_as_entries'] is False
    app, = [file for file in inventory['files'] if file['path'] == 'app.py']
    assert any(item['name'] == 'public_api' for item in app['items'])


def test_original_builder_retains_other_positive_entry_hint(tmp_path):
    target = _project(tmp_path, {'exports': None, 'main': 'index.js', 'bin': 'cli.js'})
    (target / 'app.py').write_text('def public_api():\n    return 1\n', encoding='utf-8')
    inventory = build_inventory(str(target), str(tmp_path / 'inventory'))
    assert inventory['target_kind'] == 'hybrid'
    assert inventory['target_kind_source'] == 'auto'
    assert inventory['treat_exports_as_entries'] is True
