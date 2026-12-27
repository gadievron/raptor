"""Persisted source facts refresh once across old namespaces and then reuse."""
import copy
import hashlib

import pytest
from core.inventory import builder, read_checklist, save_checklist
from core.analysis import reachability as reach
from core.testing.reachability_state import isolated_reachability_caches

pytest.importorskip("tree_sitter_javascript")

# Representative persisted keys cover an older published model and an
# unrelated model; each must trigger the same refresh.
_PRIOR_NAMESPACES = (
    pytest.param("source-reconciled-v1", id="published-source-schema"),
    pytest.param("foreign-extractor-model", id="foreign-producer-model"),
)


def _build(target, output, allow_unreachable):
    return builder.build_inventory(str(target), str(output), extensions={'.js'}, skip_generated=False, parallel=False, allow_unreachable=allow_unreachable, treat_exports_as_entries=False)


@pytest.mark.parametrize('legacy_generation', [pytest.param(None, id='missing-producer-stamp'), pytest.param('source-identities-1', id='older-source-fact-schema')])
@pytest.mark.parametrize('allow_unreachable', [False, True], ids=['reachable-only', 'include-unreachable'])
def test_legacy_metadata_refresh_preserves_facts_and_reuses(tmp_path, monkeypatch, allow_unreachable, legacy_generation):
    target = tmp_path / 'target'
    target.mkdir()
    path = target / 'sample.js'
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    output = tmp_path / 'inventory'
    actual_extract = builder.extract_items
    parsed = []

    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', counted_extract)
    first = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    stamp = '|extractor=' + builder._EXTRACTOR_GENERATION
    assert first['parse_fingerprint'].endswith(stamp)
    first_file = next((file for file in first['files'] if file['path'] == 'sample.js'))
    assert first_file['sha256'] == hashlib.sha256(source.encode()).hexdigest()
    assert first_file['call_graph']['calls'][0]['receiver_unbound'] is True
    original_stat = path.stat()
    legacy = copy.deepcopy(first)
    legacy['parse_fingerprint'] = first['parse_fingerprint'][:-len(stamp)]
    if allow_unreachable:
        assert legacy['parse_fingerprint'].endswith('|unreachable')
    else:
        assert '|unreachable' not in legacy['parse_fingerprint']
    if legacy_generation is not None:
        legacy['parse_fingerprint'] += '|extractor=' + legacy_generation
    legacy_file = next((file for file in legacy['files'] if file['path'] == 'sample.js'))
    legacy_file['call_graph']['calls'][0].pop('receiver_unbound')
    caller_item = next((item for item in legacy_file['items'] if item.get('kind') == 'function' and item['name'] == 'caller'))
    caller_item['checked_by'] = ['legacy-unattested-observation']
    save_checklist(output, legacy)
    assert read_checklist(output)['parse_fingerprint'] == legacy['parse_fingerprint']
    parsed.clear()
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size
    assert refreshed['parse_fingerprint'] == first['parse_fingerprint']
    refreshed_file = next((file for file in refreshed['files'] if file['path'] == 'sample.js'))
    assert refreshed_file['sha256'] == first_file['sha256']
    assert refreshed_file['call_graph']['calls'][0]['receiver_unbound'] is True
    refreshed_caller = next((item for item in refreshed_file['items'] if item.get('kind') == 'function' and item['name'] == 'caller'))
    assert refreshed_caller['checked_by'] == ['legacy-unattested-observation']
    with isolated_reachability_caches():
        result = reach.function_called(refreshed, 'dep.run')
        assert result.verdict is reach.Verdict.UNCERTAIN and result.evidence == ()
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused['parse_fingerprint'] == refreshed['parse_fingerprint']
    reused_file = next((file for file in reused['files'] if file['path'] == 'sample.js'))
    assert reused_file['call_graph'] == refreshed_file['call_graph']
    assert reused_file['sha256'] == refreshed_file['sha256']
    assert path.read_text() == source


@pytest.mark.parametrize('prior_namespace', _PRIOR_NAMESPACES)
@pytest.mark.parametrize('allow_unreachable', [False, True], ids=['reachable-only', 'include-unreachable'])
def test_persisted_namespace_reparses_once_then_reuses(tmp_path, monkeypatch, allow_unreachable, prior_namespace):
    assert prior_namespace != builder._EXTRACTOR_GENERATION
    target = tmp_path / 'target'
    target.mkdir()
    path = target / 'sample.js'
    source = "import {run} from 'dep';\nfunction caller(run) { run(); }\n"
    path.write_text(source)
    original_bytes = path.read_bytes()
    original_stat = path.stat()
    output = tmp_path / 'inventory'
    with monkeypatch.context() as prior:
        prior.setattr(builder, '_EXTRACTOR_GENERATION', prior_namespace)
        previous = _build(target, output, allow_unreachable)
        assert previous['parse_fingerprint'].endswith('|extractor=' + prior_namespace)
        assert read_checklist(output)['parse_fingerprint'] == previous['parse_fingerprint']
    actual_extract = builder.extract_items
    parsed = []

    def counted_extract(*args, **kwargs):
        parsed.append(args[0])
        return actual_extract(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', counted_extract)
    refreshed = _build(target, output, allow_unreachable)
    assert parsed == [str(path)]
    assert refreshed['parse_fingerprint'].endswith('|extractor=' + builder._EXTRACTOR_GENERATION)
    assert refreshed['parse_fingerprint'] != previous['parse_fingerprint']
    before_file, = previous['files']
    after_file, = refreshed['files']
    assert after_file['sha256'] == before_file['sha256']
    assert after_file['call_graph'] == before_file['call_graph']
    parsed.clear()
    reused = _build(target, output, allow_unreachable)
    assert parsed == []
    assert reused['parse_fingerprint'] == refreshed['parse_fingerprint']
    assert reused['files'][0]['call_graph'] == after_file['call_graph']
    assert path.read_bytes() == original_bytes
    assert path.stat().st_mtime_ns == original_stat.st_mtime_ns
    assert path.stat().st_size == original_stat.st_size
