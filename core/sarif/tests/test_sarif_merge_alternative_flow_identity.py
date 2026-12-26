"""Merge retains ordinary inline alternatives under latest occurrence metadata."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.sarif import parser

_PINS = ('ANALYSIS_MERGE_FLOW_EXPECTED_ROOT', 'ANALYSIS_MERGE_FLOW_PARSER_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / 'core/sarif/parser.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty merge-flow diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _flow(source):
    return {'threadFlows': [{'locations': [
        {'location': {'physicalLocation': {'artifactLocation': {'uri': file},
                                           'region': {'startLine': line}},
                      'message': {'text': 'self-authored path'}}}
        for file, line in ((source, 1), ('sink.py', 9))]}]}


def _result(source, message='first'):
    result = {'ruleId': 'public-flow', 'message': {'text': message}, 'level': 'warning',
              'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'sink.py'},
                                                  'region': {'startLine': 9}}}],
              'fingerprints': {'matchBasedId/v1': 'same-native-id'}}
    if source is not None:
        result['codeFlows'] = [_flow(source)]
    return result


def _merge(tmp_path, results, *, tool='PublicInlineFlow', metadata=None):
    paths = []
    for i, result in enumerate(results):
        run = {'tool': {'driver': {'name': tool}}, 'results': [result]}
        if metadata is not None:
            run.update(copy.deepcopy(metadata[i]))
        p = tmp_path / f'public-{i}.sarif'
        p.write_text(json.dumps({'version': '2.1.0', 'runs': [run]}))
        paths.append(str(p))
    merged = parser.merge_sarif(paths)
    return merged, parser.deduplicate_findings(parser.parse_sarif_document(merged))


def _paths(finding):
    primary = finding['dataflow_path']
    return [primary, *primary.get('alternative_paths', [])]


@pytest.mark.parametrize('reverse', [False, True])
def test_original_merge_parse_retains_distinct_inline_paths_with_latest_primary(tmp_path, reverse):
    results = [_result('first.py', 'old'), _result('second.py', 'latest')]
    if reverse:
        results.reverse()
    frozen = copy.deepcopy(results)
    merged, findings = _merge(tmp_path, results)
    assert len(merged['runs']) == 1 and len(merged['runs'][0]['results']) == 1
    assert len(findings) == 1 and findings[0]['finding_id'] == 'same-native-id'
    assert findings[0]['message'] == results[-1]['message']['text']
    paths = _paths(findings[0])
    assert len(paths) == 2
    assert {path['source']['file'] for path in paths} == {'first.py', 'second.py'}
    assert paths[0]['source']['file'] == results[-1]['codeFlows'][0]['threadFlows'][0]['locations'][0]['location']['physicalLocation']['artifactLocation']['uri']
    assert all(path['sink']['file'] == 'sink.py' and path['sink']['line'] == 9 for path in paths)
    assert results == frozen


def test_exact_flow_duplicates_compact_with_latest_message_and_metadata(tmp_path):
    first = _result('same.py', 'first')
    latest = copy.deepcopy(first)
    latest.update(message={'text': 'latest'}, level='error', properties={'display': 'latest'})
    merged, findings = _merge(tmp_path, [first, latest])
    assert merged['runs'][0]['results'] == [latest]
    assert len(findings) == 1 and findings[0]['message'] == 'latest' and findings[0]['level'] == 'error'
    assert len(_paths(findings[0])) == 1


def test_single_representative_uses_latest_metadata_for_distinct_payloads(tmp_path):
    first = _result('first.py', 'old')
    first['properties'] = {'display': 'old'}
    latest = _result('second.py', 'latest')
    latest.update(level='error', properties={'display': 'latest'}, suppressions=[])
    merged, findings = _merge(tmp_path, [first, latest])
    rows = merged['runs'][0]['results']
    assert len(rows) == 1
    for row in rows:
        assert {k: v for k, v in row.items() if k != 'codeFlows'} == {k: v for k, v in latest.items() if k != 'codeFlows'}
    assert len(findings) == 1 and findings[0]['message'] == 'latest'
    assert findings[0]['level'] == 'error' and len(_paths(findings[0])) == 2


@pytest.mark.parametrize('kind', ['pass', 'notApplicable', 'review'])
def test_differently_classified_latest_occurrence_does_not_inherit_older_flow(tmp_path, kind):
    latest = _result('latest.py', 'latest')
    latest['kind'] = kind
    merged, findings = _merge(tmp_path, [_result('older.py'), latest])
    assert merged['runs'][0]['results'] == [latest]
    if kind in ('pass', 'notApplicable'):
        assert findings == []
    else:
        assert len(_paths(findings[0])) == 1
        assert _paths(findings[0])[0]['source']['file'] == 'latest.py'


def test_latest_no_flow_clears_older_flow_and_does_not_donate_afterward(tmp_path):
    no_flow = _result(None, 'no path')
    merged, findings = _merge(tmp_path, [_result('older.py'), no_flow])
    assert merged['runs'][0]['results'] == [no_flow]
    assert len(findings) == 1 and findings[0]['has_dataflow'] is False
    merged, findings = _merge(tmp_path, [_result('older.py'), no_flow, _result('new.py')])
    assert len(merged['runs'][0]['results']) == 1
    assert [path['source']['file'] for path in _paths(findings[0])] == ['new.py']


@pytest.mark.parametrize('flows', [None, {}, 'malformed', []])
def test_noncollection_or_empty_latest_flow_keeps_old_latest_only_contract(tmp_path, flows):
    latest = _result(None, 'latest')
    latest['codeFlows'] = flows
    merged, findings = _merge(tmp_path, [_result('old.py'), latest])
    assert merged['runs'][0]['results'] == [latest]
    assert findings[0]['has_dataflow'] is False


def test_malformed_inner_path_cannot_bridge_source_and_sink(tmp_path):
    broken = _result('broken-source.py', 'latest')
    locations = broken['codeFlows'][0]['threadFlows'][0]['locations']
    locations.insert(1, None)
    _, findings = _merge(tmp_path, [_result('valid-source.py'), broken])
    paths = _paths(findings[0])
    assert len(paths) == 1
    assert paths[0]['source']['file'] == 'valid-source.py'
    assert paths[0]['sink']['file'] == 'sink.py'
    assert findings[0]['message'] == 'latest'


@pytest.mark.parametrize('reverse', [False, True])
def test_compiler_tag_is_a_barrier_not_an_ordinary_path_donor(tmp_path, reverse):
    taint = _result('taint.py', 'taint')
    control = _result('control.py', 'control')
    control['properties'] = {'code_flow_kind': parser.PATH_KIND}
    inputs = [taint, control] if not reverse else [control, taint]
    merged, findings = _merge(tmp_path, inputs)
    assert merged['runs'][0]['results'] == [inputs[-1]]
    finding = findings[0]
    if not reverse:
        assert finding['has_dataflow'] is False and finding['dataflow_path'] is None
        assert finding['compiler_evidence']['code_flows']
        assert 'taint.py' not in json.dumps(finding['compiler_evidence'])
    else:
        assert [p['source']['file'] for p in _paths(finding)] == ['taint.py']
        assert 'compiler_evidence' not in finding


def test_compiler_driver_preserves_latest_control_evidence_only(tmp_path):
    latest = _result('latest-control.py', 'latest')
    merged, findings = _merge(tmp_path, [_result('old-control.py'), latest], tool='compiler')
    assert merged['runs'][0]['results'] == [latest]
    assert findings[0]['has_dataflow'] is False
    evidence = findings[0]['compiler_evidence']
    assert 'latest-control.py' in json.dumps(evidence) and 'old-control.py' not in json.dumps(evidence)


def test_explicit_unknown_flow_kind_keeps_latest_only_legacy_behavior(tmp_path):
    latest = _result('latest.py', 'latest')
    latest['properties'] = {'code_flow_kind': 'private-extension'}
    merged, findings = _merge(tmp_path, [_result('old.py'), latest])
    assert merged['runs'][0]['results'] == [latest]
    assert [p['source']['file'] for p in _paths(findings[0])] == ['latest.py']


def test_run_owned_uri_and_cache_tables_stay_separate(tmp_path):
    results = [_result('ignored.py'), _result('ignored.py')]
    metadata = []
    for result, name in zip(results, ('first.py', 'second.py')):
        result['codeFlows'][0]['threadFlows'][0]['locations'][0] = {'index': 0}
        metadata.append({'threadFlowLocations': [_flow(name)['threadFlows'][0]['locations'][0]]})
    merged, findings = _merge(tmp_path, results, metadata=metadata)
    assert len(merged['runs']) == 2
    assert len(findings) == 1
    assert {p['source']['file'] for p in _paths(findings[0])} == {'first.py', 'second.py'}


def test_ordinary_no_flow_duplicate_shape_unchanged(tmp_path):
    latest = _result(None, 'latest')
    merged, findings = _merge(tmp_path, [_result(None), latest])
    assert merged['runs'][0]['results'] == [latest]
    assert len(findings) == 1 and findings[0]['message'] == 'latest'


def test_diagnostic_pins_optional(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('which', [0, 1])
def test_partial_diagnostic_pins_refuse(monkeypatch, which):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv(_PINS[which], 'partial')
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()


def test_indexed_artifact_uri_context_is_not_rebound_between_runs(tmp_path):
    results = [_result('ignored.py'), _result('ignored.py')]
    metadata = []
    for result, name in zip(results, ('first.py', 'second.py')):
        result['locations'][0]['physicalLocation']['artifactLocation'] = {'index': 0}
        result['codeFlows'][0]['threadFlows'][0]['locations'][0]['location']['physicalLocation']['artifactLocation'] = {'index': 1}
        metadata.append({'artifacts': [{'location': {'uri': 'sink.py'}}, {'location': {'uri': name}}]})
    merged, findings = _merge(tmp_path, results, metadata=metadata)
    assert len(merged['runs']) == 2 and len(findings) == 1
    assert {p['source']['file'] for p in _paths(findings[0])} == {'first.py', 'second.py'}


def test_indexed_rule_context_keeps_each_owned_path_and_level(tmp_path):
    results = [_result('first.py'), _result('second.py')]
    metadata = []
    for result, level in zip(results, ('note', 'error')):
        result['ruleIndex'] = 0
        del result['level']
        metadata.append({'tool': {'driver': {'name': 'PublicInlineFlow', 'rules': [
            {'id': 'public-flow', 'defaultConfiguration': {'level': level}}]}}})
    merged, findings = _merge(tmp_path, results, metadata=metadata)
    assert len(merged['runs']) == len(findings) == 2
    assert {(f['level'], _paths(f)[0]['source']['file']) for f in findings} == {('note', 'first.py'), ('error', 'second.py')}
    assert all(len(_paths(f)) == 1 for f in findings)


def test_known_column_unit_context_does_not_cross_flow_payloads(tmp_path):
    results = [_result('first.py'), _result('second.py')]
    for result in results:
        result['locations'][0]['physicalLocation']['region']['startColumn'] = 4
        for wrapper in result['codeFlows'][0]['threadFlows'][0]['locations']:
            wrapper['location']['physicalLocation']['region']['startColumn'] = 4
    merged, findings = _merge(tmp_path, results, metadata=[{}, {'columnKind': 'unicodeCodePoints'}])
    assert len(merged['runs']) == len(findings) == 2
    assert {(f.get('columnKind', 'utf16CodeUnits'), _paths(f)[0]['source']['file']) for f in findings} == {('utf16CodeUnits', 'first.py'), ('unicodeCodePoints', 'second.py')}
    assert all(len(_paths(f)) == 1 for f in findings)


@pytest.mark.parametrize('properties', ['malformed', {'code_flow_kind': None}])
def test_unproved_interpretation_properties_do_not_inherit_older_flow(tmp_path, properties):
    latest = _result('latest.py', 'latest')
    latest['properties'] = properties
    merged, findings = _merge(tmp_path, [_result('old.py'), latest])
    assert merged['runs'][0]['results'] == [latest]
    assert [p['source']['file'] for p in _paths(findings[0])] == ['latest.py']


def test_latest_large_metadata_is_serialised_once_for_many_small_paths(tmp_path):
    marker = 'LATEST-PUBLIC-METADATA-' + 'x' * 4096
    inputs = [_result(f'input-{i}.py', f'old-{i}') for i in range(10)]
    inputs.append(_result('latest.py', marker))
    merged, findings = _merge(tmp_path, inputs)
    assert len(merged['runs'][0]['results']) == 1
    assert json.dumps(merged).count(marker) == 1
    assert findings[0]['message'] == marker
    paths = _paths(findings[0])
    assert len(paths) == 11 and paths[0]['source']['file'] == 'latest.py'
    assert {p['source']['file'] for p in paths} == {*(f'input-{i}.py' for i in range(10)), 'latest.py'}


def test_overlapping_collections_keep_each_complete_codeflow_once(tmp_path):
    first = _result('first.py', 'old')
    first['codeFlows'].append(_flow('shared.py'))
    latest = _result('shared.py', 'latest')
    latest['codeFlows'].append(_flow('latest.py'))
    merged, findings = _merge(tmp_path, [first, latest])
    rows = merged['runs'][0]['results']
    assert len(rows) == 1 and len(rows[0]['codeFlows']) == 3
    paths = _paths(findings[0])
    assert len(paths) == 3
    assert [p['source']['file'] for p in paths] == ['shared.py', 'latest.py', 'first.py']
    assert findings[0]['message'] == 'latest'
