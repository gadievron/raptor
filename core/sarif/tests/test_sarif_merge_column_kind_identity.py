"""A recognised column frame survives the original SARIF merge boundary."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.sarif import parser

_PINS = ('ANALYSIS_MERGE_COLUMNS_EXPECTED_ROOT', 'ANALYSIS_MERGE_COLUMNS_PARSER_SHA256')
_MISSING = object()


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / 'core/sarif/parser.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty merge-column diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _run(frame=_MISSING, *, native=False, columns=True, flow_columns=False):
    region = {'startLine': 1, 'endLine': 1}
    if columns:
        region.update(startColumn=4, endColumn=5)
    result = {'ruleId': 'public-frame', 'level': 'warning',
              'message': {'text': 'self-authored coordinate identity'},
              'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'sample.py'},
                                                  'region': region}}]}
    if native:
        result['fingerprints'] = {'matchBasedId/v1': 'same-native-id'}
    if flow_columns:
        result['codeFlows'] = [{'threadFlows': [{'locations': [
            {'location': {'physicalLocation': {'artifactLocation': {'uri': file},
                                               'region': {'startLine': 1, 'startColumn': 4}}}}
            for file in ('input.py', 'sample.py')]}]}]
    run = {'tool': {'driver': {'name': 'PublicMergeFrames'}}, 'results': [result]}
    if frame is not _MISSING:
        run['columnKind'] = frame
    return run


def _merge(tmp_path, runs):
    files = []
    for i, run in enumerate(runs):
        p = tmp_path / f'public-{i}.sarif'
        p.write_text(json.dumps({'version': '2.1.0', 'runs': [run]}))
        files.append(str(p))
    return parser.merge_sarif(files)


@pytest.mark.parametrize('reverse', [False, True])
@pytest.mark.parametrize('native', [False, True])
def test_merge_keeps_known_incompatible_primary_frames(tmp_path, reverse, native):
    # Column4 in a😀bc denotes b in UTF16 units and c in codepoints.
    # The test asserts reported-frame identity, not byte conversion.
    runs = [_run(native=native), _run('unicodeCodePoints', native=native)]
    if reverse:
        runs.reverse()
    frozen = copy.deepcopy(runs)
    merged = _merge(tmp_path, runs)
    parsed = parser.parse_sarif_document(merged)
    retained = parser.deduplicate_findings(parsed)
    assert len(merged['runs']) == 2
    assert len(parsed) == len(retained) == 2
    assert {f.get('columnKind', 'utf16CodeUnits') for f in retained} == {'utf16CodeUnits', 'unicodeCodePoints'}
    assert len({f['finding_id'] for f in retained}) == 2
    assert all(f['file'] == 'sample.py' and f['startLine'] == f['endLine'] == 1
               and f['startColumn'] == 4 and f['endColumn'] == 5 for f in retained)
    before = parser.deduplicate_findings(parser.parse_sarif_document({'runs': runs}))
    key = lambda rows: {f.get('columnKind', 'utf16CodeUnits'): f['finding_id'] for f in rows}
    assert key(retained) == key(before)
    assert runs == frozen


def test_single_codepoint_run_does_not_lose_frame_at_merge(tmp_path):
    merged = _merge(tmp_path, [_run('unicodeCodePoints')])
    assert merged['runs'][0]['columnKind'] == 'unicodeCodePoints'
    finding = parser.parse_sarif_document(merged)[0]
    assert finding['columnKind'] == 'unicodeCodePoints'


def test_same_codepoint_context_still_compacts_repeated_results(tmp_path):
    run = _run('unicodeCodePoints')
    merged = _merge(tmp_path, [run, copy.deepcopy(run)])
    assert len(merged['runs']) == len(merged['runs'][0]['results']) == 1
    assert merged['runs'][0]['columnKind'] == 'unicodeCodePoints'
    assert len(parser.deduplicate_findings(parser.parse_sarif_document(merged))) == 1


def test_flow_only_frame_survives_without_multiplying_primary_finding(tmp_path):
    runs = [_run(columns=False, flow_columns=True),
            _run('unicodeCodePoints', columns=False, flow_columns=True)]
    parsed = parser.parse_sarif_document(_merge(tmp_path, runs))
    assert len(parsed) == 2 and all('columnKind' not in f for f in parsed)
    retained = parser.deduplicate_findings(parsed)
    assert len(retained) == 1
    primary = retained[0]['dataflow_path']
    paths = [primary, *primary['alternative_paths']]
    assert len(paths) == 2
    assert {p.get('columnKind', 'utf16CodeUnits') for p in paths} == {'utf16CodeUnits', 'unicodeCodePoints'}
    assert all(p['source']['file'] == 'input.py' and p['sink']['file'] == 'sample.py'
               and p['source']['column'] == p['sink']['column'] == 4 for p in paths)


def test_codepoint_without_any_columns_does_not_multiply_finding(tmp_path):
    merged = _merge(tmp_path, [_run(columns=False), _run('unicodeCodePoints', columns=False)])
    assert len(merged['runs']) == 2
    assert len(parser.deduplicate_findings(parser.parse_sarif_document(merged))) == 1


@pytest.mark.parametrize('frame', ['utf16CodeUnits', None, False, 0, 'utf8CodeUnits'])
def test_other_frame_legacy_merge_shapes_unchanged(tmp_path, frame):
    ordinary = _merge(tmp_path, [_run()])
    supplied = _merge(tmp_path, [_run(frame)])
    assert supplied == ordinary
    assert all('columnKind' not in f for f in parser.parse_sarif_document(supplied))


def test_property_named_column_kind_does_not_supply_run_frame(tmp_path):
    run = _run()
    run['properties'] = {'columnKind': 'unicodeCodePoints'}
    assert _merge(tmp_path, [run]) == _merge(tmp_path, [_run()])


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


def test_existing_indexed_uri_run_keeps_frame_and_uri_owner(tmp_path):
    runs = [_run(), _run('unicodeCodePoints')]
    for run in runs:
        run['artifacts'] = [{'location': {'uri': 'sample.py'}}]
        run['results'][0]['locations'][0]['physicalLocation']['artifactLocation'] = {'index': 0}
    merged = _merge(tmp_path, runs)
    rows = parser.deduplicate_findings(parser.parse_sarif_document(merged))
    assert len(merged['runs']) == len(rows) == 2
    assert {row['file'] for row in rows} == {'sample.py'}
    assert {row.get('columnKind', 'utf16CodeUnits') for row in rows} == {'utf16CodeUnits', 'unicodeCodePoints'}


def test_existing_legacy_rule_table_union_stays_intact(tmp_path):
    runs = [_run(), _run()]
    for run, rule_id, level in zip(runs, ('public-first', 'public-second'), ('note', 'error')):
        run['tool']['driver']['rules'] = [{'id': rule_id, 'defaultConfiguration': {'level': level}}]
        run['results'][0]['ruleId'] = rule_id
        del run['results'][0]['level']
    merged = _merge(tmp_path, runs)
    assert len(merged['runs']) == 1
    assert {rule['id'] for rule in merged['runs'][0]['tool']['driver']['rules']} == {'public-first', 'public-second'}
    rows = parser.parse_sarif_document(merged)
    assert {row['rule_id']: row['level'] for row in rows} == {'public-first': 'note', 'public-second': 'error'}
