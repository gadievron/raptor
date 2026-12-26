"""Known SARIF column frames are identity context, never conversion proof."""

import copy
import hashlib
import json
import os
from pathlib import Path

import pytest

from core.sarif import parser

_PINS = ('ANALYSIS_COLUMN_KIND_EXPECTED_ROOT', 'ANALYSIS_COLUMN_KIND_PARSER_SHA256')
_MISSING = object()


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / 'core/sarif/parser.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty column-kind diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _result(*, native=None, columns=True, flow_columns=False, fingerprint='fp'):
    region = {'startLine': 1, 'endLine': 1}
    if columns:
        region.update(startColumn=4, endColumn=5)
    result = {'ruleId': 'public-rule', 'message': {'text': 'self-authored coordinate identity'},
              'level': 'warning', 'partialFingerprints': {'primaryLocationLineHash': fingerprint},
              'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'sample.py'},
                                                  'region': region}}]}
    if native is not None:
        result['fingerprints'] = {'matchBasedId/v1': native}
    if flow_columns:
        def hop(file):
            return {'location': {'physicalLocation': {'artifactLocation': {'uri': file},
                    'region': {'startLine': 1, 'startColumn': 4}}}}
        result['codeFlows'] = [{'threadFlows': [{'locations': [hop('input.py'), hop('sample.py')]}]}]
    return result


def _run(frame=_MISSING, **result_values):
    run = {'tool': {'driver': {'name': 'PublicColumns'}}, 'results': [_result(**result_values)]}
    if frame is not _MISSING:
        run['columnKind'] = frame
    return run


def _parse(runs, **kwargs):
    return parser.parse_sarif_document({'version': '2.1.0', 'runs': runs}, **kwargs)


def test_original_parse_and_dedup_keep_known_incompatible_primary_frames():
    # On a😀bc, raw column4 names b in UTF16 units and c in codepoints.
    # These are reported-frame assumptions, not a source-byte conversion.
    runs = [_run('utf16CodeUnits'), _run('unicodeCodePoints')]
    frozen = copy.deepcopy(runs)
    findings = _parse(runs, include_occurrences=True)
    assert len(findings) == 2 and len({f['finding_id'] for f in findings}) == 2
    assert 'columnKind' not in findings[0]
    assert findings[1]['columnKind'] == 'unicodeCodePoints'
    assert [(f['startColumn'], f['endColumn']) for f in findings] == [(4, 5), (4, 5)]
    assert [(f['sarif_run_index'], f['sarif_result_index']) for f in findings] == [(0, 0), (1, 0)]
    retained = parser.deduplicate_findings(findings)
    assert len(retained) == 2 and len({f['finding_id']: f for f in retained}) == 2
    assert runs == frozen


def test_computed_known_frame_ids_pin_legacy_and_versioned_framing():
    ordinary = _parse([_run()])[0]
    codepoint = _parse([_run('unicodeCodePoints')])[0]
    assert ordinary['finding_id'] == 'e89d2edbdf9560630ac470208efdddfe0ee64b678724cdd8034ca984addd8ec9'
    assert codepoint['finding_id'] == 'a67a1efc9fb2ff4eaed14feb4371b7978720829f14665bcd63d8a51ed76a17a3'
    assert codepoint['finding_id'] != ordinary['finding_id']


def test_legacy_embedded_separator_and_new_frame_arrays_cannot_alias():
    findings = _parse([_run(fingerprint='fp\x1fendColumn\x1f5'),
                       _run('unicodeCodePoints', fingerprint='fp\x1fendColumn\x1f5')])
    assert len({f['finding_id'] for f in findings}) == 2
    assert len(parser.deduplicate_findings(findings)) == 2


@pytest.mark.parametrize('native', [None, 'native-known'])
def test_missing_and_explicit_utf16_keep_ordinary_ids_and_shapes_byteequal(native):
    assert _parse([_run(native=native)]) == _parse([_run('utf16CodeUnits', native=native)])


def test_duplicate_same_known_frame_is_still_one_finding():
    parsed = _parse([_run('unicodeCodePoints'), _run('unicodeCodePoints')])
    assert parsed[0] == parsed[1]
    assert len(parser.deduplicate_findings(parsed)) == 1


def test_native_ids_are_preserved_then_existing_collision_logic_separates_frames():
    parsed = _parse([_run('utf16CodeUnits', native='native-known'),
                     _run('unicodeCodePoints', native='native-known')])
    assert [f['finding_id'] for f in parsed] == ['native-known', 'native-known']
    retained = parser.deduplicate_findings(parsed)
    assert len(retained) == 2 and len({f['finding_id'] for f in retained}) == 2
    assert {f['source_finding_id'] for f in retained} == {'native-known'}
    reversed_rows = parser.deduplicate_findings(list(reversed(parsed)))
    by_frame = lambda rows: {f.get('columnKind', 'utf16CodeUnits'): f['finding_id'] for f in rows}
    assert by_frame(retained) == by_frame(reversed_rows)


def test_no_column_primary_finding_does_not_multiply_by_frame():
    parsed = _parse([_run('utf16CodeUnits', columns=False),
                     _run('unicodeCodePoints', columns=False)])
    assert parsed[0] == parsed[1]
    assert 'columnKind' not in parsed[1]
    assert len(parser.deduplicate_findings(parsed)) == 1


def test_path_frame_fact_keeps_alternatives_without_multiplying_columnless_finding():
    parsed = _parse([_run('utf16CodeUnits', columns=False, flow_columns=True),
                     _run('unicodeCodePoints', columns=False, flow_columns=True)])
    assert parsed[0]['finding_id'] == parsed[1]['finding_id']
    assert all('columnKind' not in f for f in parsed)
    assert parsed[0]['dataflow_path']['source']['column'] == parsed[1]['dataflow_path']['source']['column'] == 4
    assert parsed[1]['dataflow_path']['columnKind'] == 'unicodeCodePoints'
    retained = parser.deduplicate_findings(parsed)
    assert len(retained) == 1
    primary = retained[0]['dataflow_path']
    paths = [primary, *primary['alternative_paths']]
    assert len(paths) == 2
    assert {path.get('columnKind', 'utf16CodeUnits') for path in paths} == {'utf16CodeUnits', 'unicodeCodePoints'}
    assert all(path['source']['file'] == 'input.py' and path['sink']['file'] == 'sample.py' for path in paths)


@pytest.mark.parametrize('frame', [None, False, 0, [], {}, '', 'UnicodeCodePoints', 'utf8CodeUnits'])
def test_unsupported_frames_retain_legacy_unqualified_behavior(frame):
    # This preserves old behavior, not a proof of unknown units/equivalence.
    assert _parse([_run(frame)]) == _parse([_run()])


def test_nested_or_result_level_frame_names_do_not_supply_run_frame_fact():
    run = _run()
    run['properties'] = {'columnKind': 'unicodeCodePoints'}
    run['results'][0]['columnKind'] = 'unicodeCodePoints'
    assert _parse([run]) == _parse([_run()])


def test_original_disk_api_retains_known_frame_identity(tmp_path):
    path = tmp_path / 'public.sarif'
    path.write_text(json.dumps({'version': '2.1.0', 'runs': [_run('utf16CodeUnits'), _run('unicodeCodePoints')]}), encoding='utf-8')
    findings = parser.parse_sarif_findings(path)
    assert len(parser.deduplicate_findings(findings)) == 2


def test_ordinary_environment_needs_no_task_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('which,value', [(0, None), (1, None), (0, ''), (1, '')])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, which, value):
    root = Path(__file__).resolve().parents[3]
    monkeypatch.setenv(_PINS[0], str(root))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(Path(parser.__file__).read_bytes()).hexdigest())
    if value is None:
        monkeypatch.delenv(_PINS[which])
    else:
        monkeypatch.setenv(_PINS[which], value)
    with pytest.raises(AssertionError, match='partial or empty'):
        _origin()
