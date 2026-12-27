"""Conflicting driver bindings share the canonical finding tool namespace."""

import copy
import hashlib
import itertools
import json
import os
from pathlib import Path

import pytest

from core.sarif import parser

_PINS = ('ANALYSIS_TOOL_RULE_EXPECTED_ROOT', 'ANALYSIS_TOOL_RULE_PARSER_SHA256')


def _origin():
    root = Path(__file__).resolve().parents[3]
    actual = Path(parser.__file__).resolve()
    assert actual == root / 'core/sarif/parser.py'
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty tool-rule diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _actual_original_module():
    _origin()


def _run(name, level='note', *, native=True, descriptor=True):
    result = {'ruleId': 'public-rule', 'message': {'text': 'self-authored rule identity'},
              'locations': [{'physicalLocation': {'artifactLocation': {'uri': 'sample.py'},
                                                  'region': {'startLine': 2}}}]}
    if native:
        result['fingerprints'] = {'matchBasedId/v1': 'same-native-id'}
    driver = {'name': name}
    if descriptor:
        driver['rules'] = [{'id': 'public-rule', 'defaultConfiguration': {'level': level}}]
    return {'tool': {'driver': driver}, 'results': [result]}


def _parse(runs):
    return parser.parse_sarif_document({'version': '2.1.0', 'runs': runs})


@pytest.mark.parametrize('names', [('Semgrep OSS', 'semgrep'), ('CodeQL', 'codeql'),
                                  ('PublicTool', 'publictool')])
@pytest.mark.parametrize('native', [False, True])
def test_conflicting_rule_bindings_in_tool_aliases_remain_distinct(names, native):
    runs = [_run(names[0], 'note', native=native), _run(names[1], 'error', native=native)]
    frozen = copy.deepcopy(runs)
    parsed = _parse(runs)
    assert len(parsed) == 2
    assert {row['tool'] for row in parsed} == set(names)
    assert all(row['file'] == 'sample.py' and row['startLine'] == 2
               and row['rule_id'] == 'public-rule' for row in parsed)
    assert len({row.get('rule_scope') for row in parsed}) == 2
    assert all(isinstance(row.get('rule_scope'), str) for row in parsed)
    retained = parser.deduplicate_findings(parsed)
    assert len(retained) == len({row['finding_id'] for row in retained}) == 2
    assert {row['level'] for row in retained} == {'note', 'error'}
    reverse = parser.deduplicate_findings(_parse(list(reversed(runs))))
    by_tool = lambda rows: {row['tool']: (row['finding_id'], row['rule_scope'], row['level']) for row in rows}
    assert by_tool(retained) == by_tool(reverse)
    assert runs == frozen


@pytest.mark.parametrize('names', [('Semgrep OSS', 'semgrep'), ('CodeQL', 'codeql')])
def test_equal_alias_bindings_keep_ordinary_identity_and_dedup(names):
    runs = [_run(name) for name in names]
    before = copy.deepcopy(runs)
    parsed = _parse(runs)
    assert all('rule_scope' not in row for row in parsed)
    assert [row['finding_id'] for row in parsed] == ['same-native-id', 'same-native-id']
    assert parser.deduplicate_findings(parsed) == [parsed[0]]
    assert runs == before


def test_unresolved_alias_rule_cannot_borrow_resolved_binding():
    parsed = _parse([_run('Semgrep OSS', descriptor=False), _run('semgrep', 'error')])
    assert 'rule_scope' not in parsed[0]
    assert isinstance(parsed[1].get('rule_scope'), str)
    retained = parser.deduplicate_findings(parsed)
    assert len(retained) == len({row['finding_id'] for row in retained}) == 2
    assert {row['level'] for row in retained} == {'warning', 'error'}


def test_same_raw_name_conflicts_still_keep_original_raw_header():
    runs = [_run('PublicTool', level) for level in ('note', 'error')]
    scoped = parser.scope_conflicting_driver_rules(runs)
    assert [run['tool']['driver']['name'] for run in scoped] == ['PublicTool', 'PublicTool']
    assert len({run['tool']['driver']['rules'][0]['properties']['raptor_rule_scope'] for run in scoped}) == 2
    assert len(parser.deduplicate_findings(_parse(scoped))) == 2


def test_distinct_canonical_tools_do_not_get_cross_tool_rule_scopes():
    parsed = _parse([_run('Semgrep', 'note'), _run('CodeQL', 'error')])
    assert all('rule_scope' not in row for row in parsed)
    assert len(parser.deduplicate_findings(parsed)) == 2


def test_existing_exported_scopes_are_unchanged():
    runs = [_run(name) for name in ('Semgrep OSS', 'semgrep')]
    for run, scope in zip(runs, ('a' * 64, 'b' * 64)):
        run['tool']['driver']['rules'][0]['properties'] = {'raptor_rule_scope': scope}
    scoped = parser.scope_conflicting_driver_rules(runs)
    assert scoped is runs
    assert {row['rule_scope'] for row in _parse(runs)} == {'a' * 64, 'b' * 64}


def test_file_backed_merge_parse_keeps_alias_rule_bindings(tmp_path):
    paths = []
    for i, run in enumerate([_run('Semgrep OSS', 'note'), _run('semgrep', 'error')]):
        p = tmp_path / f'public-{i}.sarif'
        p.write_text(json.dumps({'version': '2.1.0', 'runs': [run]}))
        paths.append(str(p))
    merged = parser.merge_sarif(paths)
    retained = parser.deduplicate_findings(parser.parse_sarif_document(merged))
    assert len(merged['runs']) == 2
    assert len(retained) == len({row['finding_id'] for row in retained}) == 2
    assert {row['level'] for row in retained} == {'note', 'error'}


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


@pytest.mark.parametrize('order', list(itertools.permutations(range(3))))
@pytest.mark.parametrize('native', [False, True])
def test_equal_aliases_coalesce_alongside_one_conflicting_binding(order, native):
    runs = [_run('Semgrep OSS', 'note', native=native),
            _run('semgrep', 'note', native=native),
            _run('Semgrep OSS', 'error', native=native)]
    selected = [runs[i] for i in order]
    parsed = _parse(selected)
    by_level = {}
    for row in parsed:
        by_level.setdefault(row['level'], set()).add(row['rule_scope'])
    assert len(by_level['note']) == len(by_level['error']) == 1
    assert by_level['note'] != by_level['error']
    assert [row['tool'] for row in parsed] == [run['tool']['driver']['name'] for run in selected]
    retained = parser.deduplicate_findings(parsed)
    assert len(retained) == len({row['finding_id'] for row in retained}) == 2
    assert {row['level'] for row in retained} == {'note', 'error'}
    reference = parser.deduplicate_findings(_parse(runs))
    by_level_identity = lambda rows: {
        row['level']: (row['finding_id'], row['rule_scope'], row['level']) for row in rows
    }
    assert by_level_identity(retained) == by_level_identity(reference)


def test_unrelated_tool_alias_group_cannot_rekey_same_spelling_scopes():
    original = [_run('PublicTool', 'note'), _run('PublicTool', 'error')]
    before = _parse(original)
    others = [_run('Semgrep OSS', 'note'), _run('semgrep', 'error')]
    after = _parse([*original, *others])[:2]
    assert after == before
