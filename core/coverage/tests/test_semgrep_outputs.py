"""One bounded pass reconciles language-specific Semgrep pack metadata."""
import gc
import json
import weakref
from pathlib import Path

import pytest

from core.coverage import record as coverage


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return path


def test_pack_union_reads_unique_outputs_once_and_preserves_errors(tmp_path, monkeypatch):
    first = _write(tmp_path, 'python.json', {'version': '1.177.0', 'paths': {
        'scanned': ['a.py', 'a.py'], 'skipped': [{'path': 'vendor/x.c', 'reason': 'excluded'}],
    }, 'errors': [{'path': 'a.py', 'message': 'timeout', 'type': ['Timeout', {}]}]})
    second = _write(tmp_path, 'cpp.json', {'paths': {
        'scanned': ['b.c'], 'skipped': [{'path': 'vendor/x.c', 'reason': 'excluded'}],
    }, 'errors': [{'path': 'a.py', 'message': 'timeout', 'type': 'Timeout'},
                  {'path': 'b.c', 'message': 'oom', 'type': 'OutOfMemory'}]})
    reads = []
    load = coverage.load_json

    def track(path, **kwargs):
        reads.append(path)
        assert kwargs['max_bytes'] == coverage.RUN_ARTIFACT_MAX_BYTES
        return load(path, **kwargs)
    monkeypatch.setattr(coverage, 'load_json', track)
    summary = coverage.read_semgrep_outputs([first, second, first], rules_applied=['python', 'c'])
    assert reads == [first, second]
    assert summary.record['files_examined'] == ['a.py', 'b.c']
    assert summary.record['rules_applied'] == ['python', 'c']
    assert summary.record['files_failed'] == [{'path': 'a.py', 'reason': 'timeout'},
                                              {'path': 'b.c', 'reason': 'oom'}]
    assert summary.dropped_files == {'a.py': ['Timeout'], 'b.c': ['OutOfMemory']}
    assert summary.skipped_paths == {'excluded': 1}
    assert summary.input_errors == 0


def test_legacy_builder_unions_examined_files_from_other_packs(tmp_path):
    first = _write(tmp_path, 'first.json', {'paths': {'scanned': []}})
    second = _write(tmp_path, 'second.json', {'paths': {'scanned': ['b.c']}})
    result = coverage.build_from_semgrep(tmp_path, first, extra_error_json_paths=[first, second])
    assert result['files_examined'] == ['b.c']


@pytest.mark.parametrize('damaged', [None, [], {'paths': []}, {'paths': {'scanned': 'a.c'}},
    {'paths': {'scanned': [None]}}, {'paths': {'scanned': ['']}}, {'errors': {}}, {'errors': [None]},
    {'paths': {'skipped': {}}}, {'paths': {'skipped': [None]}},
])
def test_damaged_metadata_does_not_erase_other_packs(tmp_path, damaged):
    bad = _write(tmp_path, 'bad.json', damaged)
    good = _write(tmp_path, 'good.json', {'paths': {'scanned': ['good.c']}})
    summary = coverage.read_semgrep_outputs([bad, good])
    assert summary.record['files_examined'] == ['good.c']
    assert summary.input_errors == 1


def test_missing_oversized_and_corrupt_outputs_are_visible(tmp_path, monkeypatch):
    oversized = tmp_path / 'big.json'
    oversized.write_text(' ' * 129)
    invalid = tmp_path / 'invalid.json'
    invalid.write_text('not-json')
    monkeypatch.setattr(coverage, 'RUN_ARTIFACT_MAX_BYTES', 128)
    summary = coverage.read_semgrep_outputs([tmp_path / 'missing.json', oversized, invalid])
    assert summary.record is None
    assert summary.input_errors == 3
    assert coverage.build_from_semgrep(tmp_path, oversized) is None


def test_raw_results_are_released_before_reading_the_next_pack(monkeypatch):
    class Payload:
        pass
    references = []

    def load(path, **kwargs):
        # These acyclic fixture objects need no scan of unrelated old generations.
        gc.collect(0)
        assert all(reference() is None for reference in references)
        payload = Payload()
        references.append(weakref.ref(payload))
        return {'results': payload, 'paths': {'scanned': [str(path) + '.c']}}
    monkeypatch.setattr(coverage, 'load_json', load)
    summary = coverage.read_semgrep_outputs([Path('first'), Path('second')])
    gc.collect(0)
    assert summary.record['files_examined'] == ['first.c', 'second.c']
    assert all(reference() is None for reference in references)



def test_partial_parse_failures_survive_even_without_a_positive_coverage_record(tmp_path):
    path = _write(tmp_path, 'partial.json', {'paths': {'scanned': []}, 'errors': [
        {'path': 'partial.c', 'type': 'PartialParsing', 'level': 'warn', 'message': 'unsupported construct'},
    ]})
    summary = coverage.read_semgrep_outputs([path])
    assert summary.record is None  # no invented examined-file claim
    assert summary.files_failed == [{'path': 'partial.c', 'reason': 'unsupported construct'}]
    assert summary.dropped_files == {}


#: As Semgrep 1.177.0 writes it.
_LIMIT_NOTE = {
    'error_type': 'Fixpoint timeout', 'severity': 'warn',
    'message': 'Fixpoint timeout while performing taint analysis at /src/big.py:1:0 '
               '[rules: 1, first: engine.semgrep.rules.injection.raptor.injection.command.taint.python]',
    'location': {'path': '/src/big.py', 'start': {'line': 1, 'col': 1, 'offset': 0},
                 'end': {'line': 1, 'col': 2, 'offset': 1}}}


def test_the_limit_for_one_function_is_reported_with_file_and_rule(tmp_path):
    more = {**_LIMIT_NOTE, 'message': _LIMIT_NOTE['message'].replace('rules: 1, first: engine', 'rules: 4, first: other')}
    path = _write(tmp_path, 'pack.json', {
        'version': '1.177.0', 'paths': {'scanned': ['/src/big.py']}, 'errors': [],
        'time': {'fixpoint_timeouts': [_LIMIT_NOTE, more, _LIMIT_NOTE]}})
    summary = coverage.read_semgrep_outputs([path])
    name = 'semgrep.rules.injection.raptor.injection.command.taint.python'
    assert summary.unfinished == {'/src/big.py': ['', f'engine.{name}', f'other.{name}']}
    assert summary.files_failed == [] and not summary.failed_otherwise and summary.input_errors == 0
    [row] = summary.record['files_failed']
    assert row['path'] == '/src/big.py' and row['reason'].startswith('not fully analysed')


def test_a_file_name_cannot_put_a_rule_name_into_the_report(tmp_path):
    file = '/src/[rules: 1, first: wrong].py'
    note = {**_LIMIT_NOTE, 'message': _LIMIT_NOTE['message'].replace('/src/big.py', file), 'location': {'path': file}}
    path = _write(tmp_path, 'pack.json', {'paths': {'scanned': [file]}, 'time': {'fixpoint_timeouts': [note]}})
    [rules] = coverage.read_semgrep_outputs([path]).unfinished.values()
    assert rules == ['engine.semgrep.rules.injection.raptor.injection.command.taint.python']


def test_a_rule_that_ran_out_of_its_own_time_is_reported_with_file_and_rule(tmp_path):
    path = _write(tmp_path, 'pack.json', {'version': '1.177.0', 'paths': {'scanned': ['/src/big.py']}, 'errors': [
        {'code': 2, 'level': 'warn', 'type': 'Timeout', 'rule_id': 'a.b', 'path': '/src/big.py',
         'message': 'Timeout when running a.b on /src/big.py:\n '}]})
    summary = coverage.read_semgrep_outputs([path])
    assert summary.unfinished == {'/src/big.py': ['a.b']} and not summary.failed_otherwise
    assert len(summary.files_failed) == 1


@pytest.mark.parametrize('figures', [
    {}, {'time': None}, {'time': {'rules': [], 'targets': []}}, {'time': {'fixpoint_timeouts': None}},
    {'time': {'fixpoint_timeouts': [None, {}, {'location': {}}, {'location': {'path': 3}}]}}])
def test_a_semgrep_without_these_figures_claims_nothing_false(tmp_path, figures):
    summary = coverage.read_semgrep_outputs([_write(tmp_path, 'pack.json', {
        'version': '1.60.0', 'paths': {'scanned': ['a.py']}, 'errors': [], **figures})])
    assert summary.unfinished == {} and summary.input_errors == 0 and 'files_failed' not in summary.record


def test_a_file_that_reached_a_limit_is_named_in_every_coverage_view(tmp_path):
    from core.coverage.store_summary import render_coverage, render_run_coverage

    target = tmp_path / 'src'
    big = str(target / 'big.py')
    note = {**_LIMIT_NOTE, 'location': {'path': big}}
    pack = _write(tmp_path, 'pack.json', {
        'version': '1.177.0', 'paths': {'scanned': [big, str(target / 'small.py')]}, 'errors': [],
        'time': {'fixpoint_timeouts': [note]}})
    run = tmp_path / 'run'
    run.mkdir()
    record = coverage.read_semgrep_outputs([pack]).record
    coverage.write_record(run, record, tool_name='semgrep')
    checklist = {'target_path': str(target), 'files': [
        {'path': name, 'lines': 9, 'items': [{'name': 'f', 'kind': 'function', 'line_start': 1, 'line_end': 9}]}
        for name in ('big.py', 'small.py')]}

    for text, file in (
            (render_run_coverage(run, current_records=[record], repo_root=target), 'big.py'),
            (render_coverage([run], None, None), big),
            (render_coverage([run], checklist, tmp_path / 'coverage.json'), 'big.py')):
        assert f'Not fully analysed: {file}. Findings may be missing there. Read such files yourself' in text
        assert 'small.py. Findings' not in text


def test_a_record_without_a_limit_names_no_file():
    from core.coverage.store_summary import render_run_coverage

    record = {'tool': 'semgrep', 'files_examined': ['small.py'], 'files_failed': 'damaged'}
    assert 'Not fully analysed' not in render_run_coverage('unused', current_records=[record])
