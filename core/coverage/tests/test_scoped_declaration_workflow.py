"""Qualified declarations keep separate source-bound review assertions."""

import json

import pytest

from core.audit.gaps import compute_gaps
from core.coverage.journal import load_entries
from core.coverage.record import load_records
from core.coverage.tests.summary_cli_support import run_cli
from core.inventory import build_inventory, save_checklist
from core.inventory.extractors import _ts_parser_for


def _build(tmp_path):
    if _ts_parser_for('rust') is None:
        pytest.skip('Rust grammar not installed')
    target = tmp_path / 'crate'
    target.mkdir()
    source = ('mod a {\n pub const LIMIT: usize = 1;\n pub struct Api { pub n: u32 }\n}\n'
              'mod b {\n pub const LIMIT: usize = 2;\n pub struct Api { pub n: u64 }\n}\n')
    (target / 'lib.rs').write_text(source)
    out = tmp_path / 'run'
    checklist = build_inventory(str(target), str(out), parallel=False)
    (out / '.raptor-run.json').write_text('{}')
    return target, out, checklist


def _gaps(checklist, out):
    return {g['name'] for g in compute_gaps(checklist, list(load_records(out)), out_dir=out)}


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_qualified_cli_marks_and_withdrawals_target_one_declaration(tmp_path):
    target, out, checklist = _build(tmp_path)
    assert {'a::LIMIT', 'b::LIMIT', 'a::Api', 'b::Api'} <= _gaps(checklist, out)
    mark = run_cli(str(out), '--mark', 'lib.rs:a::LIMIT', 'lib.rs:a::Api', operator=True)
    assert mark.returncode == 0, mark.stderr
    assert 'unmatched' not in mark.stdout
    assert {e.function for e in load_entries(out, fresh=True)} == {'a::LIMIT', 'a::Api'}
    assert {'b::LIMIT', 'b::Api'} <= _gaps(checklist, out)
    assert {'a::LIMIT', 'a::Api'}.isdisjoint(_gaps(checklist, out))
    unmark = run_cli(str(out), '--unmark', 'lib.rs:a::LIMIT', operator=True)
    assert unmark.returncode == 0, unmark.stderr
    assert 'a::LIMIT' in _gaps(checklist, out)
    assert 'a::Api' not in _gaps(checklist, out)
    source = target / 'lib.rs'
    source.write_text(source.read_text().replace('pub n: u32', 'pub n: i32'))
    changed = build_inventory(str(target), str(out), parallel=False)
    assert 'a::Api' in _gaps(changed, out)


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_ambiguous_legacy_marks_never_choose_last_source_span(tmp_path):
    _, out, checklist = _build(tmp_path)
    for file in checklist['files']:
        for item in file['items']:
            if item['name'].endswith('::LIMIT'):
                item['name'] = 'LIMIT'
    save_checklist(out, checklist)
    marks = tmp_path / 'marks.json'
    marks.write_text(json.dumps([{'file': 'lib.rs', 'item': 'LIMIT'}]))
    result = run_cli(str(out), '--mark-file', str(marks), operator=True)
    assert result.returncode == 0, result.stderr
    assert 'unmatched' in result.stdout
    assert not load_entries(out, fresh=True)


@pytest.mark.usefixtures("_owned_coverage_key_metadata")
def test_rebuild_upgrades_old_extraction_even_when_source_is_unchanged(tmp_path):
    target, out, checklist = _build(tmp_path)
    checklist['parse_fingerprint'] = checklist['parse_fingerprint'].replace('|declarations-v2', '')
    for file in checklist['files']:
        file['items'] = []
    save_checklist(out, checklist)
    rebuilt = build_inventory(str(target), str(out), parallel=False)
    assert {'a::LIMIT', 'b::LIMIT', 'a::Api', 'b::Api'} <= {
        item['name'] for file in rebuilt['files'] for item in file['items']}

