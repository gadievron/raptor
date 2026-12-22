"""One captured-source Go local function-value target relation, not a live binder."""
import copy
import hashlib
import json
import os
from pathlib import Path

import pytest
from core.inventory import builder, call_graph
from core.analysis import reachability

_PINS = ('ANALYSIS_GO_LOCAL_ROOT', 'ANALYSIS_GO_LOCAL_CG_SHA256', 'ANALYSIS_GO_LOCAL_REACH_SHA256')
_SOURCE = 'package p\nfunc Target(){}\nfunc Caller(){ cb := Target; cb() }\n'


def _origin():
    root = Path(__file__).resolve().parents[3]
    for module, name in [(builder, 'core/inventory/builder.py'),
                         (call_graph, 'core/inventory/call_graph.py'),
                         (reachability, 'core/analysis/reachability.py')]:
        assert Path(module.__file__).resolve() == root / name
    values = tuple(os.environ.get(key) for key in _PINS)
    if any(v is not None for v in values):
        assert all(values), 'partial Go local target diagnostic pins'
        assert Path(values[0]).resolve() == root
        assert hashlib.sha256(Path(call_graph.__file__).read_bytes()).hexdigest() == values[1]
        assert hashlib.sha256(Path(reachability.__file__).read_bytes()).hexdigest() == values[2]


@pytest.fixture(autouse=True)
def _source_origin():
    _origin()


def _capture(tmp_path, source=_SOURCE):
    path = tmp_path / 'unit.go'
    path.write_text(source, encoding='utf-8')
    inventory = builder.build_inventory(str(path), output_dir=str(tmp_path / 'inventory'),
                                        parallel=False, skip_generated=False)
    files = [record for record in inventory['files'] if record.get('language') == 'go']
    assert len(files) == 1
    record = files[0]
    graph = record['call_graph']
    assert record['sha256'] == hashlib.sha256(source.encode()).hexdigest()
    assert graph['unresolved_source_sha256'] == record['sha256']
    assert graph['graph_quality_schema'] == 1 and graph['unresolved_call_schema'] == 2
    assert graph['unresolved_parse_incomplete'] is False and not graph['parse_errors']
    definitions = graph['definitions']
    caller = [d for d in definitions if d['name'] == 'Caller' and d['method'] is False]
    assert len(caller) == 1
    caller = caller[0]
    calls = [c for c in graph['calls'] if c.get('caller_definition_id') == caller['id']]
    return inventory, record, graph, caller, calls, path


def _targets(inventory, record, caller):
    fn = reachability.InternalFunction(record['path'], 'Caller', caller['line_start'],
                                       definition_id=caller['id'])
    result = reachability.callees_of(inventory, fn, exclude_test_files=False)
    return result, [item for item in result.definitive
                    if isinstance(item, reachability.InternalFunction)]


def test_original_builder_and_consumer_preserve_local_function_target(tmp_path):
    inventory, record, graph, caller, calls, _ = _capture(tmp_path)
    target = [d for d in graph['definitions'] if d['name'] == 'Target']
    assert len(target) == 1 and target[0]['id'] != caller['id']
    assert len(calls) == 1 and calls[0]['chain'] == ['cb']
    site = calls[0]
    assert site['caller'] == 'Caller' and site['caller_status'] == 'known'
    assert site['callee_status'] == 'unknown'
    assert _SOURCE.encode()[site['start_byte']:site['end_byte']] == b'cb()'
    assert graph['quality_losses'].get('stored_function_value') == 1
    assert graph['quality_losses'].get('callee_identity') == 1
    result, targets = _targets(inventory, record, caller)
    assert [(t.file_path, t.name, t.definition_id) for t in targets] == [
        (record['path'], 'Target', target[0]['id'])], 'marked captured Go local function target missing'
    inverse = reachability.callers_of(inventory, targets[0], exclude_test_files=False)
    assert [(item.file_path, item.name, item.definition_id) for item in inverse.definitive] == [
        (record['path'], 'Caller', caller['id'])]
    # Positive relation does not hide the rest of the graph's uncertainty.
    assert record['path'] in result.unresolved_files
    fact = site['go_local_function_target']
    assert fact['source_sha256'] == record['sha256']
    assert fact['caller_id'] == caller['id'] and fact['target_id'] == target[0]['id']
    assert fact['call_start'] == site['start_byte'] and fact['call_end'] == site['end_byte']
    assert _SOURCE.encode()[fact['alias_start']:fact['alias_end']] == b'cb := Target'


@pytest.mark.parametrize('field,value', [
    ('schema', True), ('schema', 2), ('source_sha256', '0' * 64),
    ('caller_id', '0' * 64), ('target_id', '0' * 64), ('target_name', 'Caller'),
    ('alias', 'Target'), ('alias_start', -1), ('alias_end', 65537),
    ('call_start', True), ('call_end', 65537),
], ids=['bool-schema','future-schema','foreign-source','foreign-caller','foreign-target',
        'wrong-target-name','wrong-alias','negative-offset','overflow-decl','bool-offset','overflow-call'])
def test_malformed_or_foreign_fact_never_authorizes_target(tmp_path, field, value):
    inventory, record, graph, caller, calls, _ = _capture(tmp_path)
    fact = calls[0]['go_local_function_target']
    fact[field] = value
    # Consumers memoise immutable snapshots; each modified input is a new object.
    fresh = copy.deepcopy(inventory)
    assert _targets(fresh, record, caller)[1] == []


@pytest.mark.parametrize('channel', ['file-sha', 'graph-sha', 'schema', 'missing-fact'],
                         ids=['missing-file-sha','mixed-graph-revision','old-graph-schema','old-factless-record'])
def test_captured_revision_and_old_record_boundaries_stay_unknown(tmp_path, channel):
    inventory, record, graph, caller, calls, _ = _capture(tmp_path)
    if channel == 'file-sha':
        record.pop('sha256')
    elif channel == 'graph-sha':
        graph['unresolved_source_sha256'] = '0' * 64
    elif channel == 'schema':
        graph.pop('unresolved_call_schema')
    else:
        calls[0].pop('go_local_function_target')
    assert _targets(copy.deepcopy(inventory), record, caller)[1] == []


@pytest.mark.parametrize('source', [
    _SOURCE.replace('cb := Target; cb()', 'cb := Target; cb(); Target()'),
    _SOURCE.replace('cb := Target; cb()', 'var cb = Target; cb()'),
    _SOURCE.replace('cb := Target; cb()', 'cb := Target; cb(1)'),
    _SOURCE.replace('Caller()', 'Caller(value int)'),
    _SOURCE.replace('Target(){}', 'Target[T any](){}'),
    _SOURCE.replace('package p\n', 'package p\nimport "fmt"\n'),
], ids=['third-statement','var-form','argument-call','caller-parameter','generic-target','import-open-world'])
def test_outside_closed_body_subset_retains_raw_unknown(tmp_path, source):
    _, _, _, _, calls, _ = _capture(tmp_path, source)
    selected = [c for c in calls if c['chain'] == ['cb']]
    assert len(selected) == 1 and selected[0]['callee_status'] == 'unknown'
    assert 'go_local_function_target' not in selected[0]


def test_ordinary_direct_call_remains_independent(tmp_path):
    inventory, record, _, caller, calls, _ = _capture(tmp_path, _SOURCE.replace('cb := Target; cb()', 'Target()'))
    assert len(calls) == 1 and calls[0]['chain'] == ['Target']
    assert 'go_local_function_target' not in calls[0]
    assert [t.name for t in _targets(inventory, record, caller)[1]] == ['Target']


def test_serialized_snapshot_roundtrip_retains_fact_and_consumer_edge(tmp_path):
    inventory, record, graph, caller, calls, _ = _capture(tmp_path)
    restored = call_graph.FileCallGraph.from_dict(graph).to_dict()
    assert restored['calls'][0]['go_local_function_target'] == calls[0]['go_local_function_target']
    record['call_graph'] = restored
    fresh = json.loads(json.dumps(inventory))
    assert [t.name for t in _targets(fresh, record, caller)[1]] == ['Target']
    assert [t.name for t in _targets(fresh, record, caller)[1]] == ['Target']


def test_snapshot_is_not_reinterpreted_as_live_filesystem_authority(tmp_path):
    inventory, record, _, caller, _, path = _capture(tmp_path)
    path.write_text('package p\n', encoding='utf-8')
    assert [t.name for t in _targets(inventory, record, caller)[1]] == ['Target']


def test_ordinary_environment_requires_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize('missing', list(range(3)), ids=['root-missing','CG-missing','consumer-missing'])
def test_partial_diagnostic_pins_refuse(monkeypatch, missing):
    for i, key in enumerate(_PINS):
        if i == missing:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, 'x')
    with pytest.raises(AssertionError, match='partial Go local target'):
        _origin()


@pytest.mark.parametrize('which,key', [
    ('Caller', 'start_byte'), ('Caller', 'end_byte'),
    ('Target', 'start_byte'), ('Target', 'end_byte'),
], ids=['caller-missing-start','caller-missing-end','target-missing-start','target-missing-end'])
def test_missing_physical_definition_extent_refuses(tmp_path, which, key):
    inventory, record, graph, caller, calls, _ = _capture(tmp_path)
    row = next(d for d in graph['definitions'] if d['name'] == which)
    row.pop(key)
    assert _targets(copy.deepcopy(inventory), record, caller)[1] == []


@pytest.mark.parametrize('which,key,value', [
    ('Caller','start_byte',True), ('Caller','end_byte',65537),
    ('Caller','line_start',0), ('Caller','line_end',True),
    ('Target','start_byte',-1), ('Target','end_byte',65537),
    ('Target','end_byte',True), ('Target','line_start',0),
], ids=['caller-bool-start','caller-overflow-end','caller-zero-line','caller-bool-line',
        'target-negative-start','target-overflow-end','target-bool-end','target-zero-line'])
def test_invalid_or_overflow_definition_extent_refuses(tmp_path, which, key, value):
    inventory, record, graph, caller, _, _ = _capture(tmp_path)
    row = next(d for d in graph['definitions'] if d['name'] == which)
    row[key] = value
    assert _targets(copy.deepcopy(inventory), record, caller)[1] == []


@pytest.mark.parametrize('which', ['Caller','Target'], ids=['foreign-caller-capture','foreign-target-capture'])
def test_real_definition_id_from_foreign_capture_cannot_be_substituted(tmp_path, which):
    first = tmp_path / 'first'
    second = tmp_path / 'second'
    first.mkdir()
    second.mkdir()
    inventory, record, graph, caller, calls, _ = _capture(first)
    foreign_source = _SOURCE.replace('package p', 'package q', 1)
    assert len(foreign_source.encode()) == len(_SOURCE.encode())
    _, foreign_record, foreign_graph, _, _, _ = _capture(second, foreign_source)
    assert foreign_record['sha256'] != record['sha256']
    row = next(d for d in graph['definitions'] if d['name'] == which)
    foreign = next(d for d in foreign_graph['definitions'] if d['name'] == which)
    assert row['id'] != foreign['id']
    row['id'] = foreign['id']
    calls[0]['go_local_function_target']['caller_id' if which == 'Caller' else 'target_id'] = foreign['id']
    if which == 'Caller':
        calls[0]['caller_definition_id'] = foreign['id']
    assert _targets(copy.deepcopy(inventory), record, caller)[1] == []


@pytest.mark.parametrize('field,value', [('source_bytes',True),('source_bytes',65537),
    ('source_bytes',1)], ids=['bool-size','overflow-size','too-short-size'])
def test_captured_extent_size_boundaries_refuse(tmp_path, field, value):
    inventory, record, _, caller, calls, _ = _capture(tmp_path)
    calls[0]['go_local_function_target'][field] = value
    assert _targets(copy.deepcopy(inventory), record, caller)[1] == []


def test_missing_independent_captured_stat_size_stays_unknown(tmp_path):
    inventory, record, _, caller, _, _ = _capture(tmp_path)
    record.pop('_stat')
    assert _targets(copy.deepcopy(inventory), record, caller)[1] == []
