"""A UTF-8 file signature changes only the Python parser view, never raw custody."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import builder, extractors, call_graph
from core.analysis import package_callgraph as package


@pytest.fixture(autouse=True)
def _origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(builder.__file__).resolve()
    assert actual == root / 'core/inventory/builder.py'
    assert Path(call_graph.__file__).resolve() == root / 'core/inventory/call_graph.py'
    assert Path(package.__file__).resolve() == root / 'core/analysis/package_callgraph.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_PY_BOM_ROOT', 'ANALYSIS_PY_BOM_BUILDER_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial Python BOM diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _record(tmp_path, name, raw, monkeypatch):
    # Genuine existing fallback selection, not a fabricated parse backend.
    monkeypatch.setattr(extractors, '_TS_AVAILABLE', False)
    path = tmp_path / name
    path.write_bytes(raw)
    before = path.stat()
    record = builder._process_single_file(path, tmp_path, [], skip_generated=False)
    assert record is not None
    assert path.read_bytes() == raw
    assert path.stat().st_mtime_ns == before.st_mtime_ns
    assert record['sha256'] == hashlib.sha256(raw).hexdigest()
    return record


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
@pytest.mark.parametrize('first_line_definition', [False, True])
@pytest.mark.parametrize('bom', [False, True])
def test_owned_python_file_retains_raw_hash_span_and_recovers_real_package_edge(
        tmp_path, monkeypatch, newline, first_line_definition, bom):
    source = ('def caller():\n    from worker import run\n    return run()\n'
              if first_line_definition else
              'from worker import run\ndef caller():\n    return run()\n')
    raw = (b'\xef\xbb\xbf' if bom else b'') + source.replace('\n', newline).encode('utf-8')
    client = _record(tmp_path, 'client.py', raw, monkeypatch)
    worker = _record(tmp_path, 'worker.py', b'def run():\n    return 7\n', monkeypatch)
    assert client['language'] == 'python'
    row, = [item for item in client['items'] if item['kind'] == 'function' and item['name'] == 'caller']
    start = 1 if first_line_definition else 2
    assert (row['line_start'], row['line_end']) == (start, 3)
    original_lines = raw.decode('utf-8').replace('\r\n', '\n').split('\n')
    expected_span = '\n'.join(original_lines[start-1:3]).encode('utf-8')
    assert row['span_hash'] == hashlib.sha256(expected_span).hexdigest()[:12]
    assert client['call_graph']['calls'] == [{'line': 3, 'chain': ['run'], 'caller': 'caller'}]
    restored = call_graph.FileCallGraph.from_dict(copy.deepcopy(client['call_graph'])).to_dict()
    assert restored == client['call_graph']
    inventory = {'files': [client, worker]}
    before = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == before
    nodes = {node.node_id: node for node in graph.nodes}
    edges = [(nodes[edge.src].name, nodes[edge.dst].file_path, nodes[edge.dst].name,
              edge.lines, edge.tier) for edge in graph.edges]
    assert edges == [('caller', 'worker.py', 'run', (3,), package.TIER_RESOLVED_STATIC)]
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges


@pytest.mark.parametrize('raw', [
    b'\xef\xbb\xbf\xef\xbb\xbfdef caller():\n    run()\n',
    b'# header\n\xef\xbb\xbfdef caller():\n    run()\n',
    b'\xef\xbb\xbfdef \xff():\n    run()\n',
])
def test_second_interior_signature_and_invalid_identifier_do_not_gain_parse_authority(raw, tmp_path, monkeypatch):
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert record['call_graph']['calls'] == []
    assert not record['call_graph'].get('python_definitions')


def test_nonpython_parser_view_and_direct_string_api_are_unchanged(tmp_path, monkeypatch):
    raw = b'\xef\xbb\xbffunction ordinary() { return 1; }\n'
    actual = builder.extract_items
    views = []
    def observing_original(*args, **kwargs):
        views.append((args[1], args[2]))
        return actual(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', observing_original)
    record = _record(tmp_path, 'client.js', raw, monkeypatch)
    assert record['language'] == 'javascript'
    assert views == [('javascript', raw.decode('utf-8'))]
    # The supported file seam changed; bare str API still accepts its original
    # decoded-no-signature contract. Do not silently normalize arbitrary text.
    assert call_graph.extract_call_graph_python('\ufeffdef caller():\n    run()\n').calls == []


@pytest.mark.parametrize('cookie', ['# coding: latin-1', '# coding: utf-8', '# coding=unknown-encoding'])
def test_cookie_source_retains_original_view_and_gains_no_call_binding(cookie, tmp_path, monkeypatch):
    raw = b'\xef\xbb\xbf' + (cookie + '\nfrom worker import run\ndef caller():\n    run()\n').encode('utf-8')
    actual = builder.extract_items
    views = []
    def observing_original(*args, **kwargs):
        views.append(args[2])
        return actual(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', observing_original)
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert views == [raw.decode('utf-8')]
    assert record['call_graph']['calls'] == []
    assert not record['call_graph'].get('python_definitions')
    # Native/regex inventory observations are deliberately not asserted absent.
    # Valid UTF-8 cookies are a conservative unqualified subset in this change.


def test_cookie_free_prefix_cap_does_not_guess_a_later_first_line_marker(tmp_path, monkeypatch):
    raw = b'\xef\xbb\xbf#' + b'x' * 4096 + b'\ndef caller():\n    run()\n'
    actual = builder.extract_items
    views = []
    def observing_original(*args, **kwargs):
        views.append(args[2])
        return actual(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', observing_original)
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert views == [raw.decode('utf-8')]
    assert record['call_graph']['calls'] == []


def test_plain_source_coding_cookie_policy_is_unchanged(tmp_path, monkeypatch):
    raw = b'# coding: latin-1\nfrom worker import run\ndef caller():\n    run()\n'
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert record['call_graph']['calls'] == [{'line': 4, 'chain': ['run'], 'caller': 'caller'}]


@pytest.mark.parametrize('raw', [
    b'\xef\xbb\xbf# invalid UTF-8 comment \xff\nfrom worker import run\ndef caller():\n    run()\n',
    b'\xef\xbb\xbf\xef\xbb\xbfdef caller():\n    run()\n',
    b'\xef\xbb\xbf# first\xe2\x80\xa8concealed\n# coding: latin-1\nfrom worker import run\ndef caller():\n    run()\n',
    b'\xef\xbb\xbf# first\r# coding: latin-1\rfrom worker import run\rdef caller():\r    run()\r',
])
def test_invalid_utf8_double_bom_and_physical_cookie_uncertainty_keep_legacy_view(raw, tmp_path, monkeypatch):
    actual = builder.extract_items
    views = []
    def observing_original(*args, **kwargs):
        views.append(args[2])
        return actual(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', observing_original)
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert views == [raw.decode('utf-8', errors='replace')]
    assert record['call_graph']['calls'] == []
    assert not record['call_graph'].get('python_definitions')
    # Existing regex/native inventory observations remain unqualified; no
    # fabricated all-functions-absent result or decoder policy is asserted.



def _package_projection(client, worker):
    inventory = {'files': [client, worker]}
    before = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == before
    nodes = {node.node_id: node for node in graph.nodes}
    return sorted((nodes[edge.src].name, nodes[edge.dst].file_path,
                   nodes[edge.dst].name, edge.lines, edge.tier) for edge in graph.edges)


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_bom_dead_scope_metadata_and_lexical_package_contract_match_plain_source(newline, tmp_path, monkeypatch):
    source = ('from worker import run\nif False:\n    def hidden():\n        return run()\n')
    plain = _record(tmp_path, 'client.py', source.replace('\n', newline).encode('utf-8'), monkeypatch)
    bom = _record(tmp_path, 'client.py', b'\xef\xbb\xbf' + source.replace('\n', newline).encode('utf-8'), monkeypatch)
    worker = _record(tmp_path, 'worker.py', b'def run():\n    return 7\n', monkeypatch)
    old, = [item for item in plain['items'] if item['kind'] == 'function' and item['name'] == 'hidden']
    fixed, = [item for item in bom['items'] if item['kind'] == 'function' and item['name'] == 'hidden']
    assert old['lexical_dead'] is True and fixed['lexical_dead'] is True
    assert (fixed['line_start'], fixed['line_end']) == (3, 4)
    assert fixed['span_hash'] == old['span_hash']
    assert bom['call_graph'] == plain['call_graph']
    # The package API is a lexical origination graph, not a suppression or
    # execution-feasibility oracle. Preserve its actual plain-file behavior.
    assert _package_projection(bom, worker) == _package_projection(plain, worker)


@pytest.mark.parametrize('newline', ['\n', '\r\n'])
def test_bom_unconditional_module_abort_marker_matches_plain_file(newline, tmp_path, monkeypatch):
    source = ('raise RuntimeError("disabled")\nfrom worker import run\n'
              'def caller():\n    return run()\n')
    plain = _record(tmp_path, 'client.py', source.replace('\n', newline).encode('utf-8'), monkeypatch)
    bom = _record(tmp_path, 'client.py', b'\xef\xbb\xbf' + source.replace('\n', newline).encode('utf-8'), monkeypatch)
    worker = _record(tmp_path, 'worker.py', b'def run():\n    return 7\n', monkeypatch)
    assert plain['module_aborts_on_load'] == {'line': 1, 'summary': 'raise RuntimeError'}
    assert bom['module_aborts_on_load'] == plain['module_aborts_on_load']
    assert bom['call_graph'] == plain['call_graph']
    assert _package_projection(bom, worker) == _package_projection(plain, worker)


@pytest.mark.parametrize('text', [
    '# note\rdef caller():\r    run()\r',
    'from worker import run\ndef caller():\r    run()\n',
    'from worker import run\r\ndef caller():\n    run()\r',
    '# comment\rfrom worker import run\ndef caller():\n    run()\n',
])
def test_any_bare_cr_keeps_entire_bom_legacy_view_without_new_call_evidence(text, tmp_path, monkeypatch):
    raw = b'\xef\xbb\xbf' + text.encode('utf-8')
    actual = builder.extract_items
    views = []
    def observing_original(*args, **kwargs):
        views.append(args[2])
        return actual(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', observing_original)
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert views == [raw.decode('utf-8')]
    assert record['lines'] == text.count('\n') + 1
    assert record['call_graph']['calls'] == []
    assert not record['call_graph'].get('python_definitions')
    # Existing regex/native inventory observations are unknown; this gate
    # neither fabricates empty definitions nor fixes the old CR-only ABI.


def test_nonbom_bare_cr_handoff_is_unchanged_not_newly_certified(tmp_path, monkeypatch):
    raw = b'# note\rdef caller():\r    run()\r'
    actual = builder.extract_items
    views = []
    def observing_original(*args, **kwargs):
        views.append(args[2])
        return actual(*args, **kwargs)
    monkeypatch.setattr(builder, 'extract_items', observing_original)
    record = _record(tmp_path, 'client.py', raw, monkeypatch)
    assert views == [raw.decode('utf-8')]
    assert record['lines'] == 1
    # The preexisting non-BOM AST-vs-LF coordinate gap is not implemented or
    # qualified by this narrowly negative BOM admission correction.
