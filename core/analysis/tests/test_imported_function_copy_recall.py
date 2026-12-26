"""One cause: a local Name copy can retain an imported function identity."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as inventory
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package

_PIN_NAMES = ('ANALYSIS_FUNCTION_COPY_ROOT', 'ANALYSIS_FUNCTION_COPY_PRODUCER_SHA',
              'ANALYSIS_FUNCTION_COPY_CONSUMER_SHA')


def _assert_original_origins():
    root = Path(__file__).resolve().parents[3]
    actual = [Path(m.__file__).resolve() for m in (inventory, package)]
    assert actual == [root / 'core/inventory/call_graph.py',
                      root / 'core/analysis/package_callgraph.py']
    pins = tuple(os.environ.get(key) for key in _PIN_NAMES)
    if any(value is not None for value in pins):
        assert all(pins), 'partial or empty function-copy diagnostic pins'
        assert Path(pins[0]).resolve() == root
        assert [hashlib.sha256(p.read_bytes()).hexdigest() for p in actual] == list(pins[1:])


@pytest.fixture(autouse=True)
def _original_production_origin():
    _assert_original_origins()


def _build(body='from pkg.worker import run\ncallback = run\ncallback()', *, signature='replacement=None, condition=False', main=None, worker='def run(): pass\n', wire_edit=None, items_edit=None):
    source = ('def caller(' + signature + '):\n' + '\n'.join('    ' + line for line in body.splitlines()) + '\n' if main is None else main)
    files = []
    raw_main = None
    for path, text in [('pkg/main.py', source), ('pkg/worker.py', worker)]:
        raw = inventory.extract_call_graph_python(text)
        wire = raw.to_dict()
        assert inventory.FileCallGraph.from_dict(wire).to_dict() == wire
        items = [item.to_dict() for item in PythonExtractor().extract(path, text)]
        if path == 'pkg/main.py':
            raw_main = raw
            if wire_edit:
                wire_edit(wire)
            if items_edit:
                items_edit(items)
        files.append({'path': path, 'language': 'python', 'items': items, 'call_graph': wire})
    payload = {'files': files}
    original = copy.deepcopy(payload)
    graph = package.build_package_callgraph(payload)
    assert payload == original
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    return raw_main, graph


def _site(raw, root='callback'):
    sites = [call for call in raw.calls if call.chain == [root] and call.caller == 'caller']
    assert len(sites) == 1, 'fixture needs one actual caller site'
    return sites[0]


def _edges(graph, line):
    nodes = {node.node_id: node for node in graph.nodes}
    callers = [n for n in graph.nodes if n.file_path == 'pkg/main.py' and n.name == 'caller']
    assert len(callers) == 1
    assert any(n.file_path == 'pkg/worker.py' and n.kind == 'function' for n in graph.nodes)
    return [(nodes[e.dst].name, e.tier, e.kind, e.lines) for e in graph.edges if e.src == callers[0].node_id and nodes[e.dst].file_path == 'pkg/worker.py' and line in e.lines]


@pytest.mark.parametrize('body', [
    'from pkg.worker import run\ncallback = run\ncallback()',
    'from pkg.worker import run as source\ncallback = source\ncallback()',
    'from pkg.worker import run; callback = run; callback()',
])
def test_original_package_api_recovers_local_imported_function_copy(body):
    raw, graph = _build(body)
    site = _site(raw)
    assert _edges(graph, site.line) == [('run', 'resolved_static', 'call', (site.line,))]
    row = next(row for row in raw.scoped_import_calls if row['line'] == site.line)
    assert row['binding_kind'] == 'function_copy'
    assert row['import_target'] == 'pkg.worker.run'
    assert raw.scoped_import_receipt['version'] == 2
    assert site.chain == ['callback']


@pytest.mark.parametrize('body', [
    'from pkg.worker import run\ncallback = run\ncallback = replacement\ncallback()',
    'from pkg.worker import run\ncallback = run\ndel callback\ncallback()',
    'from pkg.worker import run\nif condition:\n    callback = run\ncallback()',
    'from pkg.worker import run\ncallback = run\nif condition:\n    callback = replacement\ncallback()',
    'from pkg.worker import run\ncallback = run\nrun = replacement\ncallback()',
    'from pkg.worker import run\ncallback = run\nfrom pkg.other import *\ncallback()',
    'from pkg.worker import run\ncallback()\ncallback = run',
    'callback = run\nfrom pkg.worker import run\ncallback()',
    'from pkg.worker import run\ncallback = run\ncallback = run\ncallback()',
    'from pkg.worker import run\ncallback = run\ndef inner(value=(callback := replacement)): pass\ncallback()',
    'from pkg.worker import run\ncallback = run\nasync def inner(*, value=(callback := replacement)): pass\ncallback()',
    'from pkg.worker import run\ncallback = run\ndef inner():\n    nonlocal callback\n    callback = replacement\ninner()\ncallback()',
    'from pkg.worker import run\ncallback = run\ndef inner():\n    nonlocal run\n    run = replacement\ninner()\ncallback()',
    'global callback\nfrom pkg.worker import run\ncallback = run\ncallback()',
    'from pkg.worker import run\ncallback = run\nexec("pass")\ncallback()',
])
def test_order_rebinding_conditional_and_eager_header_writes_remain_unknown(body):
    raw, graph = _build(body)
    assert _edges(graph, _site(raw).line) == []


@pytest.mark.parametrize('signature', ['callback=None', 'callback=None, /', '*callback', '*, callback=None'])
def test_parameter_collision_is_not_a_single_local_copy_binding(signature):
    raw, graph = _build(signature=signature)
    assert _edges(graph, _site(raw).line) == []


@pytest.mark.parametrize('tail', [
    'def inner():\n    callback = replacement\ncallback()',
    'def inner(value=replacement):\n    callback = replacement\ncallback()',
    'async def inner():\n    callback = replacement\ncallback()',
])
def test_dormant_nested_body_local_shadow_does_not_rebind_outer_copy(tail):
    raw, graph = _build('from pkg.worker import run\ncallback = run\n' + tail)
    site = _site(raw)
    assert _edges(graph, site.line) == [('run', 'resolved_static', 'call', (site.line,))]


@pytest.mark.parametrize('tail', [
    'def inner(value=callback()): pass',
    'async def inner(*, value=callback()): pass',
    'lazy = lambda: callback()',
    'lazy = (callback() for item in ())',
    'def inner():\n    callback()',
])
def test_unproved_header_and_deferred_context_does_not_promote_copy(tail):
    raw, graph = _build('from pkg.worker import run\ncallback = run\n' + tail)
    sites = [site for site in raw.calls if site.chain == ['callback']]
    assert len(sites) == 1
    targets = {n.node_id for n in graph.nodes if n.file_path == 'pkg/worker.py'}
    assert not [e for e in graph.edges if e.dst in targets and sites[0].line in e.lines]


@pytest.mark.parametrize('worker', [
    'class run:\n def __init__(self): pass\n',
    'def run(): pass\nclass run:\n def __init__(self): pass\n',
    'class run:\n def __init__(self): pass\ndef run(): pass\n',
    'def run(): pass\ndef run(): pass\n',
    'if condition:\n def run(): pass\nelse:\n def run(): pass\n',
])
def test_copy_targets_require_one_source_function_and_no_class_identity(worker):
    raw, graph = _build(worker=worker)
    assert _edges(graph, _site(raw).line) == []


def test_imported_module_copy_is_not_function_inside_that_module():
    raw, graph = _build('from pkg import worker as run\ncallback = run\ncallback()')
    assert _edges(graph, _site(raw).line) == []


def test_ordinary_direct_import_constructor_keeps_existing_resolution():
    raw, graph = _build('from pkg.worker import run\nrun()', worker='class run:\n def __init__(self): pass\n')
    site = _site(raw, 'run')
    assert _edges(graph, site.line) == [('run.__init__', 'resolved_convention', 'constructor', (site.line,))]
    assert raw.scoped_import_receipt['version'] == 1
    assert all('binding_kind' not in row for row in raw.scoped_import_calls)


def test_other_scope_direct_constructor_import_with_copy_spelling_is_unchanged():
    main = ('def caller():\n from pkg.worker import run as callback\n callback()\n'
            'def other():\n from pkg.worker import run\n callback = run\n callback()\n')
    raw, graph = _build(main=main, worker='class run:\n def __init__(self): pass\n')
    site = _site(raw)
    assert _edges(graph, site.line) == [('run.__init__', 'resolved_convention', 'constructor', (site.line,))]
    rows = {row['caller']: row for row in raw.scoped_import_calls}
    assert rows['caller']['binding_kind'] == 'import'
    assert rows['other']['binding_kind'] == 'function_copy'


def test_plain_imported_function_keeps_v1_default_wire():
    raw, graph = _build('from pkg.worker import run\nrun()')
    site = _site(raw, 'run')
    assert _edges(graph, site.line) == [('run', 'resolved_static', 'call', (site.line,))]
    assert raw.scoped_import_receipt == {'version': 1, 'count': 1}
    assert raw.scoped_import_calls == [{'call_index': 0, 'line': site.line,
        'chain': ['run'], 'caller': 'caller', 'import_target': 'pkg.worker.run'}]


@pytest.mark.parametrize('mutation', [
    'receipt_missing', 'rows_missing', 'receipt_version', 'receipt_count', 'copy_count_missing',
    'copy_count_zero', 'copy_count_bool', 'kind_missing', 'kind_bool', 'kind_unknown',
    'row_extra', 'target_missing', 'relative_target', 'kind_to_import',
])
def test_partial_v2_fact_loss_is_sticky_unknown(mutation):
    def edit(wire):
        receipt, rows = wire['scoped_import_receipt'], wire['scoped_import_calls']
        if mutation == 'receipt_missing':
            del wire['scoped_import_receipt']
        elif mutation == 'rows_missing':
            del wire['scoped_import_calls']
        elif mutation == 'receipt_version':
            receipt['version'] = 1
        elif mutation == 'receipt_count':
            receipt['count'] += 1
        elif mutation == 'copy_count_missing':
            del receipt['copy_count']
        elif mutation == 'copy_count_zero':
            receipt['copy_count'] = 0
        elif mutation == 'copy_count_bool':
            receipt['copy_count'] = True
        elif mutation == 'kind_missing':
            rows[0].pop('binding_kind', None)
        elif mutation == 'kind_bool':
            rows[0]['binding_kind'] = True
        elif mutation == 'kind_unknown':
            rows[0]['binding_kind'] = 'constructor_copy'
        elif mutation == 'row_extra':
            rows[0]['unused'] = True
        elif mutation == 'target_missing':
            rows[0].pop('import_target', None)
        elif mutation == 'relative_target':
            rows[0]['import_target'] = '.worker.run'
        elif mutation == 'kind_to_import':
            rows[0]['binding_kind'] = 'import'
        normal = inventory.FileCallGraph.from_dict(wire).to_dict()
        assert normal.get('scoped_import_loss') is True
        wire.clear()
        wire.update(normal)
    raw, graph = _build(wire_edit=edit)
    assert _edges(graph, _site(raw).line) == []


@pytest.mark.parametrize('mutation', ['line', 'chain', 'caller', 'index', 'duplicate'])
def test_v2_row_identity_must_match_raw_call(mutation):
    def edit(wire):
        row = wire['scoped_import_calls'][0]
        if mutation == 'line':
            row['line'] += 1
        elif mutation == 'chain':
            row['chain'] = ['other']
        elif mutation == 'caller':
            row['caller'] = 'other'
        elif mutation == 'index':
            row['call_index'] = 1
        elif mutation == 'duplicate':
            wire['scoped_import_calls'].append(copy.deepcopy(row))
            wire['scoped_import_receipt']['count'] = 2
            wire['scoped_import_receipt']['copy_count'] = 2
        normal = inventory.FileCallGraph.from_dict(wire).to_dict()
        assert normal.get('scoped_import_loss') is True
        wire.clear()
        wire.update(normal)
    raw, graph = _build(wire_edit=edit)
    assert _edges(graph, _site(raw).line) == []


@pytest.mark.parametrize('value', [None, True, 0, '2'])
def test_unproven_original_caller_span_never_emits_copy_edge(value):
    def edit(items):
        for item in items:
            if item.get('name') == 'caller':
                item['line_end'] = value
    raw, graph = _build(items_edit=edit)
    assert _edges(graph, _site(raw).line) == []


def test_private_v2_extra_storage_is_charged():
    raw, _graph = _build()
    legacy = copy.deepcopy(raw.to_dict())
    for row in legacy['scoped_import_calls']:
        row.pop('binding_kind')
    legacy['scoped_import_receipt'] = {'version': 1, 'count': len(legacy['scoped_import_calls'])}
    old = inventory.FileCallGraph.from_dict(legacy)
    import sys
    extra = sum(sys.getsizeof(value) for value in ('binding_kind', 'function_copy', 'copy_count', 1))
    assert inventory._estimate_call_graph_bytes(raw) - inventory._estimate_call_graph_bytes(old) >= extra


def test_row_cap_is_not_an_uncapped_lucky_copy_fact(monkeypatch):
    with monkeypatch.context() as scoped:
        scoped.setattr(inventory, '_SCOPED_IMPORT_CALL_CAP', 1)
        raw, graph = _build('from pkg.worker import run\ncallback = run\ncallback()\ncallback()')
    assert raw.scoped_import_loss
    assert not [e for e in graph.edges if e.tier == 'resolved_static']


def test_generic_collection_needs_no_task_only_diagnostic_environment(monkeypatch):
    with monkeypatch.context() as scoped:
        for name in _PIN_NAMES:
            scoped.delenv(name, raising=False)
        _assert_original_origins()


def test_partial_diagnostic_pins_fail(monkeypatch):
    with monkeypatch.context() as scoped:
        for name in _PIN_NAMES:
            scoped.delenv(name, raising=False)
        scoped.setenv(_PIN_NAMES[0], str(Path(__file__).resolve().parents[3]))
        with pytest.raises(AssertionError, match='partial or empty'):
            _assert_original_origins()


@pytest.mark.parametrize('worker', [
    'def run(): pass\nrun = other\n',
    'def decorator(function): return function\n@decorator\ndef run(): pass\n',
])
def test_retained_static_definition_contract_is_not_runtime_export_authentication(worker):
    direct, direct_graph = _build('from pkg.worker import run\nrun()', worker=worker)
    copied, copied_graph = _build(worker=worker)
    direct_line = _site(direct, 'run').line
    copied_line = _site(copied).line
    # Original direct-import machinery binds a source definition. A later
    # module assignment/decorator is not authenticated as preserving runtime identity.
    direct_targets = [(n, t, k) for n, t, k, _ in _edges(direct_graph, direct_line)]
    copy_targets = [(n, t, k) for n, t, k, _ in _edges(copied_graph, copied_line)]
    assert direct_targets == [('run', 'resolved_static', 'call')]
    assert copy_targets == direct_targets


@pytest.mark.parametrize('body,signature', [
    ('from pkg.worker import run\ndef run(): pass\ncallback = run\ncallback()',
     'replacement=None, condition=False'),
    ('from pkg.worker import run\nasync def run(): pass\ncallback = run\ncallback()',
     'replacement=None, condition=False'),
    ('from pkg.worker import run\nif condition:\n    def run(): pass\ncallback = run\ncallback()',
     'replacement=None, condition=False'),
    ('from pkg.worker import run\nclass run:\n    pass\ncallback = run\ncallback()',
     'replacement=None, condition=False'),
    ('def run(): pass\nfrom pkg.worker import run\ncallback = run\ncallback()',
     'replacement=None, condition=False'),
    ('from pkg.worker import run\ncallback = run\ncallback()',
     'run=None, replacement=None, condition=False'),
])
def test_source_import_binding_must_be_unique_not_only_destination(body, signature):
    raw, graph = _build(body, signature=signature)
    site = _site(raw)
    # The source import has an additional def/class/parameter binding. Even
    # an import ordered after a def is outside this single-binding proof.
    assert _edges(graph, site.line) == []
    assert not any(row.get('binding_kind') == 'function_copy'
                   for row in raw.scoped_import_calls if row['line'] == site.line)


@pytest.mark.parametrize('inner', [
    'def inner():\n    run = replacement',
    'def inner():\n    from pkg.other import run',
])
def test_nested_local_source_shadow_does_not_rebind_outer_import(inner):
    raw, graph = _build('from pkg.worker import run\ncallback = run\n' + inner + '\ncallback()')
    site = _site(raw)
    assert _edges(graph, site.line) == [('run', 'resolved_static', 'call', (site.line,))]


@pytest.mark.parametrize('header', [
    'def inner(value=(run := replacement)): pass',
    'async def inner(*, value=(run := replacement)): pass',
])
def test_eager_header_rebinding_of_copy_source_remains_unknown(header):
    raw, graph = _build('from pkg.worker import run\n' + header + '\ncallback = run\ncallback()')
    assert _edges(graph, _site(raw).line) == []
