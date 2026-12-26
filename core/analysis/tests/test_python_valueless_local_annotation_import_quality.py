"""Local type-only declarations retain binding without inventing a value write."""
import copy
import hashlib
import os
from pathlib import Path
import pytest
from core.inventory import call_graph as producer
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package


@pytest.fixture(autouse=True)
def _ordinary_environment_and_optional_diagnostics():
    root = Path(__file__).resolve().parents[3]
    names = ('ANALYSIS_ANNOTATION_ROOT', 'ANALYSIS_ANNOTATION_PRODUCER_SHA', 'ANALYSIS_ANNOTATION_PACKAGE_SHA')
    values = tuple(os.environ.get(name) for name in names)
    for module, path in [(producer, 'core/inventory/call_graph.py'),
                         (package, 'core/analysis/package_callgraph.py')]:
        assert Path(module.__file__).resolve() == root / path
    if any(value is not None for value in values):
        assert all(values), 'partial or empty diagnostic pins'
        assert Path(values[0]).resolve() == root
        assert hashlib.sha256(Path(producer.__file__).read_bytes()).hexdigest() == values[1]
        assert hashlib.sha256(Path(package.__file__).read_bytes()).hexdigest() == values[2]


def _build(source):
    records = []
    raw_client = None
    for path, text in [('worker.py', 'def run():\n    return 1\n'), ('client.py', source)]:
        raw = producer.extract_call_graph_python(text).to_dict()
        restored = producer.FileCallGraph.from_dict(copy.deepcopy(raw)).to_dict()
        assert restored == raw
        if path == 'client.py':
            raw_client = raw
        records.append({'path':path, 'language':'python',
                        'items':[item.to_dict() for item in PythonExtractor().extract(path, text)],
                        'call_graph':restored})
    payload = {'files':records}
    before = copy.deepcopy(payload)
    graph = package.build_package_callgraph(payload)
    assert payload == before
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    nodes = {node.node_id:node for node in graph.nodes}
    edges = [(nodes[edge.src].name, nodes[edge.dst].file_path,
              nodes[edge.dst].name, edge.lines, edge.tier)
             for edge in graph.edges if nodes[edge.dst].file_path == 'worker.py']
    return raw_client, graph, edges


@pytest.mark.parametrize('async_prefix', ['', 'async '])
@pytest.mark.parametrize('body,call_line', [
    ('    from worker import run\n    run: object\n    run()\n', 4),
    ('    run: object\n    from worker import run\n    run()\n', 4),
    ('    from worker import run\n    run: object\n    run: str\n    run()\n', 5),
])
def test_original_producer_and_package_keep_actual_local_import_after_nonwriting_declaration(async_prefix, body, call_line):
    raw, _graph, edges = _build(async_prefix + 'def caller():\n' + body)
    assert raw['calls'] == [{'line':call_line, 'chain':['run'], 'caller':'caller'}]
    assert raw['scoped_import_calls'] == [
        {'call_index':0, 'line':call_line, 'chain':['run'], 'caller':'caller',
         'import_target':'worker.run'}]
    assert edges == [('caller', 'worker.py', 'run', (call_line,), package.TIER_RESOLVED_STATIC)]


@pytest.mark.parametrize('source', [
    'from worker import run\ndef caller():\n    run: object\n    run()\n',
    'def outer():\n    from worker import run\n    def caller():\n        run: object\n        run()\n',
    'def caller():\n    run: object\n    run()\nfrom worker import run\n',
])
def test_annotation_local_binding_still_blocks_borrowing_outer_import(source):
    raw, graph, edges = _build(source)
    assert any(call['chain'] == ['run'] for call in raw['calls'])
    assert edges == []
    assert any(site.file_path == 'client.py' and site.chain == ('run',)
               for site in graph.unresolved_calls)


@pytest.mark.parametrize('body', [
    '    from worker import run\n    run: object = replacement\n    run()\n',
    '    from worker import run\n    run: object\n    run = replacement\n    run()\n',
    '    from worker import run\n    run: object\n    del run\n    run()\n',
    '    if condition:\n        from worker import run\n    run: object\n    run()\n',
    '    from worker import run\n    run: object\n    def mutate():\n        nonlocal run\n        run = replacement\n    run()\n',
])
def test_valued_rebound_deleted_conditional_and_nonlocal_cases_remain_unresolved(body):
    raw, graph, edges = _build('def caller(replacement=None, condition=False):\n' + body)
    assert any(call['chain'] == ['run'] for call in raw['calls'])
    assert edges == []
    assert any(site.file_path == 'client.py' and site.chain == ('run',)
               for site in graph.unresolved_calls)


def test_formal_binding_policy_remains_conservative():
    source = 'def caller(run):\n    from worker import run\n    run: object\n    run()\n'
    _raw, graph, edges = _build(source)
    assert edges == []
    assert any(site.line == 4 for site in graph.unresolved_calls)


def test_type_only_annotation_call_remains_raw_uncertain_not_new_runtime_edge():
    source = 'def caller():\n    from worker import run\n    run: run()\n    run()\n'
    raw, graph, edges = _build(source)
    assert raw['calls'] == [
        {'line':3, 'chain':['run'], 'caller':'caller'},
        {'line':4, 'chain':['run'], 'caller':'caller'}]
    assert raw['scoped_import_calls'] == [
        {'call_index':0, 'line':3, 'chain':['run'], 'caller':'caller', 'import_target':''},
        {'call_index':1, 'line':4, 'chain':['run'], 'caller':'caller', 'import_target':'worker.run'}]
    assert edges == [('caller', 'worker.py', 'run', (4,), package.TIER_RESOLVED_STATIC)]
    assert any(site.line == 3 and site.chain == ('run',) for site in graph.unresolved_calls)


def test_annotation_expression_potential_writes_keep_existing_conservative_refusal():
    source = ('def caller():\n    from worker import run\n'
              '    run: (run := object)\n    run()\n')
    _raw, graph, edges = _build(source)
    assert edges == []
    assert any(site.line == 4 for site in graph.unresolved_calls)


@pytest.mark.parametrize('source', [
    'from worker import run\nrun: object\ndef caller():\n    run()\n',
    'class C:\n    from worker import run\n    run: object\n    run()\n',
    'from worker import run\ndef caller():\n    global run\n    run()\n',
])
def test_module_class_and_global_conservative_policies_unchanged(source):
    _raw, graph, edges = _build(source)
    assert edges == []
    assert any(site.chain == ('run',) for site in graph.unresolved_calls)


def test_unaffected_sibling_keeps_its_module_import_and_inner_own_import_stays_inner():
    source = ('from worker import run\ndef sibling():\n    run()\n'
              'def outer():\n    def inner():\n        from worker import run\n'
              '        run: object\n        run()\n')
    _raw, _graph, edges = _build(source)
    assert sorted(edges) == sorted([
        ('sibling', 'worker.py', 'run', (3,), package.TIER_RESOLVED_STATIC),
        ('inner', 'worker.py', 'run', (8,), package.TIER_RESOLVED_STATIC)])
