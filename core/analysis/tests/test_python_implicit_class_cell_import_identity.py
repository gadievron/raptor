"""Compiler class cells must not borrow a same-spelled module import."""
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
    names = ('ANALYSIS_CLASSCELL_ROOT', 'ANALYSIS_CLASSCELL_PRODUCER_SHA', 'ANALYSIS_CLASSCELL_PACKAGE_SHA')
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


@pytest.mark.parametrize('declaration', [
    'def caller(self):', 'async def caller(self):',
    '@staticmethod\n    def caller():',
    '@classmethod\n    def caller(cls):',
])
def test_original_producer_and_package_do_not_resolve_implicit_class_cell_as_import(declaration):
    source = ('from worker import run as __class__\nclass C:\n    '
              + declaration + '\n        __class__()\n')
    raw, graph, edges = _build(source)
    call_line = source.count('\n')
    assert raw['calls'] == [{'line':call_line, 'chain':['__class__'], 'caller':'caller'}]
    assert raw['scoped_import_calls'] == [
        {'call_index':0, 'line':call_line, 'chain':['__class__'],
         'caller':'caller', 'import_target':''}]
    assert edges == []
    assert any(site.line == call_line and site.chain == ('__class__',)
               for site in graph.unresolved_calls)


@pytest.mark.parametrize('source', [
    'from worker import run as __class__\nclass C:\n    def outer(self):\n        def inner():\n            __class__()\n',
    'from worker import run as __class__\nclass C:\n    def outer(self):\n        def middle():\n            def inner():\n                __class__()\n',
    'from worker import run as __class__\nclass Outer:\n    class Inner:\n        def caller(self):\n            __class__()\n',
    'from worker import run as __class__\ndef factory():\n    class C:\n        def caller(self):\n            __class__()\n',
])
def test_nested_named_function_and_nested_class_cell_remain_unknown_target(source):
    raw, graph, edges = _build(source)
    assert any(call['chain'] == ['__class__'] for call in raw['calls'])
    assert edges == []
    assert any(site.chain == ('__class__',) for site in graph.unresolved_calls)


@pytest.mark.parametrize('body,call_line', [
    ('        from worker import run as __class__\n        __class__()\n', 5),
    ('        from worker import run\n        __class__ = run\n        __class__()\n', 6),
])
def test_explicit_local_import_or_supported_copy_precedes_implicit_cell(body, call_line):
    source = 'from worker import run as __class__\nclass C:\n    def caller(self):\n' + body
    raw, _graph, edges = _build(source)
    assert any(row['import_target'] == 'worker.run' and row['line'] == call_line
               for row in raw['scoped_import_calls'])
    assert edges == [('C.caller', 'worker.py', 'run', (call_line,), package.TIER_RESOLVED_STATIC)]


def test_nested_function_own_import_still_binds_locally():
    source = ('from worker import run as __class__\nclass C:\n    def outer(self):\n'
              '        def inner():\n            from worker import run as __class__\n'
              '            __class__()\n')
    _raw, _graph, edges = _build(source)
    assert edges == [('inner', 'worker.py', 'run', (6,), package.TIER_RESOLVED_STATIC)]


def test_module_and_ordinary_function_aliases_keep_supported_exact_import():
    source = ('from worker import run as __class__\n__class__()\n'
              'def caller():\n    __class__()\n')
    _raw, _graph, edges = _build(source)
    assert sorted(edges) == sorted([
        ('<module>', 'worker.py', 'run', (2,), package.TIER_RESOLVED_STATIC),
        ('caller', 'worker.py', 'run', (4,), package.TIER_RESOLVED_STATIC)])


@pytest.mark.parametrize('source', [
    'from worker import run as __class__\nclass C:\n    __class__()\n',
    'from worker import run as __class__\nclass C:\n    def caller(self, __class__):\n        __class__()\n',
    'from worker import run as __class__\nclass C:\n    def caller(self):\n        global __class__\n        __class__()\n',
    'from worker import run as __class__\nclass C:\n    def caller(self, default=__class__()):\n        pass\n',
    'from worker import run as __class__\nclass C:\n    def caller(self):\n        __class__ = replacement\n        __class__()\n',
])
def test_existing_class_body_parameter_global_header_and_rebound_unknowns_are_preserved(source):
    raw, graph, edges = _build(source)
    assert any(call['chain'] == ['__class__'] for call in raw['calls'])
    assert edges == []
    assert any(site.chain == ('__class__',) for site in graph.unresolved_calls)


def test_plain_imported_name_in_method_has_no_implicit_cell_veto():
    source = 'from worker import run\nclass C:\n    def caller(self):\n        run()\n'
    _raw, _graph, edges = _build(source)
    assert edges == [('C.caller', 'worker.py', 'run', (4,), package.TIER_RESOLVED_STATIC)]
