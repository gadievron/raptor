"""TypeAlias lazy code preserves raw observations without exact enclosing edges."""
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
    names = ('ANALYSIS_TYPEALIAS_ROOT', 'ANALYSIS_TYPEALIAS_PRODUCER_SHA', 'ANALYSIS_TYPEALIAS_PACKAGE_SHA')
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
             for edge in graph.edges]
    return raw_client, graph, edges


@pytest.mark.parametrize('async_prefix', ['', 'async '])
@pytest.mark.parametrize('ending', ['return Alias', 'return Alias.__value__'])
def test_original_import_rhs_observation_is_not_exact_enclosing_body_call(async_prefix, ending):
    source = ('from worker import run\n' + async_prefix + 'def outer():\n'
              '    type Alias = run()\n    ' + ending + '\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line':3, 'chain':['run'], 'caller':'outer'}]
    assert raw['scoped_import_calls'] == [
        {'call_index':0, 'line':3, 'chain':['run'], 'caller':'outer', 'import_target':''}]
    assert edges == []
    assert any(site.file_path == 'client.py' and site.line == 3 and site.chain == ('run',)
               for site in graph.unresolved_calls)


def test_samefile_bare_callee_cannot_bypass_through_fallback_without_import_names():
    source = ('def local():\n    return 1\ndef outer():\n'
              '    type Alias = local()\n    return Alias\n')
    raw, graph, edges = _build(source)
    assert raw['imports'] == {}
    assert raw['calls'] == [{'line':4, 'chain':['local'], 'caller':'outer'}]
    assert raw['scoped_import_calls'] == [
        {'call_index':0, 'line':4, 'chain':['local'], 'caller':'outer', 'import_target':''}]
    assert edges == []
    assert any(site.line == 4 and site.chain == ('local',) for site in graph.unresolved_calls)


@pytest.mark.parametrize('source,line,caller', [
    ('from worker import run\ntype Alias = run()\n', 2, None),
    ('from worker import run\ndef outer():\n    def inner():\n'
     '        type Alias = run()\n        return Alias\n', 4, 'inner'),
    ('from worker import run\nclass C:\n    def outer(self):\n'
     '        type Alias = run()\n        return Alias\n', 4, 'outer'),
])
def test_unused_module_nested_and_method_alias_rhs_remains_explicitly_unknown(source, line, caller):
    raw, graph, edges = _build(source)
    expected = {'line':line, 'chain':['run']}
    if caller is not None:
        expected['caller'] = caller
    assert raw['calls'] == [expected]
    assert edges == []
    assert any(site.line == line and site.chain == ('run',) for site in graph.unresolved_calls)


def test_rhs_immediately_invoked_lambda_defaults_remain_lazy_with_whole_alias():
    source = ('from worker import run\ndef outer():\n'
              '    type Alias = (lambda value=run(): value)()\n    return Alias\n')
    raw, graph, edges = _build(source)
    # The outer anonymous call has no static name chain in the old protocol.
    # Its named default call remains the same raw site, not a new body edge.
    assert raw['calls'] == [{'line':3, 'chain':['run'], 'caller':'outer'}]
    assert raw['scoped_import_calls'][0]['import_target'] == ''
    assert edges == []
    assert any(site.line == 3 and site.chain == ('run',) for site in graph.unresolved_calls)


def test_alias_type_parameter_bound_default_value_keep_generic_observation_order():
    source = ('from worker import run as Bound, run as Default, run as Value\n'
              'def outer():\n    type Alias[T: Bound() = Default()] = Value()\n'
              '    return Alias\n')
    raw, graph, edges = _build(source)
    assert [(call['line'], call['chain'], call['caller']) for call in raw['calls']] == [
        (3, ['Bound'], 'outer'), (3, ['Default'], 'outer'), (3, ['Value'], 'outer')]
    assert [row['call_index'] for row in raw['scoped_import_calls']] == [0,1,2]
    assert all(row['import_target'] == '' for row in raw['scoped_import_calls'])
    assert edges == []
    assert {site.chain for site in graph.unresolved_calls if site.line == 3} == {
        ('Bound',), ('Default',), ('Value',)}


def test_alias_type_parameter_spelling_does_not_borrow_outer_import_identity():
    source = ('from worker import run\ndef outer():\n'
              '    type Alias[run] = run()\n    return Alias\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line':3, 'chain':['run'], 'caller':'outer'}]
    assert edges == []
    assert any(site.line == 3 and site.chain == ('run',) for site in graph.unresolved_calls)


def test_eager_ordinary_neighbor_and_existing_header_refusal_are_preserved():
    source = ('from worker import run\ndef outer(default=run()):\n'
              '    type Alias = run()\n    run()\n    return Alias\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [
        {'line':2, 'chain':['run'], 'caller':'outer',
         'python_eager_default_import':'worker.run'},
        {'line':3, 'chain':['run'], 'caller':'outer'},
        {'line':4, 'chain':['run'], 'caller':'outer'}]
    assert [(row['line'], row['import_target']) for row in raw['scoped_import_calls']] == [
        (2,''), (3,''), (4,'worker.run')]
    assert edges == [('outer','worker.py','run',(4,),package.TIER_RESOLVED_STATIC)]
    assert {site.line for site in graph.unresolved_calls if site.chain == ('run',)} == {2,3}


def test_module_and_samefile_eager_calls_keep_exact_edges_next_to_lazy_alias():
    source = ('def local():\n    return 1\ndef outer():\n'
              '    type Alias = local()\n    local()\n    return Alias\n')
    _raw, graph, edges = _build(source)
    assert edges == [('outer','client.py','local',(5,),package.TIER_RESOLVED_STATIC)]
    assert any(site.line == 4 and site.chain == ('local',) for site in graph.unresolved_calls)
    source = 'from worker import run\ntype Alias = run()\nrun()\n'
    _raw, graph, edges = _build(source)
    assert edges == [('<module>','worker.py','run',(3,),package.TIER_RESOLVED_STATIC)]
    assert any(site.line == 2 and site.chain == ('run',) for site in graph.unresolved_calls)


def test_scoped_row_budget_loss_does_not_invent_static_alias_target(monkeypatch):
    monkeypatch.setattr(producer, '_SCOPED_IMPORT_CALL_CAP', 1)
    source = ('from worker import run\ndef outer():\n'
              '    type Alias = (run(), run())\n    return Alias\n')
    raw, graph, edges = _build(source)
    assert len(raw['calls']) == 2
    assert raw['scoped_import_loss'] is True
    assert edges == []
    assert any(site.line == 3 and site.chain == ('run',) for site in graph.unresolved_calls)
