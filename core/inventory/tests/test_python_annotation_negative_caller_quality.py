"""Annotation lexical observations do not become named-body execution edges."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import call_graph as producer
from core.inventory.extractors import PythonExtractor
from core.analysis import package_callgraph as package


@pytest.fixture(autouse=True)
def _origins():
    root = Path(__file__).resolve().parents[3]
    actual = Path(producer.__file__).resolve()
    assert actual == root / 'core/inventory/call_graph.py'
    assert Path(package.__file__).resolve() == root / 'core/analysis/package_callgraph.py'
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_ANNOTATION_ROOT', 'ANALYSIS_ANNOTATION_CG_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial annotation diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _build(source):
    raw = producer.extract_call_graph_python(source).to_dict()
    assert producer.FileCallGraph.from_dict(copy.deepcopy(raw)).to_dict() == raw
    records = []
    for path, text in [('client.py', source), ('worker.py', 'def run():\n    return int\n')]:
        facts = raw if path == 'client.py' else producer.extract_call_graph_python(text).to_dict()
        records.append({'path': path, 'language': 'python',
                        'items': [item.to_dict() for item in PythonExtractor().extract(path, text)],
                        'call_graph': facts})
    inventory = {'files': records}
    before = copy.deepcopy(inventory)
    graph = package.build_package_callgraph(inventory)
    assert inventory == before
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    nodes = {node.node_id: node for node in graph.nodes}
    edges = [(nodes[edge.src].name, nodes[edge.dst].file_path,
              nodes[edge.dst].name, edge.lines, edge.tier) for edge in graph.edges]
    return raw, graph, edges


@pytest.mark.parametrize('definition', [
    'def consumer(arg: helper()):\n    pass\n',
    'def consumer() -> helper():\n    pass\n',
    'def consumer():\n    value: helper()\n',
    'value: helper()\n',
    'def consumer[T: helper()]():\n    pass\n',
])
def test_lazy_or_nonbody_annotation_call_keeps_raw_site_but_no_samefile_edge(definition):
    source = 'from __future__ import annotations\ndef helper():\n    return int\n' + definition
    raw, graph, edges = _build(source)
    calls = [call for call in raw['calls'] if call['chain'] == ['helper']]
    assert len(calls) == 1
    call = calls[0]
    assert call['line'] == (5 if definition.startswith('def consumer():') else 4)
    rows = [row for row in raw['scoped_import_calls'] if row['chain'] == ['helper']]
    assert len(rows) == 1 and rows[0]['import_target'] == ''
    assert rows[0]['line'] == call['line'] and rows[0]['call_index'] == 0
    assert edges == []
    assert any(site.file_path == 'client.py' and site.line == call['line']
               and site.chain == ('helper',) for site in graph.unresolved_calls)


def test_imported_annotation_remains_unknown_under_existing_header_frame_guard():
    raw, graph, edges = _build('from __future__ import annotations\nfrom worker import run\ndef consumer(arg: run()):\n    pass\n')
    assert raw['calls'] == [{'line': 3, 'chain': ['run'], 'caller': 'consumer'}]
    assert raw['scoped_import_calls'][0]['import_target'] == ''
    assert edges == []


def test_eager_annotation_value_and_direct_body_calls_keep_their_edges():
    raw, graph, edges = _build('from __future__ import annotations\ndef helper():\n    return int\ndef consumer():\n    value: helper() = helper()\n    helper()\n')
    assert [call['line'] for call in raw['calls']] == [5, 5, 6]
    assert [row['call_index'] for row in raw['scoped_import_calls']] == [0]
    assert raw['scoped_import_calls'][0]['import_target'] == ''
    assert edges == [('consumer', 'client.py', 'helper', (5, 6), package.TIER_RESOLVED_STATIC)]


def test_module_default_and_decorator_eager_neighbors_are_not_reclassified():
    source = ('def helper():\n    return int\n'
              'value = helper()\n'
              'def consumer(arg=helper()):\n    helper()\n')
    raw, graph, edges = _build(source)
    # The inherited default caller limitation is intentionally not corrected:
    # raw default remains consumer, no new modulecaller/exactness claim.
    assert raw['calls'] == [{'line': 3, 'chain': ['helper']},
                            {'line': 4, 'chain': ['helper'], 'caller': 'consumer'},
                            {'line': 5, 'chain': ['helper'], 'caller': 'consumer'}]
    assert not raw.get('scoped_import_calls')
    assert any(edge[0] == 'consumer' and edge[3] == (4, 5) for edge in edges)


@pytest.mark.parametrize('definition', [
    'def outer():\n    class C[T: helper()]:\n        pass\n',
    'def outer():\n    class C[*Ts = helper()]:\n        pass\n',
    'def outer():\n    class C[**P = helper()]:\n        pass\n',
])
def test_nested_class_type_parameter_calls_are_not_outer_body_edges(definition):
    raw, graph, edges = _build('def helper():\n    return ()\n' + definition)
    assert raw['calls'] == [{'line': 4, 'chain': ['helper'], 'caller': 'outer'}]
    assert raw['scoped_import_calls'] == [{'call_index': 0, 'line': 4,
        'chain': ['helper'], 'caller': 'outer', 'import_target': ''}]
    assert edges == []
    assert any(site.line == 4 and site.chain == ('helper',) for site in graph.unresolved_calls)


def test_class_base_is_eager_while_its_type_parameter_bound_is_not_body_owned():
    raw, graph, edges = _build('def helper():\n    return object\ndef outer():\n'
        '    class C[T: helper()](helper()):\n        pass\n')
    assert raw['calls'] == [{'line': 4, 'chain': ['helper'], 'caller': 'outer'},
                            {'line': 4, 'chain': ['helper'], 'caller': 'outer'}]
    assert raw['scoped_import_calls'] == [{'call_index': 1, 'line': 4,
        'chain': ['helper'], 'caller': 'outer', 'import_target': ''}]
    assert edges == [('outer', 'client.py', 'helper', (4,), package.TIER_RESOLVED_STATIC)]


def test_class_keyword_evaluation_keeps_existing_eager_route():
    raw, graph, edges = _build('def helper():\n    return int\ndef meta():\n    return type\n'
        'def outer():\n    class C[T: helper()](metaclass=meta()):\n        pass\n')
    assert raw['calls'] == [{'line': 6, 'chain': ['meta'], 'caller': 'outer'},
                            {'line': 6, 'chain': ['helper'], 'caller': 'outer'}]
    assert raw['scoped_import_calls'] == [{'call_index': 1, 'line': 6,
        'chain': ['helper'], 'caller': 'outer', 'import_target': ''}]
    assert edges == [('outer', 'client.py', 'meta', (6,), package.TIER_RESOLVED_STATIC)]
