"""A prior class-body def blocks a wrong module-callee fallback, without exact C binding."""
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
    pins = tuple(os.environ.get(key) for key in ('ANALYSIS_CLASS_BODY_ROOT', 'ANALYSIS_CLASS_BODY_CG_SHA256'))
    if any(value is not None for value in pins):
        assert all(pins), 'partial class-body diagnostics'
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(actual.read_bytes()).hexdigest() == pins[1]


def _build(source):
    raw = producer.extract_call_graph_python(source).to_dict()
    assert producer.FileCallGraph.from_dict(copy.deepcopy(raw)).to_dict() == raw
    payload = {'files': [{'path': 'client.py', 'language': 'python',
        'items': [item.to_dict() for item in PythonExtractor().extract('client.py', source)],
        'call_graph': raw}]}
    before = copy.deepcopy(payload)
    graph = package.build_package_callgraph(payload)
    assert payload == before
    assert package.PackageCallGraph.from_dict(graph.to_dict()).edges == graph.edges
    nodes = {node.node_id: node for node in graph.nodes}
    edges = [(nodes[edge.src].name, nodes[edge.dst].name, edge.lines, edge.tier) for edge in graph.edges]
    return raw, graph, edges


def test_direct_class_body_call_after_unique_method_is_not_module_helper_edge():
    source = ('def helper():\n    return 1\ndef outer():\n    class C:\n'
              '        def helper():\n            return 2\n        helper()\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line': 7, 'chain': ['helper'], 'caller': 'outer'}]
    # Observe the actual public-package behavior before checking the new fact.
    assert edges == [], graph.to_dict()
    assert raw['scoped_import_calls'] == [{'call_index': 0, 'line': 7,
        'chain': ['helper'], 'caller': 'outer', 'import_target': ''}]
    assert any(site.file_path == 'client.py' and site.line == 7
               and site.chain == ('helper',) for site in graph.unresolved_calls)


def test_call_before_method_binding_retains_outer_lookup():
    source = ('def helper():\n    return 1\ndef outer():\n    class C:\n'
              '        helper()\n        def helper():\n            return 2\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line': 5, 'chain': ['helper'], 'caller': 'outer'}]
    assert not raw.get('scoped_import_calls')
    assert edges == [('outer', 'helper', (5,), package.TIER_RESOLVED_STATIC)]


def test_ordinary_method_body_skips_class_value_namespace():
    source = ('def helper():\n    return 1\nclass C:\n'
              '    def helper():\n        return 2\n'
              '    def method(self):\n        helper()\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line': 7, 'chain': ['helper'], 'caller': 'method'}]
    assert not raw.get('scoped_import_calls')
    assert edges == [('C.method', 'helper', (7,), package.TIER_RESOLVED_STATIC)]


def test_own_default_before_binding_preserves_existing_header_observation():
    source = ('def helper():\n    return 1\nclass C:\n'
              '    def helper(value=helper()):\n        return value\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line': 4, 'chain': ['helper'], 'caller': 'helper'}]
    assert not raw.get('scoped_import_calls')
    # The inherited named-header caller limitation is not fixed or certified;
    # only the actual old global callee route is retained here.
    assert edges == [('C.helper', 'helper', (4,), package.TIER_RESOLVED_STATIC)]


@pytest.mark.parametrize('header', ['class C(helper()):', 'class C(metaclass=helper()):'])
def test_class_base_and_keyword_calls_remain_outer(header):
    source = ('def helper():\n    return type\ndef outer():\n    ' + header + '\n'
              '        def helper():\n            return 2\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line': 4, 'chain': ['helper'], 'caller': 'outer'}]
    assert not raw.get('scoped_import_calls')
    assert edges == [('outer', 'helper', (4,), package.TIER_RESOLVED_STATIC)]


def test_class_decorator_expression_retains_outer_observation():
    source = ('def helper():\n    return lambda cls: cls\ndef outer():\n'
              '    @helper()\n    class C:\n        def helper():\n            return 2\n')
    raw, graph, edges = _build(source)
    assert raw['calls'] == [{'line': 4, 'chain': ['helper'], 'caller': 'outer'}]
    assert not raw.get('scoped_import_calls')
    assert any(edge[0] == 'outer' and edge[1] == 'helper' and edge[2] == (4,) for edge in edges)


@pytest.mark.parametrize('prefix', ['value = 1\n', 'del helper\n',
    'if flag:\n            pass\n', 'class Nested:\n            pass\n'])
def test_uncertain_class_prefix_does_not_gain_new_authority(prefix):
    # Source can be runtime-dependent/exceptional; no full binding or runtime
    # feasibility claim. The closed direct-prefix feature must remain absent.
    source = ('def helper():\n    return 1\ndef outer(flag):\n    class C:\n'
              '        def helper():\n            return 2\n        '
              + prefix + '        helper()\n')
    raw, graph, edges = _build(source)
    assert not raw.get('scoped_import_calls')
