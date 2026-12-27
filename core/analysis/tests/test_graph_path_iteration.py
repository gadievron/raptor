"""Bounded simple call paths retain explicit count and depth obligations."""
import ast

import pytest

from core.analysis.reachability import (
    InternalFunction,
    all_paths,
    shortest_path,
)
from core.inventory.call_graph import extract_call_graph_python
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def owned_caches():
    with isolated_reachability_caches():
        yield


def inventory(edges):
    source = ''.join('def ' + name + '():\n'
                     + (''.join('    ' + child + '()\n' for child in children)
                        if children else '    pass\n')
                     for name, children in edges.items())
    parsed = ast.parse(source)
    items = [{'name': node.name, 'kind': 'function', 'line_start': node.lineno,
              'line_end': node.end_lineno} for node in parsed.body]
    functions = {item['name']: InternalFunction('pkg/graph.py', item['name'], item['line_start'])
                 for item in items}
    result = {'files': [{'path': 'pkg/graph.py', 'language': 'python', 'items': items,
                         'call_graph': extract_call_graph_python(source).to_dict()}]}
    return result, functions


def test_requested_long_simple_path_does_not_depend_on_python_recursion():
    hops = 1100
    edges = {f'f{i}': [f'f{i + 1}'] if i < hops else [] for i in range(hops + 1)}
    inv, functions = inventory(edges)
    expected = tuple(functions[f'f{i}'] for i in range(hops + 1))
    assert shortest_path(inv, functions['f0'], functions[f'f{hops}'], max_depth=hops) == expected
    assert all_paths(inv, functions['f0'], functions[f'f{hops}'], max_depth=hops) == (expected,)


def test_explicit_zero_path_count_also_bounds_a_zero_hop_witness():
    inv, functions = inventory({'entry': []})
    assert all_paths(inv, functions['entry'], functions['entry'], max_paths=0) == ()


def test_zero_hop_witness_remains_valid_with_positive_path_count():
    inv, functions = inventory({'entry': []})
    assert all_paths(inv, functions['entry'], functions['entry'], max_paths=1, max_depth=0) == ((functions['entry'],),)


def test_zero_count_for_distinct_endpoints_keeps_existing_empty_result():
    inv, functions = inventory({'entry': ['target'], 'target': []})
    assert all_paths(inv, functions['entry'], functions['target'], max_paths=0) == ()


def test_cycles_and_shared_intermediates_preserve_all_simple_paths():
    inv, f = inventory({'entry': ['left', 'right'], 'left': ['join'],
                        'right': ['join'], 'join': ['left', 'target'], 'target': []})
    expected = {(f['entry'], f['left'], f['join'], f['target']),
                (f['entry'], f['right'], f['join'], f['target'])}
    result = all_paths(inv, f['entry'], f['target'])
    assert set(result) == expected
    assert all(len(set(path)) == len(path) for path in result)


def test_depth_boundary_keeps_exact_supported_hop_count():
    inv, f = inventory({'entry': ['middle'], 'middle': ['target'], 'target': []})
    assert all_paths(inv, f['entry'], f['target'], max_depth=1) == ()
    assert all_paths(inv, f['entry'], f['target'], max_depth=2) == ((f['entry'], f['middle'], f['target']),)


def test_count_cap_and_length_sorting_keep_existing_contract():
    inv, f = inventory({'entry': ['target', 'middle'], 'middle': ['target'], 'target': []})
    full = all_paths(inv, f['entry'], f['target'], max_paths=10)
    assert full == ((f['entry'], f['target']), (f['entry'], f['middle'], f['target']))
    capped = all_paths(inv, f['entry'], f['target'], max_paths=1)
    assert len(capped) == 1 and capped[0] in full


def test_disconnected_target_stays_unreachable():
    inv, f = inventory({'entry': ['loop'], 'loop': ['entry'], 'target': []})
    assert all_paths(inv, f['entry'], f['target']) == ()
    assert shortest_path(inv, f['entry'], f['target']) is None
