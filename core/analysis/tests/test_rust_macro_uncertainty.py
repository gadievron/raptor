"""Unexpanded Rust token trees cannot prove that a function has no callers."""

import pytest

from core.analysis.reachability import InternalFunction, entry_reachability
from core.inventory.call_graph import INDIRECTION_MACRO_EXPANSION, extract_call_graph_rust
from core.inventory.extractors import _ts_parser_for, extract_items
from core.testing.reachability_state import isolated_reachability_caches


@pytest.mark.parametrize('call,expected', [('dispatch!();', 'uncertain'),
                                          ('hidden();', 'reachable'), ('', 'no_path_from_entry')])
def test_macro_only_incoming_edge_remains_uncertain(monkeypatch, call, expected):
    if _ts_parser_for('rust') is None:
        pytest.skip('Rust grammar not installed')
    prefix = 'macro_rules! dispatch { () => { hidden() }; }\n' if '!' in call else ''
    source = prefix + 'fn hidden() {}\nfn main() { ' + call + ' }\n'
    graph = extract_call_graph_rust(source)
    assert (INDIRECTION_MACRO_EXPANSION in graph.indirection) is ('!' in call)
    items = extract_items('main.rs', 'rust', source)
    target, = [item for item in items if item.name == 'hidden']
    inventory = {'files': [{'path': 'main.rs', 'language': 'rust',
                            'items': [item.to_dict() for item in items],
                            'call_graph': graph.to_dict()}]}
    with isolated_reachability_caches():
        assert entry_reachability(inventory, InternalFunction('main.rs', 'hidden', target.line_start)) == expected



def test_parse_failure_is_uncertainty_not_external_call_absence(monkeypatch):
    from core.analysis.reachability import Verdict, function_called
    from core.inventory.call_graph import INDIRECTION_INCOMPLETE_PARSE, extract_call_graph_python
    graph = extract_call_graph_python('def broken(')
    assert INDIRECTION_INCOMPLETE_PARSE in graph.indirection
    inventory = {'files': [{'path': 'broken.py', 'language': 'python', 'call_graph': graph.to_dict()}]}
    with isolated_reachability_caches():
        assert function_called(inventory, 'requests.get').verdict == Verdict.UNCERTAIN


def test_recovered_rust_graph_does_not_prove_an_absent_incoming_edge(monkeypatch):
    from core.inventory.call_graph import INDIRECTION_INCOMPLETE_PARSE
    if _ts_parser_for('rust') is None:
        pytest.skip('Rust grammar not installed')
    source = 'fn hidden() {}\nfn main() {\n'
    graph = extract_call_graph_rust(source)
    assert INDIRECTION_INCOMPLETE_PARSE in graph.indirection
    items = extract_items('main.rs', 'rust', source)
    hidden, = [item for item in items if item.name == 'hidden']
    inventory = {'files': [{'path': 'main.rs', 'language': 'rust',
                            'items': [item.to_dict() for item in items], 'call_graph': graph.to_dict()}]}
    with isolated_reachability_caches():
        assert entry_reachability(inventory, InternalFunction('main.rs', 'hidden', hidden.line_start)) == 'uncertain'


@pytest.mark.parametrize('attribute,uncertain', [('repr(C)', False), ('allow(dead_code)', False),
                                               ('derive(Debug)', True), ('custom_macro', True)])
def test_non_expanding_attributes_remain_distinct_from_unknown_macros(attribute, uncertain):
    if _ts_parser_for('rust') is None:
        pytest.skip('Rust grammar not installed')
    graph = extract_call_graph_rust('#[' + attribute + ']\nstruct Api { value:i32 }\n')
    assert (INDIRECTION_MACRO_EXPANSION in graph.indirection) is uncertain
