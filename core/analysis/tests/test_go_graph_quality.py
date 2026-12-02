"""Go extraction loss stays separate from actual caller identities and edges."""
from __future__ import annotations

import pytest

from core.analysis import _reach_cache
from core.analysis.reachability import (InternalFunction, Verdict, callers_of, callees_of,
                                        entry_reachability, function_called, reverse_closure)
from core.inventory import build_inventory
from core.inventory.call_graph import FileCallGraph, extract_call_graph_go
from core.inventory.extractors import _ts_parser_for
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def indexes():
    with isolated_reachability_caches():
        yield


def _build(tmp_path, source):
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar required')
    root = tmp_path / 'target'
    root.mkdir()
    (root / 'owned.go').write_text(source)
    return build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)


def test_recovered_caller_is_not_an_ascii_function_namesake(tmp_path):
    source = 'package owned\nfunc Name(){}\nfunc leaf(){}\nfunc ͺName(){ leaf() }\n'
    inventory = _build(tmp_path, source)
    leaf = InternalFunction('owned.go', 'leaf', 3)
    result = callers_of(inventory, leaf)
    assert result.definitive == result.uncertain == result.method_match_overinclusive == ()
    assert result.unresolved_files == ('owned.go',)
    assert callees_of(inventory, InternalFunction('owned.go', 'Name', 2)).definitive == ()
    assert reverse_closure(inventory, leaf).unresolved_files == ('owned.go',)
    assert function_called(inventory, 'owned.Name').verdict == Verdict.UNCERTAIN
    assert entry_reachability(inventory, leaf) != 'no_path_from_entry'


def test_partial_selector_never_mints_known_ascii_target(tmp_path):
    inventory = _build(tmp_path, 'package owned\nimport "net/http"\nfunc Caller(){ http.ͺGet() }\n')
    result = function_called(inventory, 'net/http.Get')
    assert result.verdict == Verdict.UNCERTAIN
    assert result.evidence == ()
    graph = inventory['files'][0]['call_graph']
    # Recovery may discard the whole call; do not invent an AST event.
    assert not any(call['chain'] == ['http', 'Get'] and call['callee_status'] == 'known'
                   for call in graph['calls'])
    assert graph['parse_errors'] or graph['quality_losses']


def test_unknown_callee_is_retained_and_blocks_absence(tmp_path):
    inventory = _build(tmp_path, 'package owned\nfunc Caller(){ callbacks[0]() }\n')
    graph = inventory['files'][0]['call_graph']
    assert graph['calls'] == []
    call, = graph['unresolved_call_observations']
    assert call['chain'] == []
    assert call['caller'] == 'Caller'
    assert call['caller_status'] == 'known' and call['callee_status'] == 'unknown'
    assert function_called(inventory, 'owned.hidden').verdict == Verdict.UNCERTAIN
    assert callees_of(inventory, InternalFunction('owned.go', 'Caller', 2)).unresolved_files == ('owned.go',)


def test_independent_known_call_remains_positive_despite_other_loss(tmp_path):
    inventory = _build(tmp_path, 'package owned\nimport "net/http"\nfunc Caller(){ http.Get("/"); callbacks[0]() }\n')
    result = function_called(inventory, 'net/http.Get')
    assert result.verdict == Verdict.CALLED
    assert result.evidence == (('owned.go', 3),)
    assert result.uncertain_reasons


def test_module_call_and_unknown_owner_are_distinct():
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar required')
    source = 'package owned\nvar boot = leaf()\nfunc ͺName(){ leaf() }\n'
    graph = extract_call_graph_go(source)
    assert [call.caller_status for call in graph.calls] == ['module']
    unknown, = graph.unresolved_call_observations
    assert unknown['caller_status'] == 'unknown'
    assert graph.calls[0].caller is unknown['caller'] is None
    assert graph.unresolved_calls[0].caller_unknown
    assert FileCallGraph.from_dict(graph.to_dict()).to_dict() == graph.to_dict()


def test_quality_schema_and_loss_survive_cache_roundtrip(tmp_path, monkeypatch):
    inventory = _build(tmp_path, 'package owned\nfunc Caller(){ callbacks[0]() }\n')
    from core.analysis.reachability import _get_or_build_index
    monkeypatch.setattr(_reach_cache, '_CACHE_DIR', tmp_path / 'cache')
    index = _get_or_build_index(inventory, exclude_test_files=True)
    restored = _reach_cache._index_from_jsonable(_reach_cache._index_to_jsonable(index))
    assert restored.unresolved_files == {'owned.go'}
    assert restored == index
    clean_shape = {'files': [{'path': 'owned.go', 'sha256': 'a' * 64}]}
    quality_shape = {'files': [{'path': 'owned.go', 'sha256': 'a' * 64,
                              'call_graph': {'graph_quality_schema': 1}}]}
    assert _reach_cache.compute_fingerprint(clean_shape) != _reach_cache.compute_fingerprint(quality_shape)


def test_value_parameter_does_not_bind_a_named_function_namesake(tmp_path):
    inventory = _build(tmp_path, 'package owned\nfunc Name(){}\nfunc Caller(Name func()){ Name() }\n')
    result = function_called(inventory, 'owned.Name')
    assert result.verdict == Verdict.UNCERTAIN
    graph = inventory['files'][0]['call_graph']
    call, = graph['calls']
    assert call['chain'] == ['Name']  # truthful spelling, unknown runtime target
    assert call['callee_status'] == 'unknown'
    assert callees_of(inventory, InternalFunction('owned.go', 'Caller', 3)).definitive == ()


def test_same_line_receiver_methods_keep_distinct_physical_callers(tmp_path):
    inventory = _build(tmp_path, 'package owned\ntype A struct{}; type B struct{}; '
                       'func(A) Name(){ first() }; func(B) Name(){ second() }; '
                       'func first(){}; func second(){}\n')
    first = callers_of(inventory, InternalFunction('owned.go', 'first', 2)).definitive
    second = callers_of(inventory, InternalFunction('owned.go', 'second', 2)).definitive
    assert len(first) == len(second) == 1
    assert first[0].name == second[0].name == 'Name'
    assert first[0].definition_id != second[0].definition_id


def test_anonymous_function_body_cannot_borrow_named_owner(tmp_path):
    inventory = _build(tmp_path, 'package owned\nfunc leaf(){}\nfunc Caller(){ callback := func(){ leaf() }; _ = callback }\n')
    result = callers_of(inventory, InternalFunction('owned.go', 'leaf', 2))
    assert not result.all_callers
    assert result.unresolved_files == ('owned.go',)
