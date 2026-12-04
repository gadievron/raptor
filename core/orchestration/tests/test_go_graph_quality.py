"""Lost Go graph events stay separate from known relationships and counts."""
from __future__ import annotations

import pytest

from core.audit.context import (
    _classify_role,
    _find_callees,
    _find_callers,
    _format_caller_contract,
    _glance_caller_contract_line,
)
from core.inventory import build_inventory
from core.inventory.extractors import _ts_parser_for
from core.orchestration.reachability_enrichment import compute_caller_context
from packages.exploitability_validation.reachability import enrich_with_substrate_evidence


def _project(tmp_path):
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar required for actual unknown-callee events')
    root = tmp_path / 'target'
    root.mkdir()
    (root / 'owned.go').write_text(
        'package owned\n'
        'func target() {}\n'
        'func Known() { target() }\n'
        'func Caller() { callbacks[0]() }\n'
        'var callbacks []func()\n'
    )
    inventory = build_inventory(str(root), str(tmp_path / 'inventory'), parallel=False)
    return root, inventory


def test_context_loss_suppresses_empty_graph_dead_and_leaf_hints(tmp_path):
    _root, inventory = _project(tmp_path)
    caller_quality, callee_quality = {}, {}
    callers = _find_callers(inventory, 'owned.go', 'Caller', 4, quality=caller_quality)
    callees = _find_callees(inventory, 'owned.go', 'Caller', 4, quality=callee_quality)
    assert not callers and not callees
    assert caller_quality['unresolved_files'] == ('owned.go',)
    assert callee_quality['unresolved_files'] == ('owned.go',)
    role = _classify_role(None, 'owned.go', 'Caller', callers=callers, callees=callees,
        caller_graph_incomplete=bool(caller_quality['unresolved_files']),
        callee_graph_incomplete=bool(callee_quality['unresolved_files']))
    assert role['role'] != 'leaf'
    note = role['reachability_note']
    assert 'may be dead code' not in note
    assert 'LEAF' not in note
    assert 'Caller extraction is incomplete' in note
    assert 'Callee extraction is incomplete' in note


def test_context_retains_known_caller_without_inventing_lost_owner(tmp_path):
    _root, inventory = _project(tmp_path)
    quality = {}
    callers = _find_callers(inventory, 'owned.go', 'target', 2, quality=quality)
    assert [row['name'] for row in callers] == ['Known']
    assert quality['unresolved_files'] == ('owned.go',)


@pytest.mark.parametrize('total', [0, 1], ids=['empty', 'known-site'])
def test_caller_contract_rendering_discloses_unresolved_files(total):
    digest = {'function': 'target', 'total_sites': total, 'sites': [],
              'unresolved_graph_files': ('owned.go',), 'uncertain_callers': 0}
    glance = _glance_caller_contract_line(digest)
    rendered = _format_caller_contract(digest)
    assert 'incomplete' in glance
    assert 'incomplete' in rendered
    assert '1 additional caller(s)' not in rendered
    if not total:
        assert 'NOT evidence that no callers exist' in rendered


def test_caller_and_callee_quality_are_independent():
    incoming_only = _classify_role(None, 'owned.go', 'target', callers=[], callees=[],
                                   caller_graph_incomplete=True)
    assert incoming_only['role'] == 'leaf'
    assert 'may be dead code' not in incoming_only['reachability_note']
    outgoing_only = _classify_role(None, 'owned.go', 'target', callers=[], callees=[],
                                   callee_graph_incomplete=True)
    assert outgoing_only['role'] != 'leaf'
    assert 'Callee extraction is incomplete' in outgoing_only['reachability_note']


def test_enrichment_keeps_observed_counts_and_lost_files_separate(tmp_path):
    root, inventory = _project(tmp_path)
    context = compute_caller_context(inventory, root, inventory=inventory)
    target = context[('owned.go', 'target', 2)]
    assert target['caller_count_direct'] == 1
    assert target['caller_count_transitive'] == 1
    assert target['caller_graph_unresolved_files'] == ['owned.go']
    assert target['caller_graph_extraction_incomplete'] is True
    assert target['caller_closure_truncated'] is False
    assert len(target['direct_caller_names']) == 1


def test_path_enrichment_cannot_verify_a_graph_with_unresolved_events(tmp_path):
    root, inventory = _project(tmp_path)
    paths = [{'id': 'path', 'finding_id': 'finding', 'blockers': []}]
    findings = [{'id': 'finding', 'file_path': 'owned.go', 'start_line': 2}]
    assert enrich_with_substrate_evidence(paths, findings, root, inventory=inventory) == 1
    evidence = paths[0]['substrate_evidence']
    assert evidence['transitive_caller_count'] == 1
    assert evidence['shortest_call_chain']
    assert evidence['graph_unresolved_files'] == ['owned.go']
    assert evidence['graph_extraction_incomplete'] is True
    assert evidence['verified'] is False


def test_go_loss_cache_roundtrip_has_no_invented_uncertain_callers(tmp_path):
    from core.analysis import _reach_cache
    from core.analysis.reachability import InternalFunction, _get_or_build_index, callers_of
    _root, inventory = _project(tmp_path)
    target = InternalFunction("owned.go", "target", 2)
    observed = callers_of(inventory, target)
    assert [fn.name for fn in observed.definitive] == ["Known"]
    assert observed.uncertain == observed.method_match_overinclusive == ()
    assert observed.unresolved_files == ("owned.go",)
    index = _get_or_build_index(inventory, exclude_test_files=True)
    assert index.uncertain_caller_pairs("target") == set()
    restored = _reach_cache._index_from_jsonable(_reach_cache._index_to_jsonable(index))
    assert restored == index
    assert restored.uncertain_caller_pairs("target") == set()
    assert restored.unresolved_files == {"owned.go"}
    assert _reach_cache._CACHE_VERSION == 29
    assert _reach_cache._HEADER_MAGIC == b"RAPTOR-REACHABILITY-CACHE-V29\n"


def test_dot_import_loss_stays_file_level_through_reverse_cache_and_consumer(tmp_path):
    from core.analysis import _reach_cache
    from core.analysis.reachability import ExternalFunction, _get_or_build_index, callers_of
    from core.inventory.call_graph import INDIRECTION_WILDCARD_IMPORT
    if _ts_parser_for('go') is None:
        pytest.skip('Go grammar required for original dot import')
    root = tmp_path / 'dot-source'
    root.mkdir()
    (root / 'owned.go').write_text(
        'package owned\nimport . "dep"\nfunc Caller(){ foo() }\nfunc Other(){}\n')
    inventory = build_inventory(str(root), str(tmp_path / 'dot-inventory'), parallel=False)
    graph = inventory['files'][0]['call_graph']
    assert graph['graph_quality_schema'] == 1 and graph['quality_losses'] == {}
    assert INDIRECTION_WILDCARD_IMPORT in graph['indirection']
    assert [(call['caller'], call['chain']) for call in graph['calls']] == [('Caller', ['foo'])]
    result = callers_of(inventory, ExternalFunction('dep.foo'))
    assert result.definitive == result.uncertain == result.method_match_overinclusive == ()
    assert result.unresolved_files == ('owned.go',)
    quality = {}
    assert _find_callers(inventory, 'owned.go', 'foo', quality=quality) == []
    assert quality['unresolved_files'] == ('owned.go',)
    context = compute_caller_context(inventory, root, inventory=inventory)
    assert context[('owned.go', 'Other', 4)]['caller_count_direct'] == 0
    assert context[('owned.go', 'Other', 4)]['caller_graph_extraction_incomplete'] is True
    index = _get_or_build_index(inventory, exclude_test_files=True)
    restored = _reach_cache._index_from_jsonable(_reach_cache._index_to_jsonable(index))
    assert restored == index and restored.unresolved_files == {'owned.go'}
    assert restored.uncertain_caller_pairs('foo') == set()
