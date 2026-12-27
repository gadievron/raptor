"""Partial graph searches retain their source loss at verification readers."""
from __future__ import annotations

from core.analysis import reachability
from core.analysis.reachability import CallersResult, InternalFunction
from core.audit import api_boundary, consistency_verify, fail_open_verify
from core.audit.consistency_dimensions import GUARD_KIND_BOUNDS, GuardPresenceDeviation
from core.audit.fail_open_roles import RoleContext
from core.testing.module_views import scoped_function_imports


_SOURCE = 'int target(int idx) {\n    return idx;\n}\n'
_INVENTORY = {'files': [{'path': 'owned.c', 'items': [
    {'name': 'target', 'kind': 'function', 'line_start': 1, 'line_end': 3}]}]}


def _deviation():
    return GuardPresenceDeviation(kind=GUARD_KIND_BOUNDS, group_key='idx', guard_target='idx',
        file='owned.c', line=2, enclosing_function='target', n=10, conforming=9, param_derived=True)


def test_partial_consistency_walk_has_no_caller_absence_hint(monkeypatch):
    calls = []
    def observe(*args, **kwargs):
        calls.append(args)
        return CallersResult(unresolved_files=('broken.go',))
    with scoped_function_imports(consistency_verify, ('_caller_guard_walk',),
                                 {'core.analysis.reachability': reachability}) as imports:
        monkeypatch.setattr(getattr(imports, 'core.analysis.reachability'), 'callers_of', observe)
        walk = consistency_verify._caller_guard_walk(_deviation(), _INVENTORY, {'owned.c': _SOURCE})
    assert calls
    assert walk['status'] == 'partial'
    assert walk['searched'] == []
    assert walk['unresolved_files'] == ['broken.go']
    note = consistency_verify._searched_set_note(walk)
    assert 'incomplete' in note
    assert 'no callers found' not in note


def test_partial_consistency_walk_keeps_known_guard(monkeypatch):
    caller = InternalFunction('caller.c', 'outer', 1)
    texts = {'owned.c': _SOURCE,
             'caller.c': 'int outer(int idx, int limit) {\n    if (idx < limit)\n        return target(idx);\n    return 0;\n}\n'}
    def observe(_inventory, target, **kwargs):
        return CallersResult(definitive=(caller,) if target.name == 'target' else (),
                             unresolved_files=('broken.go',))
    with scoped_function_imports(consistency_verify, ('_caller_guard_walk',),
                                 {'core.analysis.reachability': reachability}) as imports:
        monkeypatch.setattr(getattr(imports, 'core.analysis.reachability'), 'callers_of', observe)
        walk = consistency_verify._caller_guard_walk(_deviation(), _INVENTORY, texts)
    assert walk['status'] == 'partial'
    assert walk['guarding'][0]['caller'] == 'outer'
    assert walk['unresolved_files'] == ['broken.go']


def test_fail_open_unknown_walk_retains_loss_without_fabricated_entry(monkeypatch):
    context = RoleContext(context_map={'entry_points': [{'file': 'main.go', 'function': 'main'}]})
    def observe(*args, **kwargs):
        return CallersResult(unresolved_files=('broken.go',))
    with scoped_function_imports(fail_open_verify, ('_entry_reachability',),
                                 {'core.analysis.reachability': reachability}) as imports:
        monkeypatch.setattr(getattr(imports, 'core.analysis.reachability'), 'callers_of', observe)
        result = fail_open_verify._entry_reachability(context, _INVENTORY, 'owned.c', 'target')
    assert result['status'] == 'unknown'
    assert result['unresolved_files'] == ['broken.go']
    assert 'incomplete' in result['detail']


def test_fail_open_known_entry_path_does_not_erase_other_loss(monkeypatch):
    context = RoleContext(context_map={'entry_points': [{'file': 'main.go', 'function': 'main'}]})
    def observe(*args, **kwargs):
        return CallersResult(definitive=(InternalFunction('main.go', 'main', 1),),
                             unresolved_files=('broken.go',))
    with scoped_function_imports(fail_open_verify, ('_entry_reachability',),
                                 {'core.analysis.reachability': reachability}) as imports:
        monkeypatch.setattr(getattr(imports, 'core.analysis.reachability'), 'callers_of', observe)
        result = fail_open_verify._entry_reachability(context, _INVENTORY, 'owned.c', 'target')
    assert result['status'] == 'entry_reachable'
    assert result['unresolved_files'] == ['broken.go']


def test_api_boundary_fallback_retains_graph_loss(tmp_path, monkeypatch):
    source = 'void target(int *p) {\n}\nvoid outer(void) {\n    target(0);\n}\n'
    (tmp_path / 'owned.c').write_text(source)
    def observe(*args, **kwargs):
        return CallersResult(unresolved_files=('broken.go',))
    with scoped_function_imports(api_boundary, ('_caller_files_from_inventory',),
                                 {'core.analysis.reachability': reachability}) as imports:
        monkeypatch.setattr(getattr(imports, 'core.analysis.reachability'), 'callers_of', observe)
        sites, report = api_boundary._enumerate_call_sites_with_report(tmp_path, 'target',
            def_file='owned.c', def_span=(1, 2), inventory=_INVENTORY)
    assert sites
    assert report['method'] == 'tree-scan'
    assert report['graph_unresolved_files'] == ['broken.go']


def test_api_result_serialises_graph_loss_without_changing_default_shape():
    loss = api_boundary.ApiBoundaryResult(outcome='inconclusive', reason='partial',
                                         graph_unresolved_files=['broken.go'])
    assert loss.to_dict()['graph_unresolved_files'] == ['broken.go']
    clean = api_boundary.ApiBoundaryResult(outcome='inconclusive', reason='unknown')
    assert 'graph_unresolved_files' not in clean.to_dict()


def test_api_c_family_scan_cannot_erase_unresolved_graph_files(tmp_path, monkeypatch):
    source = ('void target(int *p) {\n}\nvoid outer(void) {\n'
              '    int value;\n    target(&value);\n}\n')
    (tmp_path / 'owned.c').write_text(source)
    (tmp_path / 'broken.go').write_text('package owned\nfunc \u037aName(){ leaf(); }\n')
    def observe(*args, **kwargs):
        return CallersResult(unresolved_files=('broken.go',))
    with scoped_function_imports(api_boundary, ('_caller_files_from_inventory',),
                                 {'core.analysis.reachability': reachability}) as imports:
        monkeypatch.setattr(getattr(imports, 'core.analysis.reachability'), 'callers_of', observe)
        result = api_boundary.adjudicate_contract(tmp_path, 'owned.c', 'target',
            api_boundary.Contract(kind='null', param='p', param_index=0),
            def_span=(1, 2), inventory=_INVENTORY)
    assert result.outcome == 'refuted'
    assert result.enumeration == 'tree-scan'
    assert result.enumeration_complete is False
    assert result.graph_unresolved_files == ['broken.go']
    assert result.to_dict()['graph_unresolved_files'] == ['broken.go']
    assert any('unresolved identities or calls' in note for note in result.enumeration_notes)
