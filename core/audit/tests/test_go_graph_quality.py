"""Audit readers distinguish lost graph identities from a clean empty graph."""
from __future__ import annotations

import pytest

from core.analysis import reachability
from core.analysis.reachability import CalleesResult, CallersResult, InternalFunction
from core.audit import callee_assessment_context as assessments
from core.audit import caller_contract, propagation
from core.audit.orchestrator import ReviewOutcome
from core.testing.module_views import scoped_function_imports


@pytest.mark.parametrize('lost,expected', [(False, []), (True, None)], ids=['clean-empty', 'unknown'])
def test_propagation_distinguishes_empty_and_unknown_callers(lost, expected):
    observed = []
    result = CallersResult(unresolved_files=('lost.go',) if lost else ())
    with scoped_function_imports(propagation, ('get_callers',), {
        'core.analysis.reachability': reachability,
    }) as imports:
        def lookup(*args, **kwargs):
            observed.append(args[1])
            return result
        getattr(imports, 'core.analysis.reachability').callers_of = lookup
        assert propagation.get_callers('owned.go', '_host', 2, {'files': []}) == expected
    assert observed == [InternalFunction('owned.go', '_host', 2)]


def test_caller_contract_files_are_not_fabricated_uncertain_callers():
    caller = InternalFunction('known.go', 'known', 4)
    result = CallersResult(uncertain=(caller,), unresolved_files=('lost.go',))
    with scoped_function_imports(caller_contract, ('_enumeration_quality', '_enumeration_uncertainty'), {
        'core.analysis.reachability': reachability,
    }) as imports:
        getattr(imports, 'core.analysis.reachability').callers_of = lambda *args, **kwargs: result
        count, files = caller_contract._enumeration_quality({'files': []}, 'owned.go', '_host')
        assert count == 1
        assert files == ('lost.go',)
        assert caller_contract._enumeration_uncertainty({'files': []}, 'owned.go', '_host') is None


def _outcome(name, line, status='suspicious'):
    return ReviewOutcome(file='owned.go', function=name, line=line, status=status,
                         hypothesis='A bounded prior concern', body='Prior advisory assessment')


def test_graph_loss_cannot_trigger_clean_empty_context_map_fallback():
    caller, known = _outcome('caller', 2, 'clean'), _outcome('known', 8)
    with scoped_function_imports(assessments, ('build_callee_assessment_bundle',), {
        'core.analysis.reachability': reachability,
    }) as imports:
        getattr(imports, 'core.analysis.reachability').callees_of = lambda *args, **kwargs: CalleesResult(
            unresolved_files=('lost.go',))
        bundle = assessments.build_callee_assessment_bundle(caller, [caller, known], inventory={'files': []},
            context_map={'call_edges': [{'caller_file': 'owned.go', 'caller': 'caller', 'callee': 'known'}]})
    assert bundle is None


def test_known_callee_assessment_retains_separate_graph_loss():
    caller, known = _outcome('caller', 2, 'clean'), _outcome('known', 8)
    with scoped_function_imports(assessments, ('build_callee_assessment_bundle',), {
        'core.analysis.reachability': reachability,
    }) as imports:
        getattr(imports, 'core.analysis.reachability').callees_of = lambda *args, **kwargs: CalleesResult(
            definitive=(InternalFunction('owned.go', 'known', 8),), unresolved_files=('lost.go',))
        bundle = assessments.build_callee_assessment_bundle(caller, [caller, known], inventory={'files': []})
    assert bundle is not None
    assert bundle.contributors == (known,)
    assert 'unresolved_graph_files: 1' in bundle.payload['limitations']
