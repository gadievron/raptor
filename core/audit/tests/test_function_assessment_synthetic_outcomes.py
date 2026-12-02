"""Zero-API actual synthetic producer/assessment consumer export regression."""
from copy import deepcopy
import json
import sys
import traceback
from types import SimpleNamespace

import pytest
from core.audit import orchestrator as orch
from core.audit.function_assessment import compare_function_assessments
from core.audit.findings_export import export_findings, write_graded_findings, export_graded_from_journal
from core.coverage.journal import ReviewJournalEntry, append_entry, now_iso
from core.audit.tests.test_function_assessment import captured  # noqa: F401

def diagnostic(tmp_path, operation):
    """Record actual producer/consumer traceback, then re-raise outside core catch."""
    try:
        return operation()
    except Exception:
        (tmp_path / 'EXPORT-EXCEPTION.txt').write_text(traceback.format_exc())
        raise


def test_census_producer_preserves_primary_and_unknown_synthetic(tmp_path):
    (tmp_path / 'unit.py').write_text(
        'def owner():\n    return save_record()\n\n'
        'def save_record():\n    return 0\n')
    prepass = {'findings': [{
        'file': 'unit.py', 'function': 'save_record', 'line': 4,
        'status': 'suspicious', 'dimension': 'cleanup',
        'description': 'A sibling convention suggests reviewing this path.',
        'hypothesis': 'Review the observed cleanup convention.',
        'evidence_tool': 'consistency:cleanup', 'receipts': {},
    }]}
    primary = orch.ReviewOutcome(file='unit.py', function='owner', line=1,
        status='finding', body='Ordinary retained concern.',
        hypothesis='Source concern retained for independent validation.')
    synthetic, = orch._consistency_synthetic_outcomes(prepass, [primary], None)
    assert synthetic.function == 'save_record' and synthetic.line == 4
    assert not hasattr(synthetic, 'review_input_scope')
    before = deepcopy(vars(synthetic)), deepcopy(vars(primary))
    graded = diagnostic(tmp_path, lambda: export_findings([primary, synthetic], assessment_target=tmp_path))
    assert {f['function']:f['status'] for f in graded['findings']} == {
        'owner':'finding', 'save_record':'suspicious'}
    row, = [r for r in graded['assessment_policy_comparison']['assessments'] if r['function']=='save_record']
    assert row['proposed_status'] is None and row['comparison']=='unavailable'
    assert row['reason']=='live_source_scope_unavailable' and row['authoritative'] is False
    assert (vars(synthetic), vars(primary)) == before
    path = write_graded_findings(graded, tmp_path)
    assert json.loads(path.read_text())['stats']['total'] == 2


@pytest.mark.parametrize('status', ['clean','finding','suspicious','dark'])
def test_legacy_namespace_missing_scope_is_unknown_not_new_authority(tmp_path, status):
    legacy = SimpleNamespace(file='legacy.py',function='old',line=1,status=status,
        hypothesis='Retained claim', review_result={})
    before = deepcopy(vars(legacy))
    result = diagnostic(tmp_path, lambda: compare_function_assessments([legacy],target_root=tmp_path))
    row, = result['assessments']
    assert row['legacy_status']==status and row['proposed_status'] is None
    assert row['basis']==row['assurance']==row['comparison']=='unavailable'
    assert row['authoritative'] is False and vars(legacy)==before


def test_actual_journal_namespace_is_unknown_to_live_assessment(tmp_path, monkeypatch):
    monkeypatch.setenv('XDG_DATA_HOME', str(tmp_path/'private'))
    out=tmp_path/'journal-run';out.mkdir()
    append_entry(out, ReviewJournalEntry(ts=now_iso(),run_id=out.name,file='legacy.py',
        function='old',verdict='suspicious',source_hash='',line_start=1,
        body='Retained journal concern',hypotheses=[{'mechanism':'Retained concern','confidence':'unknown'}]))
    observed=[];previous=sys.getprofile()
    def observe(frame,event,value):
        if previous is not None:previous(frame,event,value)
        if event=='call' and frame.f_code is export_findings.__code__:
            observed.extend(frame.f_locals['outcomes'])
    try:
        sys.setprofile(observe)
        assert export_graded_from_journal(out) is not None
    finally:sys.setprofile(previous)
    legacy,=observed
    assert type(legacy) is SimpleNamespace and not hasattr(legacy,'review_input_scope')
    row, = diagnostic(tmp_path,lambda:compare_function_assessments([legacy],target_root=tmp_path))['assessments']
    assert row['proposed_status'] is None and row['reason']=='live_source_scope_unavailable'


def test_live_clean_scope_without_basis_cannot_grant_clean_assessment(captured):  # noqa: F811 - imported pytest fixture
    outcome=captured.run('clean')
    legacy=SimpleNamespace(**vars(outcome));del legacy.clean_basis
    assert legacy.review_input_scope is outcome.review_input_scope
    row,=compare_function_assessments([legacy],target_root=captured.root)['assessments']
    assert row['legacy_status']=='clean' and row['proposed_status'] is None
    assert row['reason']=='clean_basis_unavailable' and row['authoritative'] is False
