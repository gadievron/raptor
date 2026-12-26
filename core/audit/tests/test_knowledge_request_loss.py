"""Refused knowledge requests are retained losses, never negative authority."""
from copy import deepcopy
import json
import pytest
from core.audit.knowledge_requests import KnowledgeOrigin, register_requests, _record_request_rejections
from core.audit.orchestrator import ReviewOutcome, _model_withdrawal_assessment
from core.audit.source_review_only import limited, retain


def _context():
    return {'file':'unit.py','function':'inspect_value','line_start':1,'line_end':2}


def _result(status='clean', priority='not-a-valid-priority'):
    return {'status':status,'body':'Controlled unchanged assessment.',
            'reading_list':[{'subject':'inspect_value','resolution':'identifier',
                             'context':'Understand the actual source declaration.','priority':priority}]}


@pytest.mark.parametrize('priority',['critical','high','normal','low',None])
def test_valid_priority_keeps_original_registrar_acceptance(priority):
    result=_result(priority=priority)
    batch=register_requests(result,KnowledgeOrigin('actual','unit.py','inspect_value',1,2,None))
    assert len(batch.accepted)==1 and batch.rejected==()
    assert batch.accepted[0].priority==('normal'if priority is None else priority)
    _record_request_rejections(_context(),result)
    assert not limited(result) and 'knowledge_request_loss'not in result


@pytest.mark.parametrize('status',['clean','suspicious','finding'])
def test_all_status_history_mac_hydration_coverage_reuse_and_withdrawal(tmp_path,status):
    from core.audit.collector import append_journal_for_outcome
    from core.audit.gaps import _reuse_ineligibility
    from core.audit.review_claims import read_history,record_intake,merge_history,panel_context_history
    from core.audit.verdict_reuse import outcome_from_entry
    from core.coverage.journal import load_entries,entry_earns_function_coverage
    from core.coverage.journal_mac import verify_row
    target=tmp_path/'target';target.mkdir();(target/'unit.py').write_text('def inspect_value(value):\n    return value\n')
    result=_result(status);_record_request_rejections(_context(),result)
    assert result['status']==status and result['body']=='Controlled unchanged assessment.'
    loss=result['knowledge_request_loss'];assert loss['rejected']==[{'field':'reading_list','index':0,'reason':'invalid_request_fields','count':1}]
    history=result['review_claims'];assert read_history(history)==history
    assert limited(record_intake(history,[])) and limited(merge_history(history,None))
    assert limited(panel_context_history(None,[{'review_claims':history}]))
    outcome=ReviewOutcome(file='unit.py',function='inspect_value',status=status,body=result['body'],review_result=result);outcome.line=1
    prior=ReviewOutcome(file='unit.py',function='inspect_value',status='suspicious',body='Prior concern.',hypothesis='prior');prior.line=1
    assert _model_withdrawal_assessment(None,prior,outcome,None)['reason']=='knowledge_request_loss'
    row=append_journal_for_outcome(out_dir=tmp_path/'journal',target_path=target,run_id='owned',outcome=outcome,
        gap={'file':'unit.py','name':'inspect_value','line_start':1,'line_end':2})
    assert row is not None
    loaded,=load_entries(tmp_path/'journal',fresh=True)
    assert verify_row(loaded.to_dict(),loaded.integrity)
    tampered=deepcopy(loaded.to_dict());tampered['review_claims'].pop('knowledge_request_loss')
    assert not verify_row(tampered,loaded.integrity)
    assert limited(loaded.review_claims) and not entry_earns_function_coverage(loaded)
    assert _reuse_ineligibility(loaded,loaded.key,current_strategies_fn=lambda *args:[],current_model=None)=='knowledge_request_loss'
    hydrated=outcome_from_entry(loaded);assert limited(hydrated) and hydrated.status==loaded.verdict
    assert loaded.verdict==('suspicious'if status=='finding'else status)


def test_otherwise_matching_negative_receipt_is_blocked_by_request_loss(tmp_path):
    from core.audit.refutation_source import capture_source_identity
    from core.audit.verification_results import ClaimRefutation,ProbeOutcome,claims_refuted
    target=tmp_path/'target';target.mkdir();(target/'unit.py').write_text('def inspect_value(value):\n    return value\n')
    identity=capture_source_identity(target,'unit.py');assert identity is not None
    receipt=ClaimRefutation('unit.py','inspect_value',1,'prior concern',
        (ProbeOutcome('fixture','refuted','owned-scoped-check'),),identity)
    outcome=ReviewOutcome(file='unit.py',function='inspect_value',status='clean',body='Controlled judgment.',
        hypothesis='prior concern',claim_refutations=[receipt]);outcome.line=1
    assert claims_refuted(outcome,['prior concern'],source_identity=identity)
    result=_result();_record_request_rejections(_context(),result);outcome.review_result=result
    assert not claims_refuted(outcome,['prior concern'],source_identity=identity)
    assert outcome.compute_tier(target_path=target)=='speculative'


def test_loss_survives_invalid_or_oversized_projection():
    value={'knowledge_request_loss':{'payload':'x'*9000}}
    kept=retain(None,value)
    assert limited(kept) and 'unavailable' in kept['knowledge_request_loss']
    assert 'payload' not in kept['knowledge_request_loss']
    assert 'x'*9000 not in json.dumps(kept)
    # Malformed presence is already restrictive. Its value need not be a
    # normalized tombstone: history must retain the loss across projections.
    panel_history=retain(None,{'knowledge_request_loss':None})
    assert 'knowledge_request_loss' in panel_history and limited(panel_history)
    assert limited({'review_claims':panel_history})
    for projected in (retain(panel_history),
                      retain(panel_history,{'knowledge_request_loss':None})):
        assert 'knowledge_request_loss' in projected
        assert limited(projected) and limited({'review_claims':projected})
        assert 'knowledge_request_loss' in retain(projected)
        assert limited(retain(projected))


@pytest.mark.parametrize('ctx_end',[None,1])
def test_valid_anchored_reference_uses_actual_runtime_span_not_optional_ctx_end(tmp_path,ctx_end):
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.orchestrator import StudyQueue
    target=tmp_path/'target';target.mkdir()
    source='int f(void) {\n    return 1;\n}'
    (target/'unit.c').write_text(source)
    ctx={'file':'unit.c','function':'f','line_start':1,'line_end':ctx_end,
         'source':source,'language':'c'}
    runtime=AuditKnowledgeRuntime(target,StudyQueue(),deadline=float('inf'),window=0)
    try:
        origin=runtime._origin(ctx)
        assert (origin.file,origin.line_start,origin.line_end)==('unit.c',1,3)
        assert origin.source_identity is not None
        result={'status':'clean','body':'Controlled unchanged assessment.',
                'language_reference_requests':[{'topic':'integer promotion',
                    'needed_for':'Understand the actual C conversion rules.','priority':'high',
                    'source_anchor':{'file':'unit.c','line':3}}]}
        batch=register_requests(result,origin)
        accepted,=batch.accepted;assert batch.rejected==()and accepted.source_line==3
        _record_request_rejections(ctx,result)
        assert not limited(result)and 'knowledge_request_loss'not in result
        runtime._register(origin,ctx,result)
        event=[e for e in runtime.events()if e['event']=='requests_registered'][-1]
        assert event['rejected']==[]and len(event['accepted'])==1
        assert event['origin']['file']=='unit.c'and event['origin']['line_start']==1 and event['origin']['line_end']==3
    finally:
        runtime.close()


pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")
