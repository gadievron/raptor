"""Unpaid native SDK candidates and real scoped scanner confirmation controls."""
from contextlib import ExitStack
import json
from pathlib import Path
import shutil

import pytest
from core.audit import orchestrator as orch, pipeline, primary_review_input as primary
from core.audit.run_lock import acquire_run_lock
from core.audit.resume import save_run_config
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage.journal import require_complete_entries
from core.coverage.ordinary_commit import descriptor, has_descriptor, row_admitted
from core.inventory import build_inventory, save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('case,function,cwe,hypothesis', [
    ('js-case01','bad6','CWE-89','SQL injection through user input concatenated into a query'),
    ('ts-case01','basicHtmlConstruction','CWE-79','DOM XSS through unescaped innerHTML assignment'),
    ('ts-case02','insertIntoCreatedDocument','CWE-79','DOM XSS through unescaped innerHTML assignment'),
    ('ts-case01','basicHtmlConstruction','CWE-89','SQL injection through user input concatenated into a query'),
])
def test_original_sdk_review_is_not_promoted_by_lexical_candidate_only(
        sdk_clients, tmp_path, monkeypatch, case, function, cwe, hypothesis):
    data = Path(__file__).with_name('data') / 'sweep_heuristic_candidates' / case
    target, out = tmp_path / 'target', tmp_path / 'run'
    shutil.copytree(data,target)
    file = 'unit.js' if case.startswith('js') else 'unit.ts'
    inv = build_inventory(str(target),str(out),parallel=False,scope=[file])
    save_checklist(out,inv)
    model='claude-haiku-4-5-20251001'
    # The original normal runtime binds the launcher-owned declaration before
    # any SDK review. Supply the actual options rather than bypassing that
    # dependency check; these are the same fixed options used below.
    save_run_config(out, {'target_path':str(target.resolve()),
        'models':['anthropic/'+model], 'scope':[file], 'functions':[function],
        'pins':[file+':'+function], 'budget':1, 'max_cost_usd':2.0,
        'max_calls':1, 'max_tokens':300000, 'unit_model_call_limit':1,
        'max_seconds':600, 'max_workers':1, 'review_passes':1})
    # Ancillary DATA only. The actual prefilter, native reviewer/source/
    # formatter/admission/G writer and _promote_suspicious_one remain intact.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k: ({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k: ({},None))
    monkeypatch.setattr(orch,'_sweep_validate',lambda outcome,*a,**k: outcome)
    monkeypatch.setattr(orch,'_proactive_validate',lambda outcome,*a,**k: outcome)
    # Explicit unavailable verification configuration, never a fake confirmed
    # result or forged tool receipt. No tools/providers may execute here.
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k: [])
    lock=acquire_run_lock(out,'native heuristic-only sweep regression')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=1,token_cap=300000,
                           model_name=model,max_output_tokens=8192)
        requests=[]
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.occurrence == (file,function,1)
            requests.append(json.loads(request.content))
        def transform(response):
            value={'status':'suspicious','body':'Controlled candidate without independent verification.',
                'hypothesis':hypothesis,'hypotheses':[{'mechanism':hypothesis,'confidence':'high'}],
                'cwe':cwe,'verdict_rationale':'Controlled candidate; no proof receipt supplied.',
                'counter_hypothesis':'','counter_direction':'refutes_vuln',
                'reading_list':[],'language_reference_requests':[],'caller_context_requests':[]}
            for block in response['content']:
                if block['type']=='tool_use':block['input']=value
                elif block['type']=='text':block['text']=json.dumps(value)
            return response
        bundle.state['handler'],bundle.state['transform']=wire,transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,
            scope=[file],functions=[function],pins=[file+':'+function],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=1,max_tokens=300000,
            unit_model_call_limit=1,max_seconds=600,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,on_demand_synthesis=False,immediate_verify=False)
        with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        assert len(requests)==1
        outcome,=result.outcomes
        assert outcome.status in ('suspicious','dark') and result.findings==0
        assert result.sweep_promoted==0 and outcome.review_result['cwe']==cwe
        rows=[r for r in require_complete_entries(out) if has_descriptor(r) and row_admitted(r,out_dir=out)]
        row,=rows
        assert row.file==file and row.function==function
        packet=descriptor(row)
        assert packet['accounting_complete'] is True
        invoices=[r for c in packet['contributors'] for r in c['reported_attempts']]
        paid,=bundle.client._attempt_reservation_store.reported()
        assert [r['attempt_id'] for r in invoices]==[paid['attempt_id']]
        assert all(c['unknown_holds']==[] for c in packet['contributors'])
        exported=json.loads((out/'findings-graded.json').read_text())
        selected=[f for f in exported['findings'] if f['file']==file and f['function']==function]
        assert len(selected)==1 and selected[0]['status'] in ('suspicious','dark')


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('location',['target','other_function','checked','missing_inventory',
                                    'same_name_other_line','ambiguous_same_line','old_cache_poison','stale_inventory',
                                    'same_line_other'])
def test_real_source_scanner_confirmation_path_remains_scoped(tmp_path,monkeypatch,location):
    from packages.semgrep.runner import is_available
    if not is_available():pytest.skip('requires Root-owned real Semgrep; skip is not qualification')
    target,out=tmp_path/'target',tmp_path/'run'
    target.mkdir();out.mkdir()
    body='_, _ = decode("bad"); return nil' if location=='target' else '_, err := decode("bad"); if err != nil { return err }; return nil'
    other='func Other() error { _, _ = decode("bad"); return nil }' if location not in ('target','checked') else ''
    if location=='same_line_other':other='; func Other() error { _, _ = decode("bad"); return nil }'
    source='package p\nimport "errors"\nfunc decode(s string) (int,error) { return 0, errors.New("bad") }\nfunc Read() error { '+body+' }'+('' if location=='same_line_other' else '\n')+other+'\n'
    (target/'record.go').write_text(source)
    inv=build_inventory(str(target),str(out),parallel=False,extensions={'.go'})
    if location=='same_name_other_line':
        # A first-name lookup would borrow the earlier occurrence's end.
        entry=next(f for f in inv['files'] if f['path']=='record.go')
        read=next(i for i in entry['items'] if i['name']=='Read')
        earlier=dict(read,line_start=1,line_end=1)
        entry['items'].insert(0,earlier)
    if location=='ambiguous_same_line':
        entry=next(f for f in inv['files'] if f['path']=='record.go')
        read=next(i for i in entry['items'] if i['name']=='Read')
        entry['items'].append(dict(read,line_end=99))
    if location=='stale_inventory':
        entry=next(f for f in inv['files'] if f['path']=='record.go')
        entry['sha256']='0'*64
        next(i for i in entry['items'] if i['name']=='Read')['line_end']=99
    if location=='old_cache_poison':
        # Test-only poison of legacy cache cannot broaden the actual scope.
        monkeypatch.setitem(orch._line_end_cache,(str(target),'record.go','Read'),99)
    save_checklist(out,inv)
    rule=tmp_path/'explicit-error-discard.yaml'
    rule.write_text('rules:\n- id: explicit-error-discard\n  languages: [go]\n  message: decode error is discarded\n  severity: WARNING\n  metadata:\n    cwe: CWE-252\n  pattern: _, _ = decode(...)\n')
    # Configure an actual specific checker; never substitute _run_tool_chain,
    # its result, confirmation flags, receipts or source/class/span binding.
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k:[{'type':'semgrep','config':{'rule':str(rule)}}])
    actual_scans=[]
    original_scanner=orch.run_semgrep_sweep
    def observed_scanner(**kwargs):
        actual_scans.append((kwargs['file_path'],kwargs['function_name'],kwargs['line_start'],kwargs['line_end']))
        return original_scanner(**kwargs)
    monkeypatch.setattr(orch,'run_semgrep_sweep',observed_scanner)
    hypothesis='Ignored error return from decode'
    outcome=orch.ReviewOutcome(file='record.go',function='Read',line=4,status='suspicious',
        body='Controlled review candidate.',hypothesis=hypothesis,
        hypotheses=[{'mechanism':hypothesis,'confidence':'high'}],
        review_result={'hypothesis':hypothesis,'cwe':'CWE-252','hypotheses':[{'mechanism':hypothesis,'confidence':'high'}]})
    result=orch.OrchestratorResult(outcomes=[outcome],suspicious=1)
    config=orch.OrchestratorConfig(target_path=target,out_dir=out,
                                  inventory=None if location=='missing_inventory' else inv,
                                  joern_overrides={'enabled':False},
                                  on_demand_synthesis=False,validate=False,dynamic_validation=False)
    unresolvable=location in ('missing_inventory','ambiguous_same_line','stale_inventory','same_line_other')
    class UnavailableScopeCache:
        def lookup(self,*args,**kwargs):
            raise AssertionError('unresolved scope must not query or borrow SARIF matches')
    promoted=orch._promote_suspicious_one(result,config,0,outcome,checklist=inv,
                                        sarif_cache=UnavailableScopeCache() if unresolvable else None)
    if location in ('missing_inventory','ambiguous_same_line','stale_inventory','same_line_other'):
        assert actual_scans == []  # unknown/ambiguous/stale scope never scanned
    else:
        assert actual_scans == [('record.go','Read',4,4)]
    if location=='target':
        assert promoted is not None and promoted.status=='finding'
        assert 'explicit-error-discard' in promoted.evidence_tool
        assert result.sweep_promoted==1
    else:
        assert promoted is None and result.outcomes[0].status=='suspicious'
        assert result.sweep_promoted==0
