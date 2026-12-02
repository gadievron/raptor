"""Conditional DOM reading through original native context and SDK transport."""
from contextlib import ExitStack
import json

import pytest
from core.audit import orchestrator as orch, pipeline, primary_review_input as primary
from core.audit.reference_foundation import foundation_answers, foundation_required_for_file
from core.audit.resume import save_run_config
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.inventory import build_inventory, save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


def test_js_ts_reading_is_same_conditional_platform_rule_not_target_claim():
    js,=foundation_answers('javascript',request_id='owned-js')
    ts,=foundation_answers('typescript',request_id='owned-ts')
    assert js.status==ts.status=='needs_target_facts'
    assert js.selection_origin==ts.selection_origin=='initial'
    left,right=js.entries[0],ts.entries[0]
    assert left.rule==right.rule and left.conditions==right.conditions
    assert left.required_target_facts==right.required_target_facts
    assert left.citations==right.citations
    assert js.correspondence_ids==ts.correspondence_ids==()
    assert 'actual runtime/platform and DOM API identity' in js.missing_facts
    assert 'createHTMLDocument' in left.rule and 'not by itself evidence of script execution' in left.rule
    assert 'Unknown consumers and escape effects remain unresolved' in ' '.join(left.conditions)
    assert 'custom, shadowed, rebound or replaced' in ' '.join(left.conditions)
    assert foundation_required_for_file('unit.js') and foundation_required_for_file('unit.ts')
    assert foundation_answers('javascript',request_id='binary',binary=True)==()


SOURCES={
    'active': 'export function render(s) {\n document.body.innerHTML = "<p>" + s + "</p>";\n}',
    'created': 'export function render(s) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = "<p>" + s + "</p>";\n}',
    'escape': 'export function render(s, consume) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = "<p>" + s + "</p>";\n consume(local);\n}',
    'rebound': 'export function render(document, s) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = "<p>" + s + "</p>";\n}',
    'returned': 'export function render(s) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = s;\n return local;\n}',
    'stored': 'export function render(s) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = s;\n globalThis.saved = local;\n}',
    'closure': 'export function render(s) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = s;\n return () => local;\n}',
    'activated': 'export function render(s) {\n const local = document.implementation.createHTMLDocument("");\n local.body.innerHTML = s;\n document.body.appendChild(local.body);\n}',
}


@pytest.mark.slow
@pytest.mark.parametrize('language,suffix',[('javascript','.js'),('typescript','.ts')])
@pytest.mark.parametrize('variant',list(SOURCES))
@pytest.mark.parametrize('status',['clean','suspicious'])
def test_original_native_dom_reference_reaches_sdk_without_deciding_response(
        sdk_clients,tmp_path,monkeypatch,language,suffix,variant,status):
    target,out=tmp_path/'target',tmp_path/'run'
    target.mkdir()
    file='unit'+suffix
    (target/file).write_text(SOURCES[variant])
    inv=build_inventory(str(target),str(out),parallel=False,scope=[file])
    save_checklist(out,inv)
    model='claude-haiku-4-5-20251001'
    save_run_config(out,{'target_path':str(target.resolve()),'models':['anthropic/'+model],
        'scope':[file],'functions':['render'],'pins':[file+':render'],'budget':1,
        'max_cost_usd':2.0,'max_calls':1,'max_tokens':300000,'unit_model_call_limit':1,
        'max_seconds':600,'max_workers':1,'review_passes':1})
    # No target tool execution, no proof witnesses. Native reference creation,
    # context formatting/fit/delivery, source binding and SDK owner stay real.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k: ({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k: ({},None))
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k: [])
    monkeypatch.setattr(orch,'_sweep_validate',lambda outcome,*a,**k: outcome)
    monkeypatch.setattr(orch,'_proactive_validate',lambda outcome,*a,**k: outcome)
    lock=acquire_run_lock(out,'native conditional DOM reference transport regression')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=1,token_cap=300000,
                           model_name=model,max_output_tokens=8192)
        captured=[]
        def wire(request):
            receipt=primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.occurrence==(file,'render',1)
            captured.append(json.loads(request.content))  # body only, never headers
        # Pure metadata probe: neither diagnosis is claimed correct for any
        # variant. Inert SDK response stays unchanged by this reference note.
        hypothesis='Controlled transport candidate, not an adjudicated defect.'
        supplied={'status':status,'cwe':'' if status=='clean' else 'CWE-20',
            'body':'Controlled source-independent response metadata.',
            'hypothesis':'' if status=='clean' else hypothesis,
            'hypotheses':[] if status=='clean' else [{'mechanism':hypothesis,'confidence':'high'}],
            'verdict_rationale':'Controlled response; applicability remains unestablished.',
            'counter_hypothesis':'','counter_direction':'refutes_vuln',
            'reading_list':[],'language_reference_requests':[],'caller_context_requests':[]}
        def transform(response):
            for block in response['content']:
                if block['type']=='tool_use':block['input']=supplied.copy()
                elif block['type']=='text':block['text']=json.dumps(supplied)
            return response
        bundle.state['handler'],bundle.state['transform']=wire,transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,
            scope=[file],functions=['render'],pins=[file+':render'],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=1,max_tokens=300000,
            unit_model_call_limit=1,max_seconds=600,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,pre_scan=False,on_demand_synthesis=False,immediate_verify=False)
        with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        request,=captured
        text=json.dumps(request['messages'],ensure_ascii=False)
        assert 'createHTMLDocument constructs a new document tree' in text
        assert 'Scripting is disabled for nodes' in text
        assert 'calling it does not expose lexical locals' in text
        assert 'Scope exit is not escape' in text
        assert 'innerHTML-created script elements do not execute by default' in text
        assert 'event handlers can execute' in text
        assert 'Trusted Types' in text
        system_text=json.dumps(request.get('system'),ensure_ascii=False)
        assert 'LEXICAL SCOPE AND ESCAPE' in system_text
        assert 'downstream validation' in system_text
        assert 'Unknown consumers and escape effects remain unresolved' in text
        assert 'custom, shadowed, rebound or replaced' in text
        assert 'reference does not establish source/build/module correspondence' in text
        assert 'https://dom.spec.whatwg.org/' in text
        assert 'https://html.spec.whatwg.org/' in text
        if variant=='escape':assert 'consume(local)' in text
        if variant=='rebound':assert 'render(document, s)' in text
        for name,fragment in [('returned','return local'),('stored','globalThis.saved'),('closure','return () => local'),('activated','appendChild(local.body)')]:
            if variant==name:assert fragment in text
        outcome,=result.outcomes
        assert outcome.review_result['status']==supplied['status']
        assert outcome.review_result['cwe']==supplied['cwe']
        assert outcome.review_result['body']==supplied['body']
        rows=outcome.review_result['language_reference_delivery']
        entry_id=language+'.dom-document-execution-context'
        row,=[r for r in rows if any(e['id']==entry_id for e in r['entries'])]
        assert row['delivered'] is True and row['answer_status']=='needs_target_facts'
        assert row['correspondence_ids']==[]
        assert 'actual runtime/platform and DOM API identity' in row['missing_facts']
        assert bundle.client._attempt_reservation_store.pending()==[]


@pytest.mark.parametrize('suffix,language,pack',[
    ('.jsx','javascript','javascript-security-3'),
    ('.tsx','tsx','tsx-security-3'),
])
def test_dom_alias_uses_existing_canonical_language_and_pack(suffix,language,pack):
    from core.inventory.languages import detect_language
    assert detect_language('unit'+suffix)==language
    assert foundation_required_for_file('unit'+suffix)
    answer,=foundation_answers(language,request_id='owned-alias',file='unit'+suffix)
    assert answer.status=='needs_target_facts' and answer.pack_version==pack
    assert answer.entries[0].entry_id==language+'.dom-document-execution-context'
    js,=foundation_answers('javascript',request_id='owned-base')
    assert answer.entries[0].rule==js.entries[0].rule
    assert answer.entries[0].conditions==js.entries[0].conditions
    assert answer.entries[0].citations==js.entries[0].citations


@pytest.mark.slow
@pytest.mark.parametrize('language,suffix',[('javascript','.jsx'),('tsx','.tsx')])
def test_original_native_dom_alias_bootstrap_delivery(sdk_clients,tmp_path,monkeypatch,language,suffix):
    # Same native bootstrap/formatter/SDK assertions as the original-language
    # matrix, one finite alias control each. No additional paid corpus target.
    test_original_native_dom_reference_reaches_sdk_without_deciding_response(
        sdk_clients,tmp_path,monkeypatch,language,suffix,'created','clean')
