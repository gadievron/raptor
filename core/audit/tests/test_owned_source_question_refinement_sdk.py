"""Original public SDK study scheduling; controlled replies confer no target proof."""
import hashlib
import json
import sys
import threading
import re
import os
from pathlib import Path
from contextlib import ExitStack

import pytest
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata

@pytest.mark.slow
@pytest.mark.parametrize('question_mode',['identifier','none','concept'])
def test_native_owned_source_question_precedes_optional_refinement(sdk_clients,tmp_path,monkeypatch,question_mode):
    # Own empty learning/registry/key state; keep all real loaders enabled.
    home=tmp_path/'home';home.mkdir()
    framework_state=tmp_path/'framework-state';framework_state.mkdir()
    monkeypatch.setenv('HOME',str(home))
    monkeypatch.setenv('RAPTOR_DIR',str(framework_state))
    monkeypatch.setenv('RAPTOR_REGISTRY_HOME',str(tmp_path/'registry'))
    monkeypatch.setenv('RAPTOR_SCORECARD_PATH',str(tmp_path/'scorecard.json'))
    monkeypatch.setenv('RAPTOR_LLM_CACHE','off')
    for key,suffix in [('XDG_CACHE_HOME','cache'),('XDG_CONFIG_HOME','config'),('XDG_STATE_HOME','state'),('XDG_DATA_HOME','data')]:
        monkeypatch.setenv(key,str(home/suffix))
    from core.config import RaptorConfig
    monkeypatch.setattr(RaptorConfig,'LOG_DIR',tmp_path/'runtime-out'/'logs')
    RaptorConfig.LOG_DIR.mkdir(parents=True,mode=0o700)
    from core.audit import pipeline,orchestrator as orch,primary_review_input as primary
    from core.security.prompt_envelope import unwrap_untrusted
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.knowledge_resume_runtime_hooks import original_controller
    from core.audit.resume import save_run_config
    from core.audit.run_lock import acquire_run_lock
    from core.inventory import build_inventory,save_checklist
    from core.run.metadata import tracked_run
    from core.testing.audit_shutdown import isolated_audit_shutdown
    from core.audit.refutation_source import capture_source_identity
    from core.audit.report import generate_report
    from core.audit.record import load_verified_audit_log
    from core.coverage.journal import require_complete_entries
    from core.coverage.ordinary_commit import descriptor,has_descriptor,row_admitted,KEY
    target,out=tmp_path/'target',tmp_path/'run';target.mkdir()
    FILE='unit.py'
    source='class Packet:\n    @property\n    def marker(self):\n        return "bounded declaration"\n\ndef inspect_packet(value):\n    return value.marker\n'
    (target/FILE).write_text(source)
    source_identity=capture_source_identity(target,FILE)
    inv=build_inventory(str(target),str(out),parallel=False,scope=[FILE])
    row,=inv['files']
    item,=[i for i in row['items'] if i.get('name')=='inspect_packet']
    assert (item['line_start'],item['line_end'])==(6,7)
    quality=row['extraction']
    assert quality['backend'].strip() not in ('','unknown')
    assert quality['parse_errors'] is False and quality['failed_phases']==[]
    save_checklist(out,inv)
    model='claude-haiku-4-5-20251001'
    save_run_config(out,{'target_path':str(target.resolve()),'models':['anthropic/'+model],
        'max_cost_usd':2.0,'max_calls':4,'max_tokens':300000,'unit_model_call_limit':3,
        'study_job_call_limit':1,'review_passes':1,'max_workers':1})
    # Existing optional mechanical seams only; no native review/study/lease/G substitution.
    monkeypatch.setattr(orch,'_run_mechanical_detectors',lambda *a,**k:({},set()))
    monkeypatch.setattr(orch,'_resolve_joern_evidence_raw',lambda *a,**k:({},None))
    monkeypatch.setattr(orch,'_hypothesis_to_tool_chain',lambda *a,**k:[])
    monkeypatch.setattr(orch,'_sweep_validate',lambda outcome,*a,**k:outcome)
    monkeypatch.setattr(orch,'_proactive_validate',lambda outcome,*a,**k:outcome)
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    observed={'dispatches':[],'admissions':[],'wires':[],'phase':None,'posted_study':[],'negative_checks':[]}
    begin=AuditKnowledgeRuntime.begin_original_ordinary_source_dispatch.__code__
    admit=AuditKnowledgeRuntime._admit_client_key.__code__
    previous=sys.getprofile();previous_thread=threading.getprofile()
    def profile(frame,event,arg):
        if (event=='return' and arg is True and frame.f_code.co_name=='should_defer_optional_refinement'
                and frame.f_code.co_filename.endswith('/source_question_refinement.py')):
            # Genuine native frame only; rejection checks create DATA copies,
            # never another runtime/owner/grant and never mutate native state.
            from copy import copy
            from core.audit.source_question_refinement import should_defer_optional_refinement as hint
            local=frame.f_locals;r,c,x,o=(local[k] for k in ('runtime','config','ctx','outcome'))
            checks=[hint(r,c,dict(x),o),hint(r,c,x,copy(o)),hint(r,object(),x,o),hint(None,c,x,o)]
            assert checks==[False]*4
            observed['negative_checks'].append(checks)
        if event=='return' and frame.f_code is begin and arg and arg[0] is not None:
            local=frame.f_locals
            observed['dispatches'].append((local['self'],tuple(local['requests']),local['packet'],arg[0]))
        if event=='return' and frame.f_code is admit and arg is True:
            local=frame.f_locals
            observed['admissions'].append((local['self'],local['key'],local['purpose']))
        if previous is not None:previous(frame,event,arg)
    lock=acquire_run_lock(out,'external public scalar study qualification')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out,'audit',target=str(target.resolve())))
        bundle=sdk_clients('anthropic',run_dir=out,cap=2,max_calls=4,token_cap=300000,
            model_name=model,max_output_tokens=8192)
        def wire(request):
            body=json.loads(request.content)
            assert body['model']==model and body.get('stream') in (None,False)
            store=bundle.client._attempt_reservation_store
            row,=store.pending()
            assert len(observed['wires'])<4
            if observed['dispatches'] and row['work_id']==observed['dispatches'][-1][3].lease_id:
                runtime,requests,packet,token=observed['dispatches'][-1]
                assert runtime.original_ordinary_study_dispatch_current(requests,token)
                key=runtime._key(requests[0].origin)
                assert runtime._calls[key]==original_controller(runtime).state.floor(key)['calls']==2
                assert all(r.origin.file==FILE and r.origin.function=='inspect_packet' and r.origin.line_start==6 for r in requests)
                assert all(m.material_id for m in packet.materials)
                # Traverse the actual provider payload, including messages and
                # tool/schema values. Private packet observations are comparison
                # data only; no answer may echo a provider-invisible identifier.
                def strings(value):
                    if isinstance(value,str):
                        yield value
                    elif isinstance(value,dict):
                        for k,v in value.items():
                            yield str(k)
                            yield from strings(v)
                    elif isinstance(value,list):
                        for v in value:yield from strings(v)
                # Persist only this owned generic fixture's bounded HTTP body.
                # No credentials/headers, external corpus, or production secrets.
                assert len(request.content)<=2_000_000
                wire_path=out/('TEST-OWNED-STUDY-WIRE-'+str(len(observed['posted_study']))+'.json')
                wire_path.write_bytes(request.content)
                frames=[]
                pattern=re.compile(r'<untrusted-([0-9a-f]+) kind="study_subjects" origin="review">\n.*?\n</untrusted-\1>',re.DOTALL)
                for text in strings(body):
                    for match in pattern.finditer(text):
                        decoded=unwrap_untrusted(match.group(0))
                        assert decoded!=match.group(0),'maintained unwrap rejected delivered frame'
                        frames.append(json.loads(decoded))
                assert len(frames)==1,'require exactly one actual delivered study_subjects packet'
                delivered=frames[0]
                assert type(delivered) is dict
                subjects=delivered['subjects'];materials=delivered['source_materials']
                assert type(subjects) is list and type(materials) is list
                request_ids=[subject.request_id for subject in packet.subjects]
                material_ids=[material.material_id for material in packet.materials]
                visible_request_ids=[row['request_id'] for row in subjects]
                visible_material_ids=[row['material_id'] for row in materials]
                fragment='    def marker(self):\n        return "bounded declaration"'
                sources=[row['source'] for row in materials]
                assert all(type(text) is str for text in sources)
                diagnostics={'request_ids':request_ids,'material_ids':material_ids,
                    'visible_request_ids':visible_request_ids,
                    'visible_material_ids':visible_material_ids,
                    'source_fragment_sha256':hashlib.sha256(fragment.encode()).hexdigest(),
                    'source_fragment_visible':any(fragment in text for text in sources),
                    'delivered_source_sha256':[hashlib.sha256(text.encode()).hexdigest() for text in sources],
                    'posted_body_path':str(wire_path),
                    'posted_body_sha256':hashlib.sha256(request.content).hexdigest(),
                    'delivered_subjects':subjects,'delivered_materials':materials}
                observed['posted_study'].append(diagnostics)
                assert request_ids and material_ids
                assert set(visible_request_ids)==set(request_ids) and len(visible_request_ids)==len(request_ids)
                assert set(visible_material_ids)==set(material_ids) and len(visible_material_ids)==len(material_ids)
                assert diagnostics['source_fragment_visible'],'decoded provider source lacks exact owned declaration'
                phase='study';generation=None
            else:
                receipt=primary._active_primary.get()
                assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
                assert receipt.owner.occurrence==(FILE,'inspect_packet',6)
                assert receipt.source.source_identity==source_identity
                phase='initial' if not observed['wires'] else ('continuation' if any(w['phase']=='study' for w in observed['wires']) else 'refinement')
                generation=receipt.owner.generation
                if phase=='continuation':
                    runtime,requests,packet,token=observed['dispatches'][-1]
                    key=runtime._key(requests[0].origin)
                    assert runtime._calls[key]==original_controller(runtime).state.floor(key)['calls']==3
                    assert 'The supplied marker definition returns the bounded declaration literal' in request.content.decode()
                    assert generation==observed['wires'][0]['generation']+1
            observed['phase']=phase
            observed['wires'].append({'phase':phase,'attempt_id':row['attempt_id'],
                'work_id':row['work_id'],'generation':generation,'body_sha256':hashlib.sha256(request.content).hexdigest()})
        def transform(response):
            phase=observed['phase']
            if phase=='study':
                runtime,requests,packet,token=observed['dispatches'][-1]
                assert runtime.original_ordinary_study_dispatch_current(requests,token)
                visible=observed['posted_study'][-1]
                assert {x.request_id for x in packet.subjects}==set(visible['visible_request_ids'])
                assert {x.material_id for x in packet.materials}==set(visible['visible_material_ids'])
                assert visible['source_fragment_visible']
                assert any('return "bounded declaration"' in row['source'] for row in visible['delivered_materials'])
                payload={'subject_answers':[{'request_id':subject['request_id'],'status':'partial',
                    'explanation':'The supplied marker definition returns the bounded declaration literal; this establishes no caller behavior.',
                    'reason':'Only supplied source declaration is available.',
                    'material_ids':[m['material_id'] for m in visible['delivered_materials']]} for subject in visible['delivered_subjects']]}
            else:
                payload={'status':'suspicious','body':'Controlled source-only assessment; no target safety claim.',
                    'hypothesis':'Unverified consequence requires the missing declaration.','hypotheses':[],'cwe':'','counter_hypothesis':'',
                    'counter_direction':'refutes_vuln','verdict_rationale':'Bounded controlled response.',
                    'reading_list':[{'subject':'Packet.marker','resolution':question_mode,'context':'understand observed property declaration'}] if phase=='initial' and question_mode!='none' else [],
                    'language_reference_requests':[],'caller_context_requests':[]}
            assert 'content' in response
            for block in response['content']:
                if block['type']=='tool_use':block['input']=payload
                elif block['type']=='text':block['text']=json.dumps(payload)
            return response
        bundle.state['handler']=wire
        bundle.state['transform']=transform
        monkeypatch.setattr(pipeline,'_make_llm_client',lambda opts:(bundle.client,[model],model))
        opts=pipeline.AuditPipelineOpts(target_path=target,out_dir=out,inventory=inv,scope=[FILE],
            functions=[FILE+':inspect_packet:6'],pins=[FILE+':inspect_packet'],budget=1,force=True,
            models=['anthropic/'+model],max_cost_usd=2,max_calls=4,max_tokens=300000,
            unit_model_call_limit=3,study_job_call_limit=1,max_workers=1,review_passes=1,batch_sloc_threshold=0,
            dynamic_validation=False,automatic_witnesses=False,validate=False,no_binary_oracle=True,
            auto_siblings=False,joern_overrides={'enabled':False},no_study_libraries=True,
            study_concept_seeding=False,cross_entry='off',edges=False,open_discovery=False,rank_gaps=False,
            verdict_reuse=False,iris=False,sage_recall=False,library_replay=False,cross_run_import=False,
            domain_model_import=False,annotations_read=False,triage=False,vendored_triage=False,
            prefilter_skip=False,pre_scan=False,on_demand_synthesis=False,immediate_verify=False)
        try:
            sys.setprofile(profile);threading.setprofile(profile)
            with isolated_audit_shutdown(orch):result=pipeline.run_audit_pipeline(opts)
        finally:
            sys.setprofile(previous);threading.setprofile(previous_thread)
            (out/'TEST-OWNED-CHAIN-OBSERVATIONS.json').write_text(json.dumps({
                'wires':observed['wires'],'admissions':[{'key':list(k),'purpose':p} for r,k,p in observed['admissions']],
                'dispatch_count':len(observed['dispatches']),'posted_study':observed['posted_study']},indent=2))
        diagnostics=[]
        for runtime,requests,packet,token in observed['dispatches']:
            diagnostics.append({'lease_id':token.lease_id,'events':runtime.events(),
                'requests':[{'subject':r.subject,'resolution':r.resolution} for r in requests],
                'calls':runtime._calls[runtime._key(requests[0].origin)]})
        (out/'TEST-OWNED-ADMISSION-DIAGNOSTIC.json').write_text(json.dumps(diagnostics,indent=2))
        if question_mode!='identifier':
            assert [x['phase'] for x in observed['wires']]==['initial','refinement','refinement']
            assert observed['negative_checks']==[]
            store=bundle.client._attempt_reservation_store
            invoices=store.reported()
            assert len(invoices)==3 and store.pending()==[] and store.gap is None
            assert all(row['call_class']=='review' for row in invoices)
            assert store.known_spend_usd==pytest.approx(sum(row['cost_usd'] for row in invoices))
            outcome,=result.outcomes
            g=outcome.review_result['review_claims'][KEY]
            current,=[r for r in require_complete_entries(out) if has_descriptor(r) and row_admitted(r,out_dir=out) and descriptor(r)['commit_id']==g['commit_id']]
            assert descriptor(current)['accounting_complete'] is True
            assert g['disposition']=='actual-original-refinement-merge'
            invoice_ids={a['attempt_id'] for c in g['contributors'] for a in c['reported_attempts']}
            assert invoice_ids=={row['attempt_id'] for row in invoices}
            assert all(c['unknown_holds']==[] for c in g['contributors'])
            if question_mode=='concept':
                trace=json.loads((out/'knowledge-results.json').read_text())
                req,=[r for r in trace['requests'] if r['kind']=='target_study']
                assert req['resolution']=='concept' and req['processing']['reason']=='source_concept_documentation_unavailable'
            assert capture_source_identity(target,FILE)==source_identity
            return
        assert observed['negative_checks'] and all(row==[False]*4 for row in observed['negative_checks'])
        assert [x['phase'] for x in observed['wires']]==['initial','study','continuation']
        assert len(observed['admissions'])==2  # Reviews only; study has its own issued dispatch admission.
        assert len({(id(r),k) for r,k,p in observed['admissions']})==1
        runtime,requests,packet,token=observed['dispatches'][0]
        key=runtime._key(requests[0].origin)
        assert runtime._calls[key]==3
        assert len([e for e in runtime.events() if e.get('event')=='continuation_completed'])==1
        assert not runtime.original_ordinary_study_dispatch_current(requests,token)
        store=bundle.client._attempt_reservation_store
        paid=store.reported()
        assert store.pending()==[] and store.gap is None and len(paid)==3
        assert {r['attempt_id'] for r in paid}=={w['attempt_id'] for w in observed['wires']}
        assert 0<store.known_spend_usd<=2
        assert store.known_spend_usd==pytest.approx(sum(r['cost_usd'] for r in paid))
        assert all(r['provider']=='anthropic' and r['model']==model for r in paid)
        study_row,=[r for r in paid if r['work_id']==token.lease_id]
        assert study_row['attempt_id']==observed['wires'][1]['attempt_id']
        outcome,=result.outcomes
        assert outcome.file==FILE and outcome.function=='inspect_packet' and outcome.status=='suspicious'
        admitted=[r for r in require_complete_entries(out) if has_descriptor(r) and row_admitted(r,out_dir=out)]
        final_commit=outcome.review_result['review_claims'][KEY]['commit_id']
        entry,=[row for row in admitted if descriptor(row)['commit_id']==final_commit]
        original=descriptor(entry)
        assert original['accounting_complete'] is True
        assert original['disposition']=='actual-original-scalar-continuation'
        assert outcome.review_result['review_claims'][KEY]['commit_id']==original['commit_id']
        contributors=original['contributors']
        assert all(c['unknown_holds']==[] for c in contributors)
        invoice_ids=[a['attempt_id'] for c in contributors for a in c['reported_attempts']]
        review_ids={observed['wires'][i]['attempt_id'] for i in (0,2)}
        assert set(invoice_ids)==review_ids and len(invoice_ids)==len(set(invoice_ids))
        assert {row['file'] for row in outcome.review_result['review_claims']['source_inputs']['sources']}=={FILE}
        # Scalar history is the genuine G predecessor + contributors, not
        # returned_panel_assessments (which correctly has zero scalar records).
        assert len(contributors)==2
        assert all(c['kind']=='actual-native-review-generation' for c in contributors)
        assert [c['owner_generation'] for c in contributors]==[observed['wires'][i]['generation'] for i in (0,2)]
        prior=original['predecessor_commit']
        assert type(prior) is dict and len(prior['row_sha256'])==64
        assert prior['descriptor']['disposition']=='original-single-native-completion'
        assert prior['descriptor']['contributors']==contributors[:1]
        assert prior['descriptor']['commit_id']!=original['commit_id']
        trace=json.loads((out/'knowledge-results.json').read_text())
        unit,=trace['units']
        assert unit['unit']==[FILE,'inspect_packet',6]
        assert unit['all_model_calls']==unit['owned_dispatch_attempts']==3
        assert unit['cycle']['max_model_calls']==3 and unit['cycle']['started']==1
        lease,=[row for row in trace['shared_study_jobs']['leases'] if row['lease_id']==token.lease_id]
        assert lease['counted_admissions']==1 and lease['accounting_known'] is True
        assert lease['active'] is False and lease['publication_closed'] is True
        assert lease['unknown_reasons']==[]
        report=generate_report(out,target_path=target)
        history=report['returned_panel_assessments']
        assert history['records']==[] and history['unadopted']==[] and history['partial_generations']==[]
        returned=report['returned_reviewer_assessments']
        assert returned['journal_complete'] is True
        assessment,=returned['records']
        assert assessment['origin']['pass_id']==contributors[1]['pass_id']
        assert assessment['source_inputs']['sources']==outcome.review_result['review_claims']['source_inputs']['sources']
        saved=json.loads((out/'findings-graded.json').read_text())
        assert saved['returned_panel_assessments']==history
        assert saved['returned_reviewer_assessments']==returned
        target_findings=[row for row in saved['findings'] if row.get('file')==FILE and row.get('function')=='inspect_packet' and row.get('line')==6]
        finding,=target_findings
        assert finding['status']=='suspicious'
        assert not [row for row in saved['clean_review_traces'] if row['scope']['file']==FILE and row['scope']['function']=='inspect_packet' and row['scope']['line']==6]
        assert list(load_verified_audit_log(out))
        assert capture_source_identity(target,FILE)==source_identity
