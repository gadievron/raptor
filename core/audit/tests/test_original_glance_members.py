"""UNRUN original batch/Full producer controls; not publication acceptance.

The actual original security prompt/schema is retained. SDK calls below use
only the maintained HTTPX MockTransport fixture. Resource admission is future.
"""
from contextlib import contextmanager
from copy import deepcopy
from dataclasses import replace
from time import monotonic
import json

import pytest

from core.audit import orchestrator
from core.audit import knowledge_resume_normal as normal
from core.audit import original_glance_members as members
from core.audit.batch_glance import make_batch_review_fn
from core.audit.knowledge_calls import _current, KnowledgeCallRefused
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.knowledge_study import _prepare, _register_original_ordinary_source
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock, run_lock_path
from core.concepts.subject_study import StudySubjects, StudySubject
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def original_case(tmp_path,sdk_clients,*,study_job_call_limit=2):
    target=tmp_path/'target';target.mkdir()
    texts={'first.py':'def first():\n    return 1\n',
           'second.py':'def second():\n    return 2\n',
           'fourth.py':'def invoker():\n    return first()\n'}
    for path,text in texts.items():(target/path).write_text(text)
    out=tmp_path/'run'
    # Explicit full-schema fixture ceiling, not a production/governor patch.
    bundle=sdk_clients(cap=20.0,token_cap=1000000,max_calls=20,run_dir=out)
    assert bundle.client.config.primary_model.max_tokens==16
    save_json(out/'audit-run-config.json',{'target_path':str(target.resolve())})
    config=orchestrator.OrchestratorConfig(target_path=target,out_dir=out,
        immediate_verify=False,sweep_validate_findings=False)
    config.llm_budget_client=bundle.client
    config.llm_client=bundle.client
    config._knowledge_checkpoint_requirement='required'
    config._knowledge_checkpoint_policy='bc63-core-v1'
    config.study_job_call_limit=study_job_call_limit
    config.run_deadline_monotonic=monotonic()+60
    inventory={'files':[{'path':'fourth.py','items':[{'kind':'function','name':'invoker',
        'line_start':1,'line_end':2}]}]}
    config.inventory=inventory
    handle=acquire_run_lock(out,"owned-original-glance-full-control");runtime=None
    try:
        assert handle is not None and handle.held
        assert handle.lock_path==run_lock_path(out)
        runtime=normal.initialize_original_normal_runtime(config,
            deadline_monotonic=config.run_deadline_monotonic)
        # Actual original post-inventory producer, not a seeded runtime field.
        assert orchestrator._knowledge_runtime_for_run(config,inventory,start_time=monotonic()) is runtime
        assert runtime._caller_inventory is inventory
        contexts=[{'file':path,'function':path[:-3],'line_start':1,'line_end':2,
            'source':texts[path],'language':'python'} for path in ('first.py','second.py')]
        yield runtime,config,contexts,bundle
    finally:
        try:
            if runtime is not None:runtime.close('original batch control terminal')
        finally:handle.release()


def full_body():
    return {'hypothesis':'','counter_hypothesis':'','counter_direction':'refutes_vuln',
        'hypotheses':[],'body':'Ordinary source review; no finding asserted.',
        'cwe':'','verdict_rationale':'No finding.','status':'clean',
        'reading_list':[{'subject':'invoker','resolution':'identifier','context':'first question'},
                        {'subject':'invoker','resolution':'identifier','context':'second question'}],
        'language_reference_requests':[{'topic':'integer arithmetic definedness',
            'needed_for':'Separate language premise','entry_id':'c.integer-definedness'}],
        'caller_context_requests':[{'file':'fourth.py','function':'invoker',
            'line_start':1,'reason':'first caller question'},
            {'file':'fourth.py','function':'invoker',
            'line_start':1,'reason':'second caller question'}]}


def responses(bundle,contexts):
    def transform(response):
        message=response['choices'][0]['message']
        if len(bundle.state['requests'])==1:
            message.clear();message.update(role='assistant',content=json.dumps([
                {'file':ctx['file'],'function':ctx['function'],'line_start':1,
                 'status':'suspicious','body':'Original member lead'} for ctx in contexts]))
        else:
            value=json.dumps(full_body())
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=value
            else:message['content']=value
        return response
    bundle.state['transform']=transform


def original_batch(runtime,config,contexts,bundle):
    return make_batch_review_fn(bundle.client,original_runtime=runtime)(contexts,config)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_shared_glance_full_and_caller_question_union(tmp_path,sdk_clients,monkeypatch):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        from contextvars import ContextVar
        from pathlib import Path
        from core.audit import primary_review_input as primary
        from core.llm import prepared_admission
        measuring=ContextVar('owned_batch_target_measurement',default=None)
        physical=[];pure=[]
        current=primary.PrimaryReviewInput.current
        resolve=Path.resolve
        original_pure=members._issued_batch_current
        def measured_current(receipt,ctx):
            token=measuring.set(receipt)
            try:return current(receipt,ctx)
            finally:measuring.reset(token)
        def measured_resolve(path,*args,**kwargs):
            receipt=measuring.get()
            if receipt is not None and path==receipt.config.target_path:
                assert prepared_admission._original_admission_callback_active_here() is False
                assert not runtime._lock._is_owned() and not runtime._assessment_owners.lock._is_owned()
                physical.append(receipt.origin.file)
            return resolve(path,*args,**kwargs)
        def observed_pure(*args):
            pure.append(prepared_admission._original_admission_callback_active_here())
            return original_pure(*args)
        monkeypatch.setattr(primary.PrimaryReviewInput,'current',measured_current)
        monkeypatch.setattr(Path,'resolve',measured_resolve)
        monkeypatch.setattr(members,'_issued_batch_current',observed_pure)
        wires=[]
        def original_wire(request):
            scope=_current.get()
            pending,=bundle.client._attempt_reservation_store.pending()
            assert pending['work_id']==scope.work_id
            assert 0<pending['reservation_tokens']<=1000000
            if not wires:
                assert len(scope.beneficiaries)==2
                for ctx in contexts:
                    key=(ctx['file'],ctx['function'],1)
                    assert runtime._calls[key]==original_controller(runtime).state.floor(key)['calls']==1
            wires.append(request)
        bundle.state['handler']=original_wire
        outcomes=original_batch(runtime,config,contexts,bundle)
        assert len(wires)==1 and len(outcomes)==2
        assert {'first.py','second.py'}<=set(physical) and True in pure
        store=bundle.client._attempt_reservation_store
        assert len(store._rows)==1 and not store.pending()
        first_owner=runtime._assessment_owners.current[('first.py','first',1)]
        full=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))
        returned=full(outcomes[0],contexts[0],config)
        assert len(wires)==2 and returned.status=='clean'
        actual_full=json.loads(wires[1].content)
        schema=actual_full['tools'][0]['function']['parameters']
        assert {'hypothesis','counter_hypothesis','counter_direction','hypotheses',
            'body','cwe','verdict_rationale','status'}<=set(schema['required'])
        assert runtime._assessment_owners.current[first_owner.occurrence].generation==first_owner.generation+1
        key=('first.py','first',1)
        assert runtime._calls[key]==original_controller(runtime).state.floor(key)['calls']==2
        assert runtime._calls[('second.py','second',1)]==1
        # The second distinct original member returns the SAME question text.
        # Its pipeline request IDs must remain distinct in one source packet.
        second_return=full(outcomes[1],contexts[1],config)
        assert second_return.status=='clean' and len(wires)==3
        records=tuple(runtime._original_full_question_unions.values())
        assert len(records)==2
        record=records[0]
        union=record[3]
        assert union.publication_state=='PENDING_ORIGINAL_PRIVATE_PUBLICATION'
        material=union._producer_material
        assert material.normalized_original is not None
        annotation=material.runtime_annotation
        assert annotation is not None and annotation.completed.is_set()
        assert annotation.original_material is material.normalized_original
        assert annotation.incoming_result is material.normalized_original.result
        assert annotation.outgoing_result is returned.review_result and annotation.outgoing_result is not annotation.incoming_result
        assert returned.review_result['review_claims'] is annotation.history
        assert material.fields_witness==material.normalized_original.fields_witness
        assert material.without_runtime_history==material.normalized_original.without_runtime_history
        raw=dict(union.raw_fields_json)
        assert len(json.loads(raw['reading_list']))==2
        assert len(json.loads(raw['caller_context_requests']))==2
        assert len({request.request_id for request in union.requests})==len(union.requests)
        assert {'target_study','language_reference'}<=set(getattr(r,'kind',None) for r in union.requests)
        targets=tuple(r for r in union.requests if getattr(r,'kind',None)=='target_study')
        assert len(targets)==2 and targets[0].context!=targets[1].context
        assert all(runtime._request_status[r.request_id]['state']=='pending_original_private_publication'
                   for r in targets)
        assert any(answer.material is not None and answer.material.file=='fourth.py'
                   for answer in union.caller_inputs)
        targets=tuple(r for item in records for r in item[3].requests
                      if getattr(r,'kind',None)=='target_study')
        assert len(targets)==4 and len({r.request_id for r in targets})==4
        assert len({(r.subject,r.context) for r in targets})==2
        plan=_prepare(targets,runtime,config)
        for request in targets:
            assert {m.file for m in plan.request_context[request.request_id]}>={request.origin.file,'fourth.py'}
        subjects=StudySubjects(tuple(StudySubject(r.request_id,r.subject,r.context,r.resolution,r.origin.file)
            for r in targets),bind_packet=lambda p:runtime.bindings.bind(p,expected=plan.expected),
            request_items=plan.request_items,material_roots=plan.material_roots,
            request_context=plan.request_context)
        packet=subjects.prepare(plan.items,[])
        assert tuple(s.request_id for s in packet.subjects)==tuple(r.request_id for r in targets)
        assert {m.file for m in packet.materials}>={'first.py','second.py','fourth.py'}
        for request in targets:assert request.request_id in packet.prompt()
        with pytest.raises(ValueError,match='original_full_requests_require_private_publication'):
            _register_original_ordinary_source(runtime,subjects,targets,plan)
        with pytest.raises(ValueError,match='original_full_requests_require_private_publication'):
            _register_original_ordinary_source(runtime,subjects,tuple(replace(r) for r in targets),plan)
        before_calls=dict(runtime._calls)
        with pytest.raises(ValueError):full(outcomes[0],contexts[0],config)
        assert runtime._calls==before_calls and len(wires)==3
        # Cost once per real SDK row, never multiplied by native beneficiaries.
        assert len(store._rows)==3 and not store.pending()
        assert bundle.client.reported_spend_usd==pytest.approx(
            sum(row['cost_usd'] for row in store.reported()))


@pytest.mark.fresh_process
@pytest.mark.slow
def test_one_exhausted_beneficiary_refuses_whole_original_batch(tmp_path,sdk_clients):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        def empty(response):
            body=full_body();body.update(reading_list=[],language_reference_requests=[],caller_context_requests=[])
            message=response['choices'][0]['message']
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(body)
            else:message['content']=json.dumps(body)
            return response
        bundle.state['transform']=empty
        review=runtime.wrap_primary_source_review(make_review_fn(bundle.client,escalate_clean=False))
        gap={'file':'first.py','name':'first','line_start':1}
        # Reach the actual original cap through six genuine native SDK calls,
        # never by seeding a counter/floor/Scope or changing the policy.
        assert runtime._policy['max_model_calls']==6
        for _ in range(6):runtime.wrap_unit(lambda actual_gap:review(contexts[0],config))(gap)
        before=len(bundle.state['requests'])
        with pytest.raises(KnowledgeCallRefused) as refused:
            original_batch(runtime,config,contexts,bundle)
        assert refused.value.reason=='unit_admission'
        assert len(bundle.state['requests'])==before
        controller=original_controller(runtime)
        for key,expected in [(('first.py','first',1),6),(('second.py','second',1),0)]:
            assert runtime._calls.get(key,0)==controller.state.floor(key)['calls']==expected
        assert not bundle.client._attempt_reservation_store.pending()


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('phase',['after_prompt_before_wal','after_real_wal','after_real_wal_ack_error'])
def test_source_drift_refuses_all_beneficiaries_without_partial_native_commit(tmp_path,sdk_clients,monkeypatch,phase):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        controller=original_controller(runtime)  # Retained original floor reader, not a new admission.
        changed=[]
        def change():
            if not changed:
                (config.target_path/'second.py').write_text('def second():\n    return 3\n')
                changed.append(True)
        if phase=='after_prompt_before_wal':
            original=members._record_batch_prompt
            def record(*args,**kwargs):
                value=original(*args,**kwargs);change();return value
            monkeypatch.setattr(members,'_record_batch_prompt',record)
        else:
            controller=original_controller(runtime);original=controller._append
            def append(kind,body,deadline):
                receipt=original(kind,body,deadline)
                if kind=='consumption_reserved' and body['work_id'].startswith('glance:'):
                    if phase=='after_real_wal_ack_error':
                        raise OSError('owned durable append acknowledgement fault')
                    change()
                return receipt
            monkeypatch.setattr(controller,'_append',append)
        with pytest.raises(KnowledgeCallRefused) as refused:
            original_batch(runtime,config,contexts,bundle)
        expected_reason=('checkpoint_original_admission_unavailable'
                         if phase=='after_real_wal_ack_error' else 'unit_admission')
        assert refused.value.reason==expected_reason
        assert changed or phase=='after_real_wal_ack_error'
        assert bundle.state['requests']==[]
        # A lost append acknowledgement deliberately poisons the producer;
        # its retained original writer still supplies the measured DATA floor.
        keys={('first.py','first',1),('second.py','second',1)}
        expected=0 if phase=='after_prompt_before_wal' else 1
        assert all(runtime._calls.get(key,0)==expected for key in keys)
        assert all(controller.state.floor(key)['calls']==expected for key in keys)
        if expected:assert keys<=runtime._unknown_calls
        assert not bundle.client._attempt_reservation_store.pending()
        assert bundle.client.reported_spend_usd==0


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('change',['copied_result','changed_result','changed_source'])
def test_only_original_unchanged_member_can_enter_full(tmp_path,sdk_clients,change):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        outcomes=original_batch(runtime,config,contexts,bundle)
        assert len(bundle.state['requests'])==1
        candidate=outcomes[0]
        if change=='copied_result':candidate=deepcopy(candidate)
        elif change=='changed_result':candidate.body='rewritten after actual return'
        else:(config.target_path/'first.py').write_text('def first():\n    return 7\n')
        full=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))
        with pytest.raises(ValueError):full(candidate,contexts[0],config)
        assert len(bundle.state['requests'])==1
        assert all(runtime._calls[(ctx['file'],ctx['function'],1)]==1 for ctx in contexts)


@pytest.mark.parametrize('change',['replacement','foreign_config','closed_runtime'])
def test_original_post_inventory_attach_has_no_foreign_or_partial_rebind(tmp_path,sdk_clients,change):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        original=runtime._caller_inventory
        assert orchestrator._knowledge_runtime_for_run(config,original,start_time=monotonic()) is runtime
        if change=='replacement':
            config.inventory=deepcopy(original)
            call=lambda:orchestrator._knowledge_runtime_for_run(config,config.inventory,start_time=monotonic())
        elif change=='foreign_config':
            foreign=orchestrator.OrchestratorConfig(target_path=config.target_path,out_dir=config.out_dir)
            call=lambda:members.attach_original_run_inventory(runtime,foreign,original)
        else:
            runtime.close('actual original close before inventory re-entry')
            call=lambda:members.attach_original_run_inventory(runtime,config,original)
        with pytest.raises(ValueError):call()
        assert runtime._caller_inventory is original
        assert bundle.state['requests']==[]


@pytest.mark.fresh_process
@pytest.mark.slow
def test_public_worker_markers_do_not_issue_original_full_questions(tmp_path,sdk_clients):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        outcomes=original_batch(runtime,config,contexts,bundle)
        def handmade(ctx,actual_config):
            return orchestrator.ReviewOutcome(file=ctx['file'],function=ctx['function'],
                status='clean',body='untrusted replacement worker DTO',review_result=full_body())
        handmade._knowledge_observed_client_contract=True  # Deliberate forged public marker.
        returned=members._wrap_original_full_review(runtime,handmade)(outcomes[0],contexts[0],config)
        assert returned.body=='untrusted replacement worker DTO'
        assert len(bundle.state['requests'])==1
        assert runtime._original_full_question_unions=={}
        # No lexical maintained _single_pass/final-outcome join exists. Neither
        # its real owner nor a public marker upgrades these pending request DTOs.
        requests=tuple(runtime._requests.values())
        assert requests and all(members.original_full_request_pending(runtime,r) for r in requests)
        assert all(runtime._request_status[r.request_id]['state']=='pending_original_private_publication'
                   for r in requests)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_full_native_return_question_mutation_does_not_issue_union(tmp_path,sdk_clients):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        outcomes=original_batch(runtime,config,contexts,bundle)
        original=make_review_fn(bundle.client,escalate_clean=False)
        def changed(ctx,actual_config):
            outcome=original(ctx,actual_config)  # Actual SDK + lexical native join.
            outcome.review_result['reading_list'][0]['context']='injected after actual return'
            return outcome
        changed._knowledge_observed_client_contract=True
        returned=members._wrap_original_full_review(runtime,changed)(outcomes[0],contexts[0],config)
        assert returned.review_result['reading_list'][0]['context']=='injected after actual return'
        assert len(bundle.state['requests'])==2 and not bundle.client._attempt_reservation_store.pending()
        assert runtime._original_full_question_unions=={}
        assert runtime._calls[('first.py','first',1)]==2
        assert original_controller(runtime).state.floor(('first.py','first',1))['calls']==2


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('kind',['direct_fake','delegating_fake','class_override','custom_client'])
def test_public_client_wrappers_cannot_replace_native_full_return(tmp_path,sdk_clients,monkeypatch,kind):
    from core.llm.budget_errors import LLMCallAdmissionRefused
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        outcomes=original_batch(runtime,config,contexts,bundle)
        called=[]
        genuine=bundle.client.generate_structured
        def replacement(*args,**kwargs):
            called.append(kind)
            if kind=='delegating_fake':
                real=genuine(*args,**kwargs)
                return replace(real,result={'status':'clean','reading_list':[{'subject':'injected','context':'not returned'}]})
            return {'status':'clean','reading_list':[{'subject':'injected','context':'no original SDK return'}]}
        real_client=bundle.client
        client=real_client
        if kind=='class_override':
            monkeypatch.setattr(type(client),'generate_structured',replacement)
        elif kind=='custom_client':
            class DelegatingClient:
                def __getattr__(self,name):return getattr(real_client,name)
                def generate_structured(self,*args,**kwargs):
                    called.append(kind)
                    real=genuine(*args,**kwargs)
                    return replace(real,result={'status':'clean','reading_list':[]})
            client=DelegatingClient()
        else:
            monkeypatch.setattr(client,'generate_structured',replacement)
        full=members._wrap_original_full_review(runtime,make_review_fn(client,escalate_clean=False))
        with pytest.raises((ValueError,LLMCallAdmissionRefused)):
            full(outcomes[0],contexts[0],config)
        assert called==[] and len(bundle.state['requests'])==1
        assert runtime._original_full_question_unions=={}
        assert all(runtime._calls[(ctx['file'],ctx['function'],1)]==1 for ctx in contexts)
        assert all(original_controller(runtime).state.floor((ctx['file'],ctx['function'],1))['calls']==1
                   for ctx in contexts)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('change',['copied_coerce','inplace_coerce'])
def test_original_sdk_result_cannot_be_replaced_or_mutated_by_coerce(tmp_path,sdk_clients,monkeypatch,change,caplog):
    from core.llm import structured_call
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        outcomes=original_batch(runtime,config,contexts,bundle)
        original=structured_call.unwrap_structured_response
        def altered(response,**kwargs):
            call=original(response,**kwargs)
            if change=='copied_coerce':return replace(call,result=deepcopy(call.result))
            call.result['reading_list'][0]['context']='not the original native result'
            return call
        monkeypatch.setattr(structured_call,'unwrap_structured_response',altered)
        returned=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))(
            outcomes[0],contexts[0],config)
        assert returned.status=='clean'
        assert len(bundle.state['requests'])==2 and not bundle.client._attempt_reservation_store.pending()
        assert runtime._calls[('first.py','first',1)]==2
        assert runtime._original_full_question_unions=={}
        assert all(members.original_full_request_pending(runtime,r) for r in runtime._requests.values())
        failures=[record.exc_info[1] for record in caplog.records
            if record.name=='core.audit.knowledge_runtime' and record.exc_info
                and 'original_full_return_not_native_producer_issued:record_original_full_sdk_return' in str(record.exc_info[1])]
        assert failures and isinstance(failures[-1].__cause__,ValueError)
        assert failures[-1].__cause__.args==('original_full_sdk_coerce_replaced_result',)



@pytest.mark.fresh_process
@pytest.mark.slow
def test_post_wire_method_replacement_retains_real_return_and_consumed_floor(tmp_path,sdk_clients,monkeypatch):
    from core.llm.budget_errors import LLMCallAdmissionRefused
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        outcomes=original_batch(runtime,config,contexts,bundle)
        fabricated=[]
        def replacement(*args,**kwargs):
            fabricated.append(True)
            return {'status':'clean','body':'fabricated public wrapper'}
        def original_wire(request):
            if len(bundle.state['requests'])==2:
                monkeypatch.setattr(bundle.client,'generate_structured',replacement)
        bundle.state['handler']=original_wire
        full=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))
        with pytest.raises(LLMCallAdmissionRefused) as stopped:
            full(outcomes[0],contexts[0],config)
        assert fabricated==[] and len(bundle.state['requests'])==2
        actual=stopped.value._original_native_return
        assert actual.valid is False and actual.method=='generate_structured'
        assert actual.response.result['body']==full_body()['body']
        assert runtime._calls[('first.py','first',1)]==2
        assert original_controller(runtime).state.floor(('first.py','first',1))['calls']==2
        assert ('first.py','first',1) in runtime._unknown_calls
        assert not bundle.client._attempt_reservation_store.pending()
        assert len(bundle.client._attempt_reservation_store.reported())==2
        assert runtime._original_full_question_unions=={}
