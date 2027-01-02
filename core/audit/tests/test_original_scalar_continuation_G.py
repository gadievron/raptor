"""UNRUN: original scalar source/unit/SDK return to original durable G ACK.

Only model JSON and optional metadata are fixtures. These controls construct no
lease, owner, completion, generation, reservation or publication receipt.
"""
from copy import copy
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
import sys
from time import monotonic
from pathlib import Path

import pytest

from core.audit import knowledge_study, orchestrator as orch
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import original_source_continuation as scalar
from core.audit.tests.test_original_ordinary_source_producer import (
    original_native_case, _reading_response, make_original_source_review,
    SOURCE_ONLY_REVIEW_SCHEMA)
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata)
from core.audit.tests.test_native_ordinary_continuation_producer import actual_json
from core.coverage import journal
from core.coverage.ordinary_commit import KEY, row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused


def _start_scalar_frame_observer(callback, *, targets, previous):
    """Keep the original callback/prior chain; bound only the no-prior path.

    Callers retain their own prior-profiler chaining verbatim. Consequently
    an existing profiler uses the original direct sys.setprofile path rather
    than chaining it again through TargetedFrameObserver._legacy.
    """
    if sys.getprofile() is not previous:
        raise RuntimeError('scalar observer profile changed before enrollment')
    if previous is None:
        observer = TargetedFrameObserver(callback, targets).start()
        return observer.close
    sys.setprofile(callback)
    def close_original_profile():
        sys.setprofile(previous)
    return close_original_profile


def seed_and_study(runtime, config, bundle, monkeypatch):
    # Actual initial processor uses its original schema, runtime, unit, SDK,
    # normalization and signed writer. Give its genuine model a reading item.
    before = bundle.state['handler']
    def initial_wire(request):
        before(request)
        bundle.state['transform'] = _reading_response
    bundle.state['handler'] = initial_wire
    prior, result, gap, receipts = invoke_actual_processor(runtime,config,bundle)
    assert primary._require_completion_or_publication(prior)
    requests = tuple(value for value in runtime._requests.values() if value.kind == 'target_study')
    request, = requests
    assert len(bundle.state['requests']) == 1 and len(receipts) == 1
    begins = []
    original_begin = runtime.begin_original_ordinary_source_dispatch
    def begin(**kwargs):
        returned = original_begin(**kwargs)
        assert returned[0] is not None and returned[1] == ''
        begins.append(kwargs['packet'])
        return returned
    monkeypatch.setattr(runtime,'begin_original_ordinary_source_dispatch',begin)
    # Initial observer belongs to the original primary review; study is its
    # own actual scope. Keep the original fixture's genuine transport checks.
    bundle.state['handler'] = before
    def answer(response):
        return actual_json(response, {'subject_answers':[{
            'request_id':request.request_id,'status':'partial',
            'explanation':'The source declaration foo_t has an empty body.',
            'reason':'Source declaration only.',
            'material_ids':[item.material_id for item in begins[0].materials]}]})
    bundle.state['transform'] = answer
    knowledge_study.study_batch(requests,runtime,config,result,
                                checklist=config.inventory,should_stop=lambda:False)
    assert len(bundle.state['requests']) == 2
    reservation, = runtime.ready_continuations(admission=lambda:True)
    assert runtime.can_publish(reservation)
    bundle.state['transform'] = lambda response:actual_json(response,{
        'status':'clean','body':'Source-informed original scalar review.','reading_list':[]})
    return prior,result,gap,reservation,receipts[0]


def run_actual(runtime,config,bundle,result,reservation,*,reviewer=None):
    if reviewer is None:
        reviewer=make_original_source_review(bundle.client)
    return orch._re_review_study_enriched(result,config,reviewer,
        config.inventory,None,{},None,set(),{('unit.py','caller',3)},monotonic(),None,
        knowledge_runtime=runtime,knowledge_reservation=reservation,max_workers=1)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_scalar_live_native_completion_then_main_thread_signed_ACK(
        sdk_clients,tmp_path,monkeypatch):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,old_receipt=seed_and_study(runtime,config,bundle,monkeypatch)
        old_commit=primary._require_completion_or_publication(prior)
        old_spend=bundle.client.reported_spend_usd
        before_profile=sys.getprofile()
        main_writes=[]
        def observe_main_writer(frame,event,arg):
            if before_profile is not None:
                before_profile(frame,event,arg)
            if frame.f_code is publication.original_collector_fields.__code__ and event=='call':
                candidate=frame.f_locals['outcome']
                ticket=publication._ticket(candidate)
                assert ticket is not None
                assert ticket.receipt.unit_lease.closed.is_set()
                assert ticket.evidence.capture.issued.retired.is_set()
                assert scalar._ACTIVE.get().unit is ticket.evidence.capture.issued
                assert ticket.evidence.capture.scope.closed.is_set()
                assert runtime._resume_original_issued_unit(('unit.py','caller',3)) is None
                assert bundle.client._attempt_reservation_store.pending() == []
                main_writes.append(ticket)
        _stop_observer = _start_scalar_frame_observer(observe_main_writer,
            targets=[(publication.original_collector_fields.__code__, {'call'})], previous=before_profile)
        try:
            run_actual(runtime,config,bundle,result,reservation)
        finally:
            _stop_observer()
        assert main_writes
        outcome, = result.outcomes
        assert outcome is not prior and outcome.status == prior.status == 'clean'
        committed=primary._require_completion_or_publication(outcome)
        assert committed is not old_commit
        ticket=committed.pending.ticket
        enrollment=publication._identity_get(publication._EPOCHS,ticket.epoch)
        assert len(enrollment)==7 and enrollment[6] is ticket.epoch and enrollment[3] is True
        assert enrollment[4]() is ticket.epoch.reasoned_storage
        assert enrollment[5] is ticket.epoch.reasoned_storage.values
        assert publication._reasoned_storage_record(ticket.epoch)[2] is runtime
        epoch=ticket.epoch
        assert ticket.receipt.owner is not old_receipt.owner
        assert ticket.receipt.owner.generation == old_receipt.owner.generation + 1
        assert ticket.evidence.outcome is ticket.native
        projection=ticket.generation_projection
        assert projection.generation.predecessor.ticket is old_commit.pending.ticket
        assert projection.generation.predecessor.commit_dependency['descriptor'] == old_commit.descriptor
        assert projection.generation.predecessor.value is not prior
        assert ticket.receipt.unit_lease.closed.is_set()
        row=journal.latest_entry(config.out_dir,'unit.py:caller')
        assert row is not None and row.line_start == 3 and row_admitted(row,out_dir=config.out_dir)
        descriptor=row.review_claims[KEY]
        assert descriptor['disposition'] == 'actual-original-scalar-continuation'
        assert descriptor['predecessor_commit']['descriptor'] == old_commit.descriptor
        assert descriptor['accounting_complete'] is True
        assert len(descriptor['contributors']) == 2
        assert descriptor['new_spend_usd'] == pytest.approx(bundle.client.reported_spend_usd-old_spend)
        assert result.reviewed == 1 and result.clean == 1
        assert len(bundle.state['requests']) == 3
        assert bundle.client.pending_usage_reservations == []
        assert runtime._calls[('unit.py','caller',3)] == 3
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls'] >= 3
        assert bundle.client.config.max_cost_per_scan == .12
        assert bundle.client.config.max_tokens_per_scan == 30000
        assert bundle.client.config.primary_model.max_tokens == 16
        # The sealed predecessor is owned historical DATA; mutation of its old
        # returned DTO cannot poison the independently ACKed current successor.
        prior.body += ' Old returned object changed after successor ACK.'
        assert primary._require_completion_or_publication(outcome) is committed
        assert row_admitted(row,out_dir=config.out_dir)
    # This is the original normal runtime close, not a test revocation helper.
    assert publication._reasoned_storage_record(epoch) is None
    assert publication._identity_get(publication._EPOCHS,epoch) is None
    with pytest.raises(primary.SourceFoundationUnavailable):
        primary._require_completion_or_publication(outcome)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('mutation',['copied-handoff','foreign-context','prior-material','foreign-stage','foreign-packet-field'])
def test_actual_return_cannot_enrol_copied_or_changed_main_thread_handoff(
        sdk_clients,tmp_path,monkeypatch,mutation):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        previous_profile=sys.getprofile()
        changed=[]
        touched=[]
        original_pass=reservation.packet.pass_id
        class Foreign:
            def __eq__(self,other):
                touched.append('eq')
                raise AssertionError('foreign equality must not execute')
            def __hash__(self):
                touched.append('hash')
                raise AssertionError('foreign hashing must not execute')
            def __bool__(self):
                touched.append('bool')
                raise AssertionError('foreign truth must not execute')
        def observe(frame,event,arg):
            if previous_profile is not None:
                previous_profile(frame,event,arg)
            if frame.f_code is scalar.invoke_original_scalar.__code__ and event == 'return' and arg is not None:
                value=frame.f_locals['value']
                if mutation == 'copied-handoff':
                    parent=frame.f_back
                    while parent is not None and parent.f_code.co_name != '_do_review':
                        parent=parent.f_back
                    assert parent is not None
                    parent.f_locals['scalar_prepared'][parent.f_locals['idx']]=copy(value)
                elif mutation == 'foreign-context':
                    object.__setattr__(value,'context',dict(value.context))
                elif mutation == 'prior-material':
                    prior.body += ' Changed after original SDK return.'
                elif mutation == 'foreign-stage':
                    object.__setattr__(value,'stage',Foreign())
                else:
                    object.__setattr__(reservation.packet,'pass_id',Foreign())
                changed.append(value)
        _stop_observer = _start_scalar_frame_observer(observe,
            targets=[(scalar.invoke_original_scalar.__code__, {'return'})], previous=previous_profile)
        try:
            with pytest.raises(ValueError,match='original_scalar_'):
                run_actual(runtime,config,bundle,result,reservation)
        finally:
            _stop_observer()
            if mutation=='foreign-packet-field':
                object.__setattr__(reservation.packet,'pass_id',original_pass)
            runtime.fail(reservation,'negative-control-ended')
        assert changed and touched==[] and len(bundle.state['requests']) == 3
        assert result.outcomes == [prior] and result.reviewed == 1
        assert bundle.client.pending_usage_reservations == []
        assert bundle.client.reported_spend_usd > 0
        rows=journal.load_entries(config.out_dir,fresh=True)
        assert len(rows) == 1  # No new signed successor from copied/mutated handoff.


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_source_changed_after_prior_ACK_refuses_before_successor_wire(
        sdk_clients,tmp_path,monkeypatch):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        (config.target_path/'unit.py').write_text('class foo_t:\n    pass\ndef caller():\n    return None\n')
        run_actual(runtime,config,bundle,result,reservation)
        assert len(bundle.state['requests']) == 2 and result.outcomes == [prior]
        assert bundle.client.pending_usage_reservations == []
        assert bundle.client.reported_spend_usd > 0


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault_type',[OSError,LLMBudgetExceededError,LLMCallAdmissionRefused])
def test_actual_signed_successor_write_fault_preserves_prior_and_known_spend(
        sdk_clients,tmp_path,monkeypatch,fault_type):
    import core.atomic_fs as atomic
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        before=bundle.client.reported_spend_usd
        failure=fault_type('actual scalar signed writer control')
        original=atomic.write_bytes_atomically
        observed=[]
        def actual_write(path,data,**kwargs):
            if Path(path).parent.name == 'ordinary-commits':
                observed.append(path)
                raise failure
            return original(path,data,**kwargs)
        monkeypatch.setattr(atomic,'write_bytes_atomically',actual_write)
        if fault_type is OSError:
            run_actual(runtime,config,bundle,result,reservation)
        else:
            with pytest.raises(fault_type) as caught:
                run_actual(runtime,config,bundle,result,reservation)
            assert caught.value is failure
            traceback=caught.value.__traceback__
            codes=[]
            while traceback is not None:
                codes.append(traceback.tb_frame.f_code)
                traceback=traceback.tb_next
            assert actual_write.__code__ in codes
        assert observed and len(bundle.state['requests']) == 3
        assert result.outcomes == [prior] and result.reviewed == result.clean == 1
        assert bundle.client.reported_spend_usd > before
        assert bundle.client.pending_usage_reservations == []
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls'] >= 3
        runtime.fail(reservation,'actual-writer-control-ended')


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('drift',[False,True],ids=['genuine-caller-only','caller-source-retired'])
def test_actual_caller_code_continuation_buys_no_study_call(
        sdk_clients,tmp_path,monkeypatch,drift):
    # Both physical files exist BEFORE the genuine native factory. The normal
    # original post-inventory producer installs the actual occurrence inventory.
    target=tmp_path/'target'
    target.mkdir()
    (target/'unit.py').write_text('class foo_t:\n    pass\ndef caller():\n    return foo_t()\n')
    (target/'caller.py').write_text('def bridge():\n    return caller()\n')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,existing_target=target,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        from core.audit.llm_review import make_review_fn
        from core.audit.shared_state import SharedState
        for name in ('prefilter','triage','clean_check','sage_recall','sweep_validate_findings',
                     'immediate_verify','automatic_witnesses','dynamic_validation',
                     'propagate_constraints'):
            setattr(config,name,False)
        config.max_refinements=0
        config.critique_interval=0
        config.blind_first_pass=True
        item={'kind':'function','name':'caller','line_start':3,'line_end':4,'sloc':2}
        inventory={'files':[{'path':'unit.py','items':[item]},
            {'path':'caller.py','items':[{'kind':'function','name':'bridge',
                'line_start':1,'line_end':2,'sloc':2}]}]}
        config.inventory=inventory
        assert orch._knowledge_runtime_for_run(config,inventory,start_time=monotonic()) is runtime
        gap={'file':'unit.py',**item,'force_review':True}
        schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
            **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
            'caller_context_requests':{'type':'array','items':{'type':'object',
                'properties':{'file':{'type':'string'},'function':{'type':'string'},
                    'line_start':{'type':'integer'},'reason':{'type':'string'}},
                'required':['file','function','line_start','reason'],'additionalProperties':False}}}}
        def initial(response):
            return actual_json(response,{'status':'clean','body':'Caller code requested.',
                'reading_list':[],'caller_context_requests':[{'file':'caller.py',
                    'function':'bridge','line_start':1,'reason':'Inspect the calling source.'}]})
        bundle.state['transform']=initial
        reviewer=make_review_fn(bundle.client,system_prompt='Return supplied source-test JSON.',
                                schema=schema,escalate_clean=False)
        result=orch.OrchestratorResult()
        prior=runtime.wrap_unit(orch.review_one_function)(gap,SharedState(checklist=inventory),
            config,reviewer,result,start_time=monotonic(),knowledge_runtime=runtime)
        assert primary._require_completion_or_publication(prior)
        assert len(bundle.state['requests']) == 1
        assert not tuple(value for value in runtime._requests.values() if value.kind == 'target_study')
        assert len(runtime.caller_requests()) == 1
        reservation, = runtime.ready_continuations(admission=lambda:True)
        assert reservation.packet.explanations == ()
        assert len(reservation.packet.caller_contexts) == 1
        if drift:
            (target/'caller.py').write_text('def bridge():\n    return None\n')
        else:
            original=bundle.state['handler']
            def caller_wire(request):
                original(request)
                assert 'return caller()' in request.content.decode()
                assert primary._active_primary.get() is not None
            bundle.state['handler']=caller_wire
        bundle.state['transform']=lambda response:actual_json(response,{
            'status':'clean','body':'Caller source was reviewed.','reading_list':[]})
        run_actual(runtime,config,bundle,result,reservation)
        assert len(bundle.state['requests']) == (1 if drift else 2)
        assert bundle.client.pending_usage_reservations == []
        assert result.reviewed == result.clean == 1
        if drift:
            assert result.outcomes == [prior]
        else:
            outcome,=result.outcomes
            assert outcome is not prior
            committed=primary._require_completion_or_publication(outcome)
            assert committed.descriptor['disposition'] == 'actual-original-scalar-continuation'
            assert len(committed.descriptor['contributors']) == 2
            assert row_admitted(committed.pending.entry,out_dir=config.out_dir)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault',['lost-result-slot','lost-reservation','source-after-return'])
def test_actual_closed_unit_main_thread_preCAS_fault_cannot_publish_successor(
        sdk_clients,tmp_path,monkeypatch,fault):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        before=sys.getprofile()
        seen=[]
        pass_id=reservation.packet.pass_id
        actual_source=(config.target_path/'unit.py').read_bytes()
        def observe(frame,event,arg):
            if before is not None:
                before(frame,event,arg)
            if (frame.f_code is publication.original_collector_fields.__code__
                    and event=='call' and not seen):
                candidate=frame.f_locals['outcome']
                ticket=publication._ticket(candidate)
                assert ticket.receipt.unit_lease.closed.is_set()
                assert ticket.evidence.capture.issued.retired.is_set()
                seen.append(candidate)
                if fault=='lost-result-slot':
                    result.outcomes.clear()
                elif fault=='lost-reservation':
                    assert runtime._active.pop(pass_id) is reservation
                else:
                    (config.target_path/'unit.py').write_bytes(actual_source+b'# after SDK return\n')
        _stop_observer = _start_scalar_frame_observer(observe,
            targets=[(publication.original_collector_fields.__code__, {'call'})], previous=before)
        try:
            run_actual(runtime,config,bundle,result,reservation)
        finally:
            _stop_observer()
            # Restore only original scheduling DATA after observing denial.
            # No owner, unit, completion, invoice or counters are constructed.
            if fault=='lost-result-slot':
                result.outcomes[:]=[prior]
            elif fault=='lost-reservation':
                runtime._active[pass_id]=reservation
            runtime.fail(reservation,'preCAS-control-ended')
        assert seen and len(bundle.state['requests'])==3
        assert result.outcomes==[prior] and result.reviewed==result.clean==1
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client.reported_spend_usd>0
        assert len(journal.load_entries(config.out_dir,fresh=True))==1
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(seen[0])



@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_scalar_epoch_copied_storage_cannot_replace_original_enrollment(
        sdk_clients,tmp_path,monkeypatch):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        before=sys.getprofile()
        seen=[]
        def observe(frame,event,arg):
            if before is not None:
                before(frame,event,arg)
            if (frame.f_code is publication.begin_original_scalar_epoch.__code__
                    and event=='return' and arg is not None):
                enrollment=publication._identity_get(publication._EPOCHS,arg)
                assert len(enrollment)==7 and enrollment[6] is arg
                storage=arg.reasoned_storage
                assert enrollment[4]() is storage and enrollment[5] is storage.values
                object.__setattr__(arg,'reasoned_storage',copy(storage))
                assert publication._reasoned_storage_record(arg) is None
                seen.append(arg)
        _stop_observer = _start_scalar_frame_observer(observe,
            targets=[(publication.begin_original_scalar_epoch.__code__, {'return'})], previous=before)
        try:
            with pytest.raises(ValueError,match='original_scalar_original_enrollment_storage_changed'):
                run_actual(runtime,config,bundle,result,reservation)
        finally:
            _stop_observer()
            runtime.fail(reservation,'copied-storage-control-ended')
        assert seen and len(bundle.state['requests'])==2
        assert result.outcomes==[prior] and result.reviewed==result.clean==1
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client.reported_spend_usd>0
        assert len(journal.load_entries(config.out_dir,fresh=True))==1


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['owner-occurrence','owner-registry','result-outcomes'])
def test_actual_scalar_post_G_pure_property_denied_without_getter(
        sdk_clients,tmp_path,monkeypatch,field):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        before=sys.getprofile()
        changed=[]
        touched=[]
        candidate=[]
        with monkeypatch.context() as local_patch:
            def getter(instance):
                touched.append(field)
                raise AssertionError('post-G-pure property must not execute')
            def observe(frame,event,arg):
                if before is not None:
                    before(frame,event,arg)
                parent=frame.f_back
                if (frame.f_code is publication._processed_pure.__code__ and event=='return'
                        and arg is True and not changed and parent is not None
                        and parent.f_code is scalar.publish_original_scalar.__code__):
                    actual=frame.f_locals['ticket']
                    assert actual.receipt.unit_lease.closed.is_set()
                    assert actual.evidence.capture.issued.retired.is_set()
                    assert actual.receipt.owner is runtime._assessment_owners.current[('unit.py','caller',3)]
                    candidate.append(frame.f_locals['outcome'])
                    if field=='result-outcomes':
                        target,name=type(result),'outcomes'
                    else:
                        target=type(actual.receipt.owner)
                        name='occurrence' if field=='owner-occurrence' else 'registry'
                    local_patch.setattr(target,name,property(getter),raising=False)
                    changed.append((target,name))
            _stop_observer = _start_scalar_frame_observer(observe,
                targets=[(publication._processed_pure.__code__, {'return'})], previous=before)
            try:
                run_actual(runtime,config,bundle,result,reservation)
            finally:
                _stop_observer()
        # Restore class metadata before unrelated runtime cleanup; this never
        # replaces an issued owner, counter, receipt, lease or physical source.
        runtime.fail(reservation,'post-pure-property-control-ended')
        assert changed and touched==[] and len(bundle.state['requests'])==3
        assert result.outcomes==[prior] and result.reviewed==result.clean==1
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client.reported_spend_usd>0
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls']>=3
        assert candidate
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(candidate[0])



def _foreign_producer(*args,**kwargs):
    raise AssertionError('replaced producer must never be invoked')


def changed_status_reviewer(bundle):
    from core.audit.llm_review import make_review_fn
    schema={**SOURCE_ONLY_REVIEW_SCHEMA,'properties':{
        **SOURCE_ONLY_REVIEW_SCHEMA['properties'],
        'status':{'type':'string','enum':['clean','suspicious']},
        'hypothesis':{'type':'string'}}}
    bundle.state['transform']=lambda response:actual_json(response,{
        'status':'suspicious','body':'The supplied source leaves a model concern.',
        'hypothesis':'Unverified source concern.','reading_list':[]})
    return make_review_fn(bundle.client,system_prompt='Return bounded source-test JSON.',
                          schema=schema,escalate_clean=False)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_changed_status_scalar_uses_original_counter_producers(
        sdk_clients,tmp_path,monkeypatch):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        reviewer=changed_status_reviewer(bundle)
        before=sys.getprofile()
        observed=[]
        original_tally=orch._tally_outcome_unlocked
        original_untally=orch._untally_outcome_unlocked
        def observe(frame,event,arg):
            if before is not None:
                before(frame,event,arg)
            if event=='call' and frame.f_code in (original_tally.__code__,original_untally.__code__):
                assert frame.f_back.f_code is scalar.publish_original_scalar.__code__
                observed.append(frame.f_code)
        _stop_observer = _start_scalar_frame_observer(observe,
            targets=[(original_tally.__code__, {'call'}), (original_untally.__code__, {'call'})], previous=before)
        try:
            run_actual(runtime,config,bundle,result,reservation,reviewer=reviewer)
        finally:
            _stop_observer()
        outcome,=result.outcomes
        assert outcome is not prior and outcome.status=='suspicious' and prior.status=='clean'
        assert observed==[original_untally.__code__,original_tally.__code__]
        assert result.reviewed==1 and result.clean==0 and result.suspicious==1
        committed=primary._require_completion_or_publication(outcome)
        assert committed.descriptor['disposition']=='actual-original-scalar-continuation'
        assert row_admitted(committed.pending.entry,out_dir=config.out_dir)
        assert len(bundle.state['requests'])==3 and not bundle.client._attempt_reservation_store.pending()
        assert bundle.client.config.max_cost_per_scan==.12
        assert bundle.client.config.max_tokens_per_scan==30000


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('target',['tally','untally'])
@pytest.mark.parametrize('mutation',['replacement','code','keywords'])
def test_actual_post_G_pure_counter_replacement_never_executes(
        sdk_clients,tmp_path,monkeypatch,target,mutation):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        reviewer=changed_status_reviewer(bundle)
        name='_tally_outcome_unlocked' if target=='tally' else '_untally_outcome_unlocked'
        original=getattr(orch,name)
        oldcode=original.__code__;oldkw=original.__kwdefaults__
        oldkwitems=None if oldkw is None else dict(oldkw)
        before=sys.getprofile()
        touched=[];changed=[]
        class ForeignDefault:
            def __bool__(self):
                touched.append('truth');raise AssertionError('foreign default truth')
            def __eq__(self,other):
                touched.append('equality');raise AssertionError('foreign default equality')
        with monkeypatch.context() as patch:
            def observe(frame,event,arg):
                if before is not None:
                    before(frame,event,arg)
                if changed and event=='call' and frame.f_code in (oldcode,_foreign_producer.__code__):
                    touched.append('producer')
                parent=frame.f_back
                if (frame.f_code is publication._processed_pure.__code__ and event=='return'
                        and arg is True and not changed and parent is not None
                        and parent.f_code is scalar.publish_original_scalar.__code__):
                    assert frame.f_locals['ticket'].receipt.unit_lease.closed.is_set()
                    if mutation=='replacement':patch.setattr(orch,name,_foreign_producer)
                    elif mutation=='code':original.__code__=_foreign_producer.__code__
                    elif oldkw is None:original.__kwdefaults__={'unexpected':ForeignDefault()}
                    else:oldkw['book_cost']=ForeignDefault()
                    changed.append(True)
            _stop_observer = _start_scalar_frame_observer(observe,
                targets=[(oldcode, {'call'}), (_foreign_producer.__code__, {'call'}), (publication._processed_pure.__code__, {'return'})], previous=before)
            try:
                run_actual(runtime,config,bundle,result,reservation,reviewer=reviewer)
            finally:
                _stop_observer()
                original.__code__=oldcode
                original.__kwdefaults__=oldkw
                if oldkw is not None:
                    oldkw.clear();oldkw.update(oldkwitems)
        runtime.fail(reservation,'counter-function-control-ended')
        assert changed and touched==[]
        assert result.outcomes==[prior] and result.reviewed==result.clean==1 and result.suspicious==0
        assert len(bundle.state['requests'])==3
        assert bundle.client.reported_spend_usd>0 and not bundle.client._attempt_reservation_store.pending()
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls']>=3


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('mutation',['replacement','code','keywords'])
def test_actual_scalar_G_reader_replacement_never_executes(
        sdk_clients,tmp_path,monkeypatch,mutation):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        original=scalar.original_scalar_writer_current
        oldcode=original.__code__;oldkw=original.__kwdefaults__
        assert oldkw is None
        prior_handler=bundle.state['handler'];before=sys.getprofile()
        changed=[];touched=[]
        class ForeignDefault:
            def __bool__(self):
                touched.append('truth');raise AssertionError('reader default truth')
            def __eq__(self,other):
                touched.append('equality');raise AssertionError('reader default equality')
        def observe(frame,event,arg):
            if before is not None:
                before(frame,event,arg)
            if changed and event=='call' and frame.f_code in (oldcode,_foreign_producer.__code__):
                touched.append('reader')
        with monkeypatch.context() as patch:
            def actual_wire(request):
                prior_handler(request)
                assert primary._active_primary.get() is not None
                if mutation=='replacement':patch.setattr(scalar,'original_scalar_writer_current',_foreign_producer)
                elif mutation=='code':original.__code__=_foreign_producer.__code__
                else:original.__kwdefaults__={'physical':ForeignDefault()}
                changed.append(True)
            bundle.state['handler']=actual_wire
            _stop_observer = _start_scalar_frame_observer(observe,
                targets=[(oldcode, {'call'}), (_foreign_producer.__code__, {'call'})], previous=before)
            try:
                run_actual(runtime,config,bundle,result,reservation)
            finally:
                _stop_observer()
                original.__code__=oldcode
                original.__kwdefaults__=oldkw
                bundle.state['handler']=prior_handler
        runtime.fail(reservation,'reader-function-control-ended')
        assert changed and touched==[] and len(bundle.state['requests'])==3
        assert result.outcomes==[prior] and result.reviewed==result.clean==1
        assert bundle.client.reported_spend_usd>0 and not bundle.client._attempt_reservation_store.pending()
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls']>=3


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_non_scalar_G_cannot_invoke_replaced_scalar_reader(
        sdk_clients,tmp_path,monkeypatch):
    with original_native_case(sdk_clients,tmp_path,token_cap=30000) as (runtime,config,ctx,bundle):
        prior_handler=bundle.state['handler'];before=sys.getprofile()
        changed=[];touched=[]
        def observe(frame,event,arg):
            if before is not None:
                before(frame,event,arg)
            if event=='call' and frame.f_code is _foreign_producer.__code__:touched.append(True)
        with monkeypatch.context() as patch:
            def actual_wire(request):
                prior_handler(request)
                assert primary._active_primary.get() is not None
                patch.setattr(scalar,'original_scalar_writer_current',_foreign_producer)
                changed.append(True)
            bundle.state['handler']=actual_wire
            _stop_observer = _start_scalar_frame_observer(observe,
                targets=[(_foreign_producer.__code__, {'call'})], previous=before)
            try:
                invoke_actual_processor(runtime,config,bundle)
            finally:
                _stop_observer()
                bundle.state['handler']=prior_handler
        assert changed and touched==[] and len(bundle.state['requests'])==1
        assert not journal.load_entries(config.out_dir,fresh=True)
        assert bundle.client.reported_spend_usd>0 and not bundle.client._attempt_reservation_store.pending()
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls']>=1


def test_original_scalar_reader_required_keyword_signature_and_foreign_flag():
    assert scalar.original_scalar_writer_current.__kwdefaults__ is None
    code=scalar.original_scalar_writer_current.__code__
    assert code.co_argcount==1 and code.co_kwonlyargcount==1
    assert code.co_varnames[:2]==('ticket','physical')
    touched=[]
    class ForeignFlag:
        def __bool__(self):
            touched.append(True)
            raise AssertionError('foreign physical truth')
    assert publication._original_scalar_writer_current(None,physical=ForeignFlag()) is False
    assert scalar.original_scalar_writer_current(None,physical=ForeignFlag()) is False
    assert touched==[]


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('mutation',['stage','context','reservation','foreign-status','status'])
def test_actual_post_last_G_pure_handoff_and_candidate_mutation_cannot_install(
        sdk_clients,tmp_path,monkeypatch,mutation):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    with original_native_case(sdk_clients,tmp_path,token_cap=30000,
                              study_job_call_limit=None) as (runtime,config,ctx,bundle):
        prior,result,gap,reservation,_=seed_and_study(runtime,config,bundle,monkeypatch)
        before=sys.getprofile();changed=[];touched=[]
        class ForeignStatus:
            def __eq__(self,other):
                touched.append('equality');raise AssertionError('foreign status equality')
            def __bool__(self):
                touched.append('truth');raise AssertionError('foreign status truth')
        def observe(frame,event,arg):
            if before is not None:before(frame,event,arg)
            parent=frame.f_back
            if (frame.f_code is publication._processed_pure.__code__ and event=='return'
                    and arg is True and not changed and parent is not None
                    and parent.f_code is scalar.publish_original_scalar.__code__):
                value=parent.f_locals['value'];candidate=parent.f_locals['candidate']
                assert frame.f_locals['ticket'].receipt.unit_lease.closed.is_set()
                if mutation=='stage':object.__setattr__(value,'stage','retired')
                elif mutation=='context':object.__setattr__(value,'context',dict(ctx))
                elif mutation=='reservation':object.__setattr__(value,'reservation',object())
                elif mutation=='foreign-status':object.__setattr__(candidate,'status',ForeignStatus())
                else:object.__setattr__(candidate,'status','suspicious')
                changed.append(True)
        _stop_observer = _start_scalar_frame_observer(observe,
            targets=[(publication._processed_pure.__code__, {'return'})], previous=before)
        try:
            if mutation in ('stage','context','reservation'):
                with pytest.raises(ValueError,match='^original_scalar_handoff_changed$'):
                    run_actual(runtime,config,bundle,result,reservation)
            else:
                run_actual(runtime,config,bundle,result,reservation)
        finally:
            _stop_observer()
            runtime.fail(reservation,'post-last-G-control-ended')
        assert changed and touched==[]
        assert result.outcomes==[prior] and result.reviewed==result.clean==1 and result.suspicious==0
        assert len(bundle.state['requests'])==3
        assert bundle.client.reported_spend_usd>0 and not bundle.client._attempt_reservation_store.pending()
        assert hooks.original_controller(runtime).state.floor(('unit.py','caller',3))['calls']>=3


@pytest.mark.parametrize('raises', [False, True])
def test_scalar_targeted_observer_retains_actual_frame_return_and_exception(raises):
    seen = []
    failure = OSError('owned scalar observer target failure')
    def selected(value):
        if raises:
            raise failure
        return value
    code = selected.__code__
    previous = sys.getprofile()
    def observe(frame, event, value):
        if previous is not None:
            previous(frame, event, value)
        if frame.f_code is code and event in ('call', 'return'):
            seen.append((frame, event, value, frame.f_locals['value']))
    stop = _start_scalar_frame_observer(observe,
        targets=[(code, {'call', 'return'})], previous=previous)
    try:
        if raises:
            with pytest.raises(OSError) as caught:
                selected(17)
            assert caught.value is failure
        else:
            assert selected(17) == 17
    finally:
        stop()
    assert sys.getprofile() is previous
    assert [row[1] for row in seen] == ['call', 'return']
    assert all(row[0].f_code is code and row[3] == 17 for row in seen)
    assert seen[-1][2] is None if raises else seen[-1][2] == 17


def test_scalar_targeted_observer_prior_profile_chains_once_and_restores():
    seen = []
    def selected():
        return 23
    code = selected.__code__
    original = sys.getprofile()
    def previous(frame, event, value):
        if frame.f_code is code and event in ('call', 'return'):
            seen.append(('prior', event))
    def observe(frame, event, value):
        previous(frame, event, value)
        if frame.f_code is code and event in ('call', 'return'):
            seen.append(('observer', event))
    try:
        sys.setprofile(previous)
        stop = _start_scalar_frame_observer(observe,
            targets=[(code, {'call', 'return'})], previous=previous)
        try:
            assert selected() == 23
        finally:
            stop()
        assert sys.getprofile() is previous
    finally:
        sys.setprofile(original)
    assert seen == [('prior', 'call'), ('observer', 'call'),
                    ('prior', 'return'), ('observer', 'return')]


def test_scalar_targeted_observer_callback_failure_closes_and_keeps_exception():
    touched = []
    failure = OSError('owned scalar callback failure')
    def selected():
        touched.append('executed')
    code = selected.__code__
    previous = sys.getprofile()
    def observe(frame, event, value):
        if previous is not None:
            previous(frame, event, value)
        if frame.f_code is code and event == 'call':
            raise failure
    stop = _start_scalar_frame_observer(observe,
        targets=[(code, {'call'})], previous=previous)
    try:
        with pytest.raises(OSError) as caught:
            selected()
        assert caught.value is failure
    finally:
        stop()
    assert touched == [] and sys.getprofile() is previous
