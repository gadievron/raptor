"""UNRUN canonical Full publication/source/answer continuation controls.

Uses genuine original factory, two-member glance, production Full schema,
actual canonical journal appender/strict fsync and original SDK MockTransport.
No private owner/receipt/token registry is seeded. Not CLI/OS/Full-suite proof.
"""
from copy import copy
from dataclasses import replace
import json

import pytest
from core.audit import collector,knowledge_study as study,orchestrator
from core.audit import original_full_publication as publication
from core.audit import original_glance_members as members
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_original_glance_members import (
    original_case,responses,original_batch,full_body,
)
from core.llm.budget_errors import LLMCallAdmissionRefused
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def produce_original_fulls(runtime,config,contexts,bundle):
    responses(bundle,contexts)
    glanced=original_batch(runtime,config,contexts,bundle)
    full=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))
    returned=tuple(full(outcome,ctx,config) for outcome,ctx in zip(glanced,contexts))
    records=tuple(runtime._original_full_question_unions.values())
    assert len(records)==2 and len(bundle.state['requests'])==3
    assert all(record[2] is outcome for record,outcome in zip(records,returned))
    return returned,records


def actual_publish(config,outcome):
    # The actual existing canonical collector builds its real security-aware
    # ReviewJournalEntry; no caller-built entry or field-match ACK is supplied.
    return collector.append_journal_for_outcome(out_dir=config.out_dir,
        target_path=config.target_path,run_id=config.out_dir.name,outcome=outcome,
        gap={'file':outcome.file,'name':outcome.function,'line_start':1,'line_end':2})


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("study_job_call_limit", [2, None])
def test_actual_full_publication_shared_answers_then_original_continuation(
        tmp_path,sdk_clients,monkeypatch,study_job_call_limit):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','4096')
    with original_case(tmp_path,sdk_clients,study_job_call_limit=study_job_call_limit) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        from core.coverage import journal
        import os
        original_fsync=journal.os.fsync
        strict_writes=[]
        def actual_journal_fsync(fd):
            original_fsync(fd)
            stamp=os.fstat(fd)
            for shard in journal.journal_shard_paths(config.out_dir):
                other=shard.stat()
                if (stamp.st_dev,stamp.st_ino)==(other.st_dev,other.st_ino):
                    strict_writes.append((stamp.st_dev,stamp.st_ino))
        monkeypatch.setattr(journal.os,'fsync',actual_journal_fsync)
        requests=tuple(request for record in records for request in record[3].requests
            if getattr(request,'kind',None)=='target_study')
        assert len(requests)==4 and len({request.request_id for request in requests})==4
        assert all(runtime._request_status[request.request_id]['state']=='pending_original_private_publication'
                   for request in requests)
        entries=tuple(actual_publish(config,outcome) for outcome in outcomes)
        assert all(entry is not None and type(entry.integrity) is str for entry in entries)
        assert all(entry.cost_usd==(record[3]._native_return.metadata[0] or None)
                   and entry.model==(record[3]._native_return.metadata[1] or None)
                   for entry,record in zip(entries,records))
        assert len(bundle.state['requests'])==3  # Publication performs no SDK call.
        receipts=tuple(publication.original_full_publication_current(runtime,request) for request in requests)
        assert all(receipt is not None for receipt in receipts)
        assert all(receipt.material is receipt.union._producer_material
                   and members._normalized_outcome_material_current(receipt.outcome,receipt.material)
                   for receipt in receipts)
        assert len({id(receipt) for receipt in receipts})==2
        assert all(record[3].publication_state=='ORIGINAL_CANONICAL_PUBLICATION_RECORDED' for record in records)
        assert all(runtime._request_status[request.request_id]['state']=='queued' for request in requests)
        # The standalone legacy/ordinary factory cannot accept published Full.
        plan=study._prepare(requests,runtime,config)
        from core.concepts.subject_study import StudySubjects,StudySubject
        ordinary=StudySubjects(tuple(StudySubject(r.request_id,r.subject,r.context,r.resolution,r.origin.file) for r in requests))
        with pytest.raises(ValueError,match='original_full_requests_require_private_publication'):
            study._register_original_ordinary_source(runtime,ordinary,requests,plan)
        dispatches=[]
        begin=runtime.begin_original_full_source_dispatch
        def original_begin(**kwargs):
            token,reason=begin(**kwargs)
            assert token is not None and not reason
            assert runtime.original_full_study_dispatch_current(kwargs['requests'],token)
            assert not runtime.original_ordinary_study_dispatch_current(kwargs['requests'],token)
            dispatches.append((kwargs['packet'],token))
            return token,reason
        monkeypatch.setattr(runtime,'begin_original_full_source_dispatch',original_begin)
        def source_response(response):
            packet=dispatches[-1][0]
            value={'subject_answers':[{'request_id':subject.request_id,'status':'partial',
                'explanation':'Description of exactly these supplied source declarations.',
                'reason':'No execution, security confirmation or refutation.',
                'material_ids':[material.material_id for material in packet.materials]}
                for subject in packet.subjects]}
            message=response['choices'][0]['message']
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(value)
            else:message['content']=json.dumps(value)
            return response
        bundle.state['transform']=source_response
        study.study_batch(requests,runtime,config,orchestrator.OrchestratorResult(),
            checklist={},should_stop=lambda:False)
        runtime.poll_source_updates()
        assert len(dispatches)==1 and len(bundle.state['requests'])==4
        packet,lease=dispatches[0]
        assert {subject.request_id for subject in packet.subjects}=={request.request_id for request in requests}
        assert {'first.py','second.py','fourth.py'}<={material.file for material in packet.materials}
        keys=tuple(runtime._key(record[3].origin) for record in records)
        controller=original_controller(runtime)
        assert all(runtime._calls[key]==controller.state.floor(key)['calls']==3 for key in keys)
        assert not bundle.client._attempt_reservation_store.pending()
        assert len(bundle.client._attempt_reservation_store._rows)==4
        reservations=runtime.ready_continuations(admission=lambda:True)
        assert len(reservations)==2
        # Each continuation is the actual reserved answer packet, never a
        # reconstructed cycle or reused glance token. Real selected wrappers
        # create the next original assessment owner exactly once.
        for reservation in reservations:
            ctx=dict(next(value for value in contexts if value['file']==reservation.origin.file))
            assert runtime.enrich_context(ctx,reservation)
            body=full_body();body['reading_list']=[];body['language_reference_requests']=[];body['caller_context_requests']=[]
            def continuation_response(response):
                message=response['choices'][0]['message']
                if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(body)
                else:message['content']=json.dumps(body)
                return response
            bundle.state['transform']=continuation_response
            selected=runtime.wrap_primary_source_review(make_review_fn(bundle.client,escalate_clean=False))
            gap={'file':reservation.origin.file,'name':reservation.origin.function,'line_start':1}
            outcome=runtime.wrap_unit(lambda original_gap:selected(ctx,config))(gap)
            assert outcome.status=='clean'
            # This reservation carries source-study answers, not external
            # continuation IDs. Require the original completed owned renderer
            # receipts for every actually reserved answer; the external-only
            # context_was_delivered API is deliberately inapplicable here.
            required=({answer.request_id for answer in reservation.packet.explanations}
                      | {answer.request_id for answer in reservation.packet.references}
                      | {answer.request_id for answer in reservation.packet.caller_contexts})
            assert required and not reservation.packet.external_context_ids
            delivered=set(runtime._delivery(reservation,None))
            unavailable={answer.request_id:answer for answer in reservation.packet.references
                         if not answer.entries}
            # Keep every original reserved ID accounted for. An unsupported
            # reference is a fitted limitation, never useful delivered facts.
            assert required-delivered==set(unavailable)
            assert unavailable  # No reviewed entry matches the requested reference.
            with runtime._lock:
                owned=tuple(runtime._knowledge_deliveries[reservation.packet.pass_id])
            reference_rows=[row for receipt in owned
                            for row in receipt.get('language_reference_delivery',())]
            for request_id,answer in unavailable.items():
                assert answer.status=='unsupported'
                assert answer.reason=='no reviewed entry matches this request'
                matching=[row for row in reference_rows if row['request_id']==request_id]
                assert len(matching)==1
                row=matching[0]
                assert row['answer_status']==answer.status and row['entries']==[]
                assert row['delivered'] is False and row['limitation_delivered'] is True
                assert row['reason']==row['resolution_reason']==answer.reason
            assert runtime.can_publish(reservation)
            entry=actual_publish(config,outcome)
            assert entry is not None
            private=publication._original_full_outcome_publication_current(runtime,outcome)
            assert private is not None and private.outcome is outcome and private.entry is entry
            assert private.union.requests==()  # No dummy question creates the receipt.
            assert private.union.publication_state=='ORIGINAL_CANONICAL_PUBLICATION_RECORDED'
            assert runtime.complete(reservation,ctx,published_status=outcome.status)
        assert len(bundle.state['requests'])==6
        assert len(strict_writes)==4  # Two genuine Fulls plus two empty continuations.
        assert all(runtime._calls[key]==controller.state.floor(key)['calls']==4 for key in keys)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault',['copied-outcome','direct-helper','source-drift','writer-replaced','post-fsync-drift'])
def test_no_field_match_or_uncertain_write_issues_private_full_publication(
        tmp_path,sdk_clients,monkeypatch,fault):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        outcome=outcomes[0];record=records[0]
        request=next(value for value in record[3].requests if getattr(value,'kind',None)=='target_study')
        assert publication.original_full_publication_current(runtime,request) is None
        if fault=='copied-outcome':
            copied=copy(outcome)
            assert copied is not outcome
            actual_publish(config,copied)  # A legacy entry cannot acquire private Full custody.
        elif fault=='direct-helper':
            with pytest.raises(ValueError,match='canonical_collector_occurrence'):
                publication.append_original_full_publication(config.out_dir,object(),outcome)
        elif fault=='source-drift':
            (config.target_path/'first.py').write_text('def first():\n    return 999\n')
            assert actual_publish(config,outcome) is None
        elif fault=='writer-replaced':
            from core.coverage import journal
            called=[]
            monkeypatch.setattr(journal,'append_entry',lambda *args,**kwargs:called.append(args))
            assert actual_publish(config,outcome) is None
            assert not called
        else:
            from core.coverage import journal
            original=journal.os.fsync
            def changed_after_actual_sync(fd):
                original(fd)
                (config.target_path/'first.py').write_text('def first():\n    return 1000\n')
            monkeypatch.setattr(journal.os,'fsync',changed_after_actual_sync)
            assert actual_publish(config,outcome) is None
        assert publication.original_full_publication_current(runtime,request) is None
        assert runtime._request_status[request.request_id]['state']=='pending_original_private_publication'
        assert len(bundle.state['requests'])==3
        assert all(runtime._calls[runtime._key(value[3].origin)]==2 for value in records)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('terminal_kind',['budget-subclass','interrupt','system-exit','admission-subclass','async-cancelled'])
def test_real_wal_ack_terminal_survives_independent_unknown_cleanup_failure(
        tmp_path,sdk_clients,monkeypatch,terminal_kind):
    from core.audit import original_member_admission as admission
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    from asyncio import CancelledError
    class OriginalBudget(LLMBudgetExceededError):pass
    class OriginalAdmission(LLMCallAdmissionRefused):pass
    primary={'budget-subclass':OriginalBudget('original durable stop'),
             'interrupt':KeyboardInterrupt('original durable stop'),
             'system-exit':SystemExit(91),
             'admission-subclass':OriginalAdmission('original durable stop'),
             'async-cancelled':CancelledError('original durable stop')}[terminal_kind]
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        controller=original_controller(runtime)
        original_append=controller._append
        attempted=[]
        def actual_append_then_stop(kind,body,deadline):
            receipt=original_append(kind,body,deadline)
            if kind=='consumption_reserved' and body['work_id'].startswith('glance:'):
                attempted.append('actual-durable-reservation')
                raise primary
            return receipt
        def failed_unknown(*args):
            attempted.append('unknown-retention-attempt')
            raise OSError('independent cleanup fault')
        with monkeypatch.context() as owned:
            owned.setattr(controller,'_append',actual_append_then_stop)
            owned.setattr(admission,'_retain_consumed_unknown',failed_unknown)
            caught=None
            try:
                original_batch(runtime,config,contexts,bundle)
            except BaseException as error:
                caught=error
            assert caught is primary
            assert 'actual-durable-reservation' in attempted
            assert 'unknown-retention-attempt' in attempted
            assert controller._poisoned is True  # Attempted even after retention failed.
            assert not bundle.state['requests']
            assert all(controller.state.floor(key)['calls']==1
                for key in (('first.py','first',1),('second.py','second',1)))


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('phase',['before-native-debit','after-actual-wire'])
def test_full_question_delegate_replacement_never_refunds_or_issues_answers(
        tmp_path,sdk_clients,monkeypatch,phase):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','4096')
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        assert all(actual_publish(config,value) is not None for value in outcomes)
        requests=tuple(request for record in records for request in record[3].requests
                       if getattr(request,'kind',None)=='target_study')
        keys=tuple(runtime._key(record[3].origin) for record in records)
        actual_generate=bundle.client.generate_structured
        replacement_calls=[]
        def fabricated_wrapper(*args,**kwargs):
            replacement_calls.append(True)
            return actual_generate(*args,**kwargs)
        if phase=='before-native-debit':
            monkeypatch.setattr(bundle.client,'generate_structured',fabricated_wrapper)
        else:
            dispatches=[]
            original_begin=runtime.begin_original_full_source_dispatch
            def begin(**kwargs):
                value=original_begin(**kwargs)
                assert value[0] is not None
                dispatches.append(kwargs['packet'])
                return value
            monkeypatch.setattr(runtime,'begin_original_full_source_dispatch',begin)
            def replace_during_real_wire(request):
                monkeypatch.setattr(bundle.client,'generate_structured',fabricated_wrapper)
            bundle.state['handler']=replace_during_real_wire
            def actual_source_answer(response):
                packet=dispatches[-1]
                value={'subject_answers':[{'request_id':subject.request_id,'status':'partial',
                    'explanation':'Exactly the original supplied declarations.',
                    'reason':'No execution or security conclusion.',
                    'material_ids':[material.material_id for material in packet.materials]}
                    for subject in packet.subjects]}
                message=response['choices'][0]['message']
                if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(value)
                else:message['content']=json.dumps(value)
                return response
            bundle.state['transform']=actual_source_answer
        with pytest.raises(LLMCallAdmissionRefused,match='^original native SDK instance delegate changed$'):
            study.study_batch(requests,runtime,config,orchestrator.OrchestratorResult(),
                checklist={},should_stop=lambda:False)
        runtime.poll_source_updates()
        assert not replacement_calls
        controller=original_controller(runtime)
        expected=2 if phase=='before-native-debit' else 3
        assert all(runtime._calls[key]==controller.state.floor(key)['calls']==expected for key in keys)
        assert len(bundle.state['requests'])==(3 if phase=='before-native-debit' else 4)
        assert not any(answer.status in {'answered','partial'}
            for request in requests for answer in runtime._source_answers.get(request.request_id,()))
        if phase=='after-actual-wire':
            assert set(keys)<=runtime._unknown_calls
            assert len(bundle.client._attempt_reservation_store._rows)==4
        assert not bundle.client._attempt_reservation_store.pending()


@pytest.mark.fresh_process
@pytest.mark.slow
def test_mixed_original_ordinary_and_published_full_questions_keep_both_families(
        tmp_path,sdk_clients,monkeypatch):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','4096')
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        assert all(actual_publish(config,value) is not None for value in outcomes)
        full_requests=tuple(request for record in records for request in record[3].requests
                            if getattr(request,'kind',None)=='target_study')
        # A third actual source owner is produced by the ordinary selected
        # wrapper, without replacing either Full member's current owner.
        ctx={'file':'fourth.py','function':'invoker','line_start':1,'line_end':2,
             'source':(config.target_path/'fourth.py').read_text(),'language':'python'}
        selected=runtime.wrap_primary_source_review(make_review_fn(bundle.client,escalate_clean=False))
        runtime.wrap_unit(lambda original_gap:selected(ctx,config))(
            {'file':'fourth.py','name':'invoker','line_start':1})
        ordinary=tuple(request for request in runtime.requests()
            if request.origin.file=='fourth.py' and request.kind=='target_study')
        assert len(ordinary)==2 and len(full_requests)==4
        dispatches=[]
        original_full=runtime.begin_original_full_source_dispatch
        original_ordinary=runtime.begin_original_ordinary_source_dispatch
        def full_begin(**kwargs):
            value=original_full(**kwargs)
            assert value[0] is not None
            assert all(any(request is original for original in full_requests) for request in kwargs['requests'])
            assert not runtime.original_ordinary_study_dispatch_current(kwargs['requests'],value[0])
            dispatches.append(('full',kwargs['packet'],value[0]))
            return value
        def ordinary_begin(**kwargs):
            value=original_ordinary(**kwargs)
            assert value[0] is not None
            assert all(any(request is original for original in ordinary) for request in kwargs['requests'])
            assert not runtime.original_full_study_dispatch_current(kwargs['requests'],value[0])
            dispatches.append(('ordinary',kwargs['packet'],value[0]))
            return value
        monkeypatch.setattr(runtime,'begin_original_full_source_dispatch',full_begin)
        monkeypatch.setattr(runtime,'begin_original_ordinary_source_dispatch',ordinary_begin)
        def actual_answer(response):
            packet=dispatches[-1][1]
            value={'subject_answers':[{'request_id':subject.request_id,'status':'partial',
                'explanation':'Only these original source materials are described.',
                'reason':'No target execution or security conclusion.',
                'material_ids':[material.material_id for material in packet.materials]}
                for subject in packet.subjects]}
            message=response['choices'][0]['message']
            if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(value)
            else:message['content']=json.dumps(value)
            return response
        bundle.state['transform']=actual_answer
        study.study_batch((*full_requests,*ordinary),runtime,config,orchestrator.OrchestratorResult(),
            checklist={},should_stop=lambda:False)
        runtime.poll_source_updates()
        assert [kind for kind,_,_ in dispatches]==['ordinary','full']
        assert len(bundle.state['requests'])==6  # glance+twoFull+ordinary+twooriginalstudy calls.
        assert {subject.request_id for _,packet,_ in dispatches for subject in packet.subjects}=={
            request.request_id for request in (*full_requests,*ordinary)}
        assert all(any(answer.status in {'answered','partial'}
            for answer in runtime._source_answers.get(request.request_id,()))
            for request in (*full_requests,*ordinary))


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('phase',['before-wal','after-wal-source-drift','after-wal-ack-error'])
def test_original_full_source_reservation_failure_consumes_every_durable_floor(
        tmp_path,sdk_clients,monkeypatch,phase):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','4096')
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        assert all(actual_publish(config,value) is not None for value in outcomes)
        requests=tuple(request for record in records for request in record[3].requests
                       if getattr(request,'kind',None)=='target_study')
        keys=tuple(runtime._key(record[3].origin) for record in records)
        controller=original_controller(runtime)
        captured=[]
        def change_caller():
            (config.target_path/'fourth.py').write_text('def invoker():\n    return 999\n')
        if phase=='before-wal':
            original=runtime.admit_source_attempt
            def drift_before_original_admission(*args,**kwargs):
                change_caller()
                return original(*args,**kwargs)
            monkeypatch.setattr(runtime,'admit_source_attempt',drift_before_original_admission)
        else:
            original=controller._append
            def original_durable_then_fault(kind,body,deadline):
                receipt=original(kind,body,deadline)
                if kind=='consumption_reserved' and body['jobs']:
                    captured.append((body,receipt))
                    if phase=='after-wal-ack-error':
                        raise OSError('Actual shared durable append acknowledgement fault')
                    change_caller()
                return receipt
            monkeypatch.setattr(controller,'_append',original_durable_then_fault)
        study.study_batch(requests,runtime,config,orchestrator.OrchestratorResult(),
            checklist={},should_stop=lambda:False)
        runtime.poll_source_updates()
        assert len(bundle.state['requests'])==3  # No shared SDK wire after refusal.
        assert not bundle.client._attempt_reservation_store.pending()
        expected=2 if phase=='before-wal' else 3
        assert all(runtime._calls[key]==controller.state.floor(key)['calls']==expected for key in keys)
        if phase=='before-wal':
            assert not captured and not (set(keys)&runtime._unknown_calls)
        else:
            assert len(captured)==1 and set(keys)<=runtime._unknown_calls
            body,_=captured[0]
            assert {tuple(unit['unit']) for unit in body['units']}==set(keys)
            assert body['jobs'] and all(effect['spent']==1 for effect in body['jobs'])
            for effect in body['jobs']:
                job=runtime._study_jobs._jobs[effect['lineage']]
                assert job.spent>=effect['spent'] and job.accounting_unknown
        assert not any(answer.status in {'answered','partial'} for request in requests
                       for answer in runtime._source_answers.get(request.request_id,()))


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('kind',['budget-subclass','admission-subclass'])
def test_actual_publication_strict_fsync_preserves_original_typed_aftereffect_stop(
        tmp_path,sdk_clients,monkeypatch,kind):
    from core.coverage import journal
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    import os
    class OriginalBudget(LLMBudgetExceededError):pass
    class OriginalAdmission(LLMCallAdmissionRefused):pass
    primary=(OriginalBudget('actual strict flush stopped') if kind=='budget-subclass'
             else OriginalAdmission('actual strict flush refused'))
    cause=OSError('original controlled cause');primary.__cause__=cause
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        original_fsync=journal.os.fsync
        actual=[]
        def after_actual_journal_sync(fd):
            original_fsync(fd)
            current=os.fstat(fd)
            for shard in journal.journal_shard_paths(config.out_dir):
                stamp=shard.stat()
                if (current.st_dev,current.st_ino)==(stamp.st_dev,stamp.st_ino):
                    actual.append(shard.read_bytes())
                    raise primary
        with monkeypatch.context() as owned:
            owned.setattr(journal.os,'fsync',after_actual_journal_sync)
            caught=None
            try:actual_publish(config,outcomes[0])
            except BaseException as error:caught=error
            assert caught is primary and caught.__cause__ is cause
        assert len(actual)==1 and len(actual[0].splitlines())==1
        row=json.loads(actual[0])
        assert row['file']==outcomes[0].file and row['body']==outcomes[0].body
        assert type(row['integrity']) is str
        assert publication._original_full_outcome_publication_current(runtime,outcomes[0]) is None
        assert records[0][3].publication_state=='PENDING_ORIGINAL_PRIVATE_PUBLICATION'
        assert len(bundle.state['requests'])==3
        assert len(bundle.client._attempt_reservation_store._rows)==3
        assert not bundle.client._attempt_reservation_store.pending()
        assert all(runtime._calls[runtime._key(record[3].origin)]==2 for record in records)
        assert (config.out_dir/journal.JOURNAL_FILENAME).read_bytes()==actual[0]


@pytest.mark.fresh_process
@pytest.mark.slow
def test_genuine_empty_question_fulls_get_original_strict_private_publication(
        tmp_path,sdk_clients,monkeypatch):
    from core.audit.tests import test_original_glance_members as original_controls
    from core.coverage import journal
    import os
    body=full_body()
    for field in ('reading_list','language_reference_requests','caller_context_requests'):body[field]=[]
    monkeypatch.setattr(original_controls,'full_body',lambda:body)
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        assert all(record[3].requests==() for record in records)
        assert runtime.requests()==() and runtime.caller_requests()==()
        assert not runtime._cycles  # Actual None cycles stay absent; no dummy issuer.
        actual=[];original_fsync=journal.os.fsync
        def actual_journal_sync(fd):
            original_fsync(fd)
            current=os.fstat(fd)
            for shard in journal.journal_shard_paths(config.out_dir):
                stamp=shard.stat()
                if (current.st_dev,current.st_ino)==(stamp.st_dev,stamp.st_ino):actual.append(stamp.st_ino)
        monkeypatch.setattr(journal.os,'fsync',actual_journal_sync)
        for outcome,record in zip(outcomes,records):
            entry=actual_publish(config,outcome)
            private=publication._original_full_outcome_publication_current(runtime,outcome)
            assert private is not None and private.entry is entry and private.outcome is outcome
            assert private.union is record[3] and private.union.requests==()
            assert private.material is record[3]._producer_material
            assert members._normalized_outcome_material_current(outcome,private.material)
            assert private.owner is runtime._assessment_owners.current[private.owner.occurrence]
            assert private.union._native_return.metadata[0]==outcome.cost_usd
            assert private.union._native_return.metadata[1]==outcome.model
            assert private.entry.cost_usd==(outcome.cost_usd or None)
            assert private.entry.model==(outcome.model or None)
            assert record[3].publication_state=='ORIGINAL_CANONICAL_PUBLICATION_RECORDED'
        assert len(actual)==2 and len(bundle.state['requests'])==3
        assert runtime.requests()==() and runtime.caller_requests()==()


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['cost','model','provider'])
def test_result_preserving_native_metadata_coerce_replacement_refuses_publication(
        tmp_path,sdk_clients,monkeypatch,field):
    from core.llm import structured_call
    from core.llm.budget_errors import LLMCallAdmissionRefused
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        glanced=original_batch(runtime,config,contexts,bundle)
        original=structured_call.unwrap_structured_response
        measured=[]
        def replaced_native_metadata(response,**kwargs):
            call=original(response,**kwargs)
            measured.append((response.cost,response.model,response.provider,id(call.result)))
            if field=='provider':
                response.provider=response.provider+'-not-original'
                return call
            return replace(call,**{field:(call.cost+1.0 if field=='cost' else call.model+'-not-original')})
        before_spend=bundle.client.reported_spend_usd
        monkeypatch.setattr(structured_call,'unwrap_structured_response',replaced_native_metadata)
        full=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))
        with pytest.raises(LLMCallAdmissionRefused):full(glanced[0],contexts[0],config)
        assert len(measured)==1 and len(bundle.state['requests'])==2
        assert runtime._original_full_question_unions=={}
        assert not (config.out_dir/'review-journal.jsonl').exists()
        assert runtime._calls[('first.py','first',1)]==original_controller(runtime).state.floor(('first.py','first',1))['calls']==2
        assert runtime._calls[('second.py','second',1)]==1
        assert bundle.client.reported_spend_usd>=before_spend
        assert not bundle.client._attempt_reservation_store.pending()
        assert len(bundle.client._attempt_reservation_store._rows)==2
        assert all(row['billing_state']=='reported' for row in bundle.client._attempt_reservation_store._rows.values())


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['cost_usd','model'])
def test_native_outcome_metadata_cannot_be_rewritten_before_canonical_publication(
        tmp_path,sdk_clients,field):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        original=records[0][3]._native_return.metadata
        assert outcomes[0].cost_usd==original[0] and outcomes[0].model==original[1]
        setattr(outcomes[0],field,outcomes[0].cost_usd+1.0 if field=='cost_usd' else outcomes[0].model+'-rewritten')
        with pytest.raises(ValueError,match='original_full_native_publication_identity_changed'):
            actual_publish(config,outcomes[0])
        assert not (config.out_dir/'review-journal.jsonl').exists()
        assert records[0][3].publication_state=='PENDING_ORIGINAL_PRIVATE_PUBLICATION'
        assert len(bundle.state['requests'])==3
        assert not bundle.client._attempt_reservation_store.pending()
        assert all(runtime._calls[runtime._key(record[3].origin)]==2 for record in records)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['body','status','evidence_tool','result-body','result-status','result-cwe'])
def test_original_normalized_full_material_cannot_rebase_at_publication(
        tmp_path,sdk_clients,field):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        outcome=outcomes[0];union=records[0][3]
        original=union._producer_material
        native=union._native_return.metadata
        assert members._normalized_outcome_material_current(outcome,original)
        if field.startswith('result-'):
            key=field[len('result-'):]
            outcome.review_result[key]=('finding' if key=='status' else 'non-producer normalized material')
        else:
            setattr(outcome,field,'finding' if field=='status' else 'non-producer normalized material')
        assert outcome.cost_usd==native[0] and outcome.model==native[1]
        assert not members._normalized_outcome_material_current(outcome,original)
        with pytest.raises(ValueError,match='original_full_native_publication_identity_changed'):
            actual_publish(config,outcome)
        assert union._producer_material is original
        assert union.publication_state=='PENDING_ORIGINAL_PRIVATE_PUBLICATION'
        assert not (config.out_dir/'review-journal.jsonl').exists()
        assert len(bundle.state['requests'])==3
        assert not bundle.client._attempt_reservation_store.pending()
        assert all(runtime._calls[runtime._key(record[3].origin)]==2 for record in records)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('phase',['after-source-measurement','after-actual-strict-fsync'])
def test_canonical_callbacks_cannot_replace_original_normalized_material(
        tmp_path,sdk_clients,monkeypatch,phase):
    from core.audit import refutation_source
    from core.coverage import journal
    import os
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
        outcome=outcomes[0];original=records[0][3]._producer_material
        original_body=outcome.body
        changed=[];written=[]
        if phase=='after-source-measurement':
            actual=refutation_source.capture_source_identity
            def measured_then_mutated(root,file,*args,**kwargs):
                result=actual(root,file,*args,**kwargs)
                if file==outcome.file and not changed:
                    outcome.body='Not the original normalized body after actual source measurement.'
                    changed.append(True)
                return result
            monkeypatch.setattr(refutation_source,'capture_source_identity',measured_then_mutated)
        else:
            actual=journal.os.fsync
            def synced_then_mutated(fd):
                result=actual(fd)
                stamp=os.fstat(fd)
                for shard in journal.journal_shard_paths(config.out_dir):
                    other=shard.stat()
                    if (stamp.st_dev,stamp.st_ino)==(other.st_dev,other.st_ino):
                        written.append(shard.read_bytes())
                        outcome.review_result['body']='Not the producer result after actual strict flush.'
                        changed.append(True)
                return result
            monkeypatch.setattr(journal.os,'fsync',synced_then_mutated)
        assert actual_publish(config,outcome) is None
        assert changed and records[0][3]._producer_material is original
        assert records[0][3].publication_state=='PENDING_ORIGINAL_PRIVATE_PUBLICATION'
        if phase=='after-source-measurement':
            assert not (config.out_dir/journal.JOURNAL_FILENAME).exists()
        else:
            assert len(written)==1
            assert json.loads(written[0])['body']==original_body
            assert (config.out_dir/journal.JOURNAL_FILENAME).read_bytes()==written[0]
        assert len(bundle.state['requests'])==3
        assert all(runtime._calls[runtime._key(record[3].origin)]==2 for record in records)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_full_source_live_receipts_then_close_do_not_global_root_runtime(
        tmp_path,sdk_clients,monkeypatch):
    import gc
    import threading
    from weakref import ref
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','4096')
    def genuine_lifetime():
        observed={}
        with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
            outcomes,records=produce_original_fulls(runtime,config,contexts,bundle)
            assert all(actual_publish(config,value) is not None for value in outcomes)
            requests=tuple(request for record in records for request in record[3].requests
                           if getattr(request,'kind',None)=='target_study')
            original_begin=runtime.begin_original_full_source_dispatch
            def actual_begin(**kwargs):
                token,reason=original_begin(**kwargs)
                assert token is not None and not reason
                subjects=kwargs['subjects']
                descriptor=study._original_full_source_descriptor(runtime,subjects,kwargs['requests'])
                assert descriptor is not None
                assert all(value is not None for value in descriptor.publications)
                observed.update(runtime=ref(runtime),subjects=ref(subjects),descriptor=ref(descriptor),
                    key=id(subjects),packet=kwargs['packet'],thread=threading.current_thread())
                return token,reason
            def actual_answers(response):
                packet=observed['packet']
                value={'subject_answers':[{'request_id':subject.request_id,'status':'partial',
                    'explanation':'Only the supplied original source is described.',
                    'reason':'No execution or security conclusion.',
                    'material_ids':[material.material_id for material in packet.materials]}
                    for subject in packet.subjects]}
                message=response['choices'][0]['message']
                if message.get('tool_calls'):message['tool_calls'][0]['function']['arguments']=json.dumps(value)
                else:message['content']=json.dumps(value)
                return response
            bundle.state['transform']=actual_answers
            with monkeypatch.context() as owned:
                owned.setattr(runtime,'begin_original_full_source_dispatch',actual_begin)
                primary=None
                try:
                    study.study_batch(requests,runtime,config,orchestrator.OrchestratorResult(),
                        checklist={},should_stop=lambda:False)
                except BaseException as error:
                    primary=error
                    raise
                finally:
                    # Original source worker puts its result before dispatch
                    # context finally retires. Join that actual observed child,
                    # never infer terminality from a result/packet or thread name.
                    worker=observed.get('thread')
                    try:
                        if worker is not None:
                            assert worker is not threading.current_thread() and worker.ident is not None
                            worker.join(timeout=5.0)
                            assert not worker.is_alive()
                    except BaseException as cleanup:
                        from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
                        def terminal(value):
                            return not isinstance(value,Exception) or isinstance(value,(LLMBudgetExceededError,LLMCallAdmissionRefused))
                        if primary is None or not terminal(primary) and terminal(cleanup):
                            raise
                        try:BaseException.add_note(primary,'Observed study worker cleanup also failed')
                        except BaseException:pass
            runtime.poll_source_updates()
            assert len(bundle.state['requests'])==4
            subjects=observed['subjects']();descriptor=observed['descriptor']()
            assert subjects is not None and descriptor is not None
            gc.collect()  # Future OWN mechanism effect only; not run by author.
            assert study._original_full_source_descriptor(runtime,subjects,requests) is descriptor
            assert all(value is not None for value in descriptor.publications)
            assert all(any(answer.status in {'answered','partial'}
                for answer in runtime._source_answers.get(request.request_id,())) for request in requests)
        # original_case performed the genuine Runtime.close and RunLock release.
        assert runtime._closed and not runtime._assessment_owners.active
        return observed
    observed=genuine_lifetime()
    gc.collect()
    assert observed['runtime']() is None
    assert observed['subjects']() is None
    assert observed['descriptor']() is None
    assert observed['key'] not in study._FULL_SOURCE_PRODUCERS


@pytest.mark.fresh_process
@pytest.mark.slow
def test_real_full_outcome_mutation_before_union_join_cannot_fall_back_to_legacy(
        tmp_path,sdk_clients):
    from functools import wraps
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        glanced=original_batch(runtime,config,contexts,bundle)
        original=make_review_fn(bundle.client,escalate_clean=False)
        @wraps(original)
        def genuine_then_changed(ctx,config_):
            outcome=original(ctx,config_)
            outcome.body='Changed AFTER the genuine normalized producer hook.'
            return outcome
        returned=members._wrap_original_full_review(runtime,genuine_then_changed)(
            glanced[0],contexts[0],config)
        assert len(bundle.state['requests'])==2 and returned.status=='clean'
        assert runtime._original_full_question_unions=={}
        with pytest.raises(ValueError,match='original_full_native_outcome_not_issued_for_publication'):
            actual_publish(config,returned)
        assert not (config.out_dir/'review-journal.jsonl').exists()
        assert runtime._calls[('first.py','first',1)]==original_controller(runtime).state.floor(('first.py','first',1))['calls']==2
        assert not bundle.client._attempt_reservation_store.pending()


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field',['outcome-body','normalized-result'])
def test_actual_runtime_history_transition_cannot_bless_other_material_changes(
        tmp_path,sdk_clients,monkeypatch,caplog,field):
    with original_case(tmp_path,sdk_clients) as (runtime,config,contexts,bundle):
        responses(bundle,contexts)
        glanced=original_batch(runtime,config,contexts,bundle)
        original=runtime._capture_delivered_inputs
        calls=[]
        def actual_capture_then_mutate(origin,reservation,review,*,conditional_input=None):
            result=original(origin,reservation,review,conditional_input=conditional_input)
            observed=runtime._primary_source_observations[runtime._key(origin)]
            assert observed[1].origin is origin and observed[2].review_result is review
            if field=='outcome-body':observed[2].body='Not an authorized Runtime history annotation.'
            else:review['cwe']='Not an authorized Runtime history annotation.'
            calls.append(observed[2])
            return result
        monkeypatch.setattr(runtime,'_capture_delivered_inputs',actual_capture_then_mutate)
        returned=members._wrap_original_full_review(runtime,make_review_fn(bundle.client,escalate_clean=False))(
            glanced[0],contexts[0],config)
        assert calls==[returned] and len(bundle.state['requests'])==2
        assert runtime._original_full_question_unions=={}
        failures=[record.exc_info[1] for record in caplog.records
            if record.name=='core.audit.knowledge_runtime' and record.exc_info
                and 'original_full_return_not_native_producer_issued:finish_original_full_runtime_annotation' in str(record.exc_info[1])]
        assert failures and failures[-1].__cause__.args==('original_full_runtime_annotation_changed_model_material',)
        with pytest.raises(ValueError,match='original_full_native_outcome_not_issued_for_publication'):
            actual_publish(config,returned)
        assert not (config.out_dir/'review-journal.jsonl').exists()
        assert runtime._calls[('first.py','first',1)]==original_controller(runtime).state.floor(('first.py','first',1))['calls']==2
        assert not bundle.client._attempt_reservation_store.pending()
