"""Unrun real ordinary producer/WAL controls; no synthetic owner or lease."""
import json
import pytest
from core.audit import knowledge_study as study
from core.audit import knowledge_resume_journal as journal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import orchestrator
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_ordinary_shared_return import SHARED_SOURCE, issue_original_question
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault', ['source_after_wal', 'lost_ack', 'terminal_with_retention_fault'])
def test_genuine_shared_failed_wal_retains_all_unit_and_job_floors(sdk_clients, tmp_path, monkeypatch, fault):
    _genuine_shared_failed_wal(sdk_clients,tmp_path,monkeypatch,fault)


def _genuine_shared_failed_wal(sdk_clients,tmp_path,monkeypatch,fault,original_primary=None):
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS', '1024')
    def with_source(**kwargs):
        (tmp_path / 'target' / 'shared.py').write_text(SHARED_SOURCE)
        return sdk_clients(**kwargs)
    with original_native_case(with_source, tmp_path) as (runtime, config, _, bundle):
        # This control's genuine producers review first/Alpha and second/Beta;
        # the inherited caller/foo_t observer belongs to a different fixture.
        # Keep the ORIGINAL governor/schema/model output limits unchanged.
        assert bundle.client.config.max_tokens_per_scan==10000
        assert bundle.client.config.max_cost_per_scan==0.12
        assert bundle.client.config.primary_model.max_tokens==16
        expected=(("def first():","return Alpha()"),("def second():","return Beta()"))
        def bounded_actual_source_wire(request):
            from core.audit.knowledge_calls import _current
            row,=bundle.client._attempt_reservation_store.pending()
            tokens=row['reservation_tokens']
            assert type(tokens) is int and 0<tokens<=10000
            assert 0<=row['reservation_usd']<=0.12
            scope=_current.get()
            assert scope is not None and row['work_id']==scope.work_id
            assert tuple(row['beneficiaries'])==tuple(scope.beneficiaries)
            body=json.loads(request.content)
            assert body.get('max_tokens',body.get('max_completion_tokens'))==16
            user='\n'.join(message['content'] for message in body['messages']
                if message['role']=='user' and type(message['content']) is str)
            ordinal=len(bundle.state['requests'])
            assert 1<=ordinal<=2  # Intended shared-WAL faults must precede any third wire.
            assert all(fragment in user for fragment in expected[ordinal-1])
            bundle.state['original_source_quote_tokens'].append(tokens)
        bundle.state['handler']=bounded_actual_source_wire
        requests = (
            issue_original_question(runtime, config, bundle, 'first', 5, 'Alpha'),
            issue_original_question(runtime, config, bundle, 'second', 7, 'Beta'))
        assert len(bundle.state['original_source_quote_tokens'])==2
        controller = hooks.original_controller(runtime)
        keys = tuple(runtime._key(request.origin) for request in requests)
        before = {key: runtime._calls[key] for key in keys}
        paid = bundle.client._attempt_reservation_store.known_spend_usd
        original_begin = runtime.begin_original_ordinary_source_dispatch
        issued = []
        def begin(**kwargs):
            token, reason = original_begin(**kwargs)
            assert token is not None and len(token.jobs) == 2
            issued.append(token)
            return token, reason
        monkeypatch.setattr(runtime, 'begin_original_ordinary_source_dispatch', begin)
        append_original = journal.OriginalJournal._append
        floor_original = controller.state.floor
        primary = (KeyboardInterrupt('original shared WAL terminal') if original_primary is None else original_primary)
        original_cause=primary.__cause__
        cleanup = SystemExit('independent floor read cleanup terminal')
        durable, cleanup_reads = [], []
        def floor(key):
            if fault == 'terminal_with_retention_fault' and durable:
                cleanup_reads.append(key)
                raise cleanup
            return floor_original(key)
        def append(self, kind, body, deadline):
            receipt = append_original(self, kind, body, deadline)
            if self is controller and kind == 'consumption_reserved' and body['jobs']:
                durable.append((receipt, body))
                if fault == 'source_after_wal':
                    (config.target_path / 'shared.py').write_text('def changed():\n    return None\n')
                elif fault == 'terminal_with_retention_fault':
                    raise primary
                else:
                    raise OSError('actual lost append acknowledgement')
            return receipt
        monkeypatch.setattr(controller.state, 'floor', floor)
        monkeypatch.setattr(journal.OriginalJournal, '_append', append)
        def run():
            study.study_batch(requests, runtime, config, orchestrator.OrchestratorResult(),
                              checklist={}, should_stop=lambda: False)
        if fault == 'terminal_with_retention_fault':
            with pytest.raises(type(primary)) as caught:
                run()
            assert caught.value is primary and caught.value.__cause__ is original_cause
            assert set(cleanup_reads) == set(keys)  # Every unit action attempted.
        else:
            run()
        monkeypatch.setattr(controller.state, 'floor', floor_original)
        assert len(issued) == len(durable) == 1
        assert len(bundle.state['requests']) == 2
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client._attempt_reservation_store.known_spend_usd == paid
        assert controller._poisoned is True
        assert all(key in runtime._unknown_calls for key in keys)
        assert all(runtime._calls[key] >= before[key] + 1 for key in keys)
        assert all(floor_original(key)['calls'] >= before[key] + 1 for key in keys)
        for effect in durable[0][1]['jobs']:
            job = runtime._study_jobs._jobs[effect['lineage']]
            assert job.generation == effect['generation']
            assert job.spent >= effect['spent'] and job.accounting_unknown is True


@pytest.mark.slow
@pytest.mark.parametrize('terminal_kind',['budget-subclass','admission-subclass','system-exit','async-cancelled'])
def test_real_shared_worker_handoff_preserves_original_protected_terminal(
        sdk_clients,tmp_path,monkeypatch,terminal_kind):
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    from asyncio import CancelledError
    class OriginalBudget(LLMBudgetExceededError):pass
    class OriginalAdmission(LLMCallAdmissionRefused):pass
    if terminal_kind=='budget-subclass':primary=OriginalBudget('actual shared WAL budget stop')
    elif terminal_kind=='admission-subclass':primary=OriginalAdmission('actual shared WAL admission stop')
    elif terminal_kind=='system-exit':primary=SystemExit('actual shared WAL system exit')
    else:primary=CancelledError('actual shared WAL async cancellation')
    primary.__cause__=OSError('original controlled source-worker cause')
    # Inject AFTER the genuine allmember reservation, including independent
    # cleanup floor faults. The original thread queues this SAME stop; no fake
    # caller raise or native debit/fee rollback is used as an oracle.
    _genuine_shared_failed_wal(sdk_clients,tmp_path,monkeypatch,
        'terminal_with_retention_fault',original_primary=primary)


@pytest.mark.slow
@pytest.mark.parametrize('terminal_kind',['budget-subclass','admission-subclass'])
def test_two_original_source_batches_preserve_actual_future_terminal(
        sdk_clients,tmp_path,monkeypatch,terminal_kind):
    import threading
    from concurrent.futures import Future,ThreadPoolExecutor
    from core.llm import concurrency
    from core.llm.throttle import AdaptiveThrottle
    from core.llm.budget_errors import LLMBudgetExceededError,LLMCallAdmissionRefused
    class OriginalBudget(LLMBudgetExceededError):pass
    class OriginalAdmission(LLMCallAdmissionRefused):pass
    stop_type=OriginalBudget if terminal_kind=='budget-subclass' else OriginalAdmission
    # Four original declarations naturally form TWO batches at the existing
    # 1024-output/512-per-item planner ceiling. No governor/count is lowered.
    monkeypatch.setenv('RAPTOR_STUDY_MAX_OUTPUT_TOKENS','1024')
    tuning=tmp_path/'owned-parallel-tuning.json'
    tuning.write_text(json.dumps({'max_llm_workers':2}))
    monkeypatch.setattr(concurrency,'_tuning_path',lambda:tuning)
    source=('class Alpha:\n    pass\nclass Beta:\n    pass\n'
            'class Gamma:\n    pass\nclass Delta:\n    pass\n'
            'def first():\n    return Alpha()\ndef second():\n    return Beta()\n'
            'def third():\n    return Gamma()\ndef fourth():\n    return Delta()\n')
    def with_source(**kwargs):
        (tmp_path/'target'/'shared.py').write_text(source)
        return sdk_clients(**kwargs)
    with original_native_case(with_source,tmp_path) as (runtime,config,_,bundle):
        assert bundle.client.config.max_tokens_per_scan==10000
        assert bundle.client.config.max_cost_per_scan==0.12
        assert bundle.client.config.max_calls_per_scan==8
        assert bundle.client.config.primary_model.max_tokens==16
        specifications=(('first',9,'Alpha'),('second',11,'Beta'),('third',13,'Gamma'),('fourth',15,'Delta'))
        def bounded_review_wire(request):
            row,=bundle.client._attempt_reservation_store.pending()
            assert type(row['reservation_tokens']) is int and 0<row['reservation_tokens']<=10000
            assert 0<=row['reservation_usd']<=0.12
            ordinal=len(bundle.state['requests'])
            assert 1<=ordinal<=4  # All source-study faults precede any fifth wire.
            function,_,subject=specifications[ordinal-1]
            payload=json.loads(request.content)
            user='\n'.join(message['content'] for message in payload['messages']
                if message['role']=='user' and type(message['content']) is str)
            assert f'def {function}():' in user and f'return {subject}()' in user
            assert payload.get('max_tokens',payload.get('max_completion_tokens'))==16
        bundle.state['handler']=bounded_review_wire
        requests=tuple(issue_original_question(runtime,config,bundle,*spec) for spec in specifications)
        assert len(bundle.state['requests'])==4
        from core.concepts import study as source_study
        assert source_study._phase2_batch_target()==2
        assert concurrency.derive_max_workers(bundle.client.config.primary_model.model_name)==2
        controller=hooks.original_controller(runtime)
        keys=tuple(runtime._key(request.origin) for request in requests)
        before={key:runtime._calls[key] for key in keys}
        paid=bundle.client._attempt_reservation_store.known_spend_usd
        rows_before=len(bundle.client._attempt_reservation_store._rows)
        original_begin=runtime.begin_original_ordinary_source_dispatch
        original_append=journal.OriginalJournal._append
        original_submit=ThreadPoolExecutor.submit
        original_result=Future.result
        original_close=AdaptiveThrottle.close
        gate=threading.Barrier(2)
        state_lock=threading.Lock()
        issued=[];attempted=[];durable=[];submitted=[];future_errors=[];closed=[]
        caller=threading.current_thread()
        def actual_begin(**kwargs):
            token,reason=original_begin(**kwargs)
            assert token is not None and not reason
            assert len(kwargs['packet'].subjects)==2 and len(token.jobs)==2
            assert runtime.original_ordinary_study_dispatch_current(kwargs['requests'],token)
            with state_lock:issued.append((token,threading.current_thread()))
            return token,reason
        def append_then_stop(self,kind,body,deadline):
            if self is controller and kind=='consumption_reserved' and body['jobs']:
                primary=stop_type('original actual parallel source reservation stop')
                primary.__cause__=OSError('original parallel source cause')
                with state_lock:attempted.append((body,primary))
                # Before ORIGINAL append takes its journal lock. Both original
                # packets/Scopes must reach real reservation; no fake lease or
                # caller-level exception supplies the second batch.
                gate.wait(timeout=5.0)
                receipt=original_append(self,kind,body,deadline)
                with state_lock:durable.append((body,receipt,primary))
                raise primary
            return original_append(self,kind,body,deadline)
        def actual_submit(pool,fn,*args,**kwargs):
            future=original_submit(pool,fn,*args,**kwargs)
            with state_lock:submitted.append((pool,future))
            return future
        def actual_future_result(future,*args,**kwargs):
            try:return original_result(future,*args,**kwargs)
            except (LLMBudgetExceededError,LLMCallAdmissionRefused) as error:
                assert future.done() and future.exception() is error
                with state_lock:future_errors.append((future,error,threading.current_thread()))
                raise  # Actual delegated Future exception; never a caller fabrication.
        def actual_close(throttle):
            original_close(throttle)
            with state_lock:closed.append(throttle)
        caught=None
        primary=None
        with monkeypatch.context() as owned:
            owned.setattr(runtime,'begin_original_ordinary_source_dispatch',actual_begin)
            owned.setattr(journal.OriginalJournal,'_append',append_then_stop)
            owned.setattr(ThreadPoolExecutor,'submit',actual_submit)
            owned.setattr(Future,'result',actual_future_result)
            owned.setattr(AdaptiveThrottle,'close',actual_close)
            try:
                study.study_batch(requests,runtime,config,orchestrator.OrchestratorResult(),
                                  checklist={},should_stop=lambda:False)
            except BaseException as error:
                primary=error
                if isinstance(error,stop_type):caught=error
                else:raise
            finally:
                # Pool context waits its original executor workers. Also join
                # the separately observed original study-call threads, whose
                # queue put can precede their dispatch context cleanup.
                failures=[]
                for _,worker in tuple(issued):
                    try:
                        assert worker is not caller and worker.ident is not None
                        worker.join(timeout=5.0)
                        assert not worker.is_alive()
                    except BaseException as error:failures.append(error)
                if failures:
                    if primary is None:raise failures[0]
                    try:BaseException.add_note(primary,'Actual parallel source child cleanup was uncertain')
                    except BaseException:pass
        assert caught is not None
        assert len(submitted)==2 and len({id(pool) for pool,_ in submitted})==1
        pool=submitted[0][0]
        assert pool._max_workers==2
        assert all(not worker.is_alive() for worker in pool._threads)
        assert future_errors and all(thread is caller for _,_,thread in future_errors)
        assert any(error is caught and any(future is real for _,real in submitted)
                   for future,error,_ in future_errors)
        assert any(primary_stop is caught for _,_,primary_stop in durable)
        assert caught.__cause__ is next(stop.__cause__ for _,stop in attempted if stop is caught)
        # Check the original protected payload identity/cause FIRST. A failed
        # separate study-call child cleanup must then fail this control, even
        # though that expected primary was correctly propagated.
        assert not failures, 'Observed original study-call child cleanup failed'
        assert all(worker.ident is not None and not worker.is_alive() for _,worker in issued)
        assert len(issued)==len(attempted)==2 and len(durable)>=1
        attempted_units={tuple(effect['unit']) for body,_ in attempted for effect in body['units']}
        assert attempted_units==set(keys)
        assert sum(len(body['units']) for body,_ in attempted)==4  # Two disjoint original cohorts.
        assert len(bundle.state['requests'])==4 and rows_before==4
        assert len(bundle.client._attempt_reservation_store._rows)==rows_before
        assert bundle.client._attempt_reservation_store.pending()==[]
        assert bundle.client._attempt_reservation_store.known_spend_usd==paid
        assert controller._poisoned is True and set(keys)<=runtime._unknown_calls
        assert all(runtime._calls[key]>=before[key]+1 for key in keys)
        for body,_ in attempted:
            for effect in body['jobs']:
                job=runtime._study_jobs._jobs[effect['lineage']]
                assert job.generation==effect['generation']
                assert job.spent>=effect['spent'] and job.accounting_unknown
        for body,_,_ in durable:
            for effect in body['units']:
                assert controller.state.floor(tuple(effect['unit']))['calls']>=effect['calls']
        assert all(not runtime._study_jobs._leases[token.lease_id].active for token,_ in issued)
        assert closed and all(not throttle._registered for throttle in closed)
