"""UNRUN actual source-panel task return/Future/canonical-slot controls."""
import sys
import threading
from time import monotonic

import pytest
# Maintained application bootstrap precedes private generation modules.
from core.audit import orchestrator as orchestrator
from core.audit import ordinary_primary_publication as g,original_panel_handoff as panel
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.audit.tests.test_original_same_model_panel_sdk import MODEL,select_before_factory
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor,closed_optional_metadata as closed_optional_metadata)
from core.coverage import journal
from core.coverage.ordinary_commit import descriptor,row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _actual_original_workitem_frame(task_frame):
    """Observe only the captured stdlib ABI; never skip arbitrary wrappers."""
    parent = task_frame.f_back
    worker = panel._LIFETIME_CUSTODY[22][3]
    if worker is not None:
        assert parent is not None and parent.f_code is worker[2]
        assert parent.f_globals is worker[3]
        context = parent.f_locals['self']
        assert type(context) is worker[0]
        parent = parent.f_back
        assert parent is not None and parent.f_locals['ctx'] is context
    assert parent is not None and parent.f_code is panel._LIFETIME_CUSTODY[13]
    return parent


def _wait_for_original_boundary(boundary, seconds, *, actor_results, observer_errors):
    """Keep the old window unless an actual captured failure invalidates it.

    Actor success/return is not task termination: dispatch may leave workers
    alive. Neither completion Events nor Future.done authorize early failure.
    """
    deadline = monotonic() + seconds
    while True:
        if boundary.is_set():
            return True
        failure = next((value for value in tuple(actor_results)
                        if isinstance(value, BaseException)), None)
        if failure is not None or observer_errors:
            # Preserve a concurrently published valid boundary before reporting
            # an already captured actor/observer failure. Do not infer quiescence.
            if boundary.is_set():
                return True
            if failure is not None:
                raise AssertionError('original actor failed before expected boundary') from failure
            raise AssertionError('original observer failed before expected boundary')
        remaining = deadline - monotonic()
        if remaining <= 0:
            return boundary.is_set()
        boundary.wait(min(0.05, remaining))


def lifetime_before_factory(config):
    select_before_factory(config)
    # Existing supported hook, BEFORE the original native runtime/factory.
    # This is a generous test clock; money/tokens/calls/output remain unchanged.
    config.run_deadline_monotonic=monotonic()+300


def assert_caps_and_known(bundle,calls):
    client=bundle.client
    assert len(bundle.state['requests'])==calls
    assert client.config.max_tokens_per_scan==65000
    assert client.config.max_cost_per_scan==.12
    assert client.config.max_calls_per_scan==8
    assert client.config.primary_model.max_tokens==16
    assert client.pending_usage_reservations==[]
    assert client._prepared_resource_reservations=={}
    rows=client._attempt_reservation_store.reported()
    assert len(rows)==calls and client._attempt_reservation_store.pending()==[]
    assert all(row['tokens_in']==row['tokens_out']==3 and row['tokens_total']==6 for row in rows)
    assert client.reported_spend_usd==pytest.approx(sum(row['cost_usd'] for row in rows))
    assert client._governed_tokens==6*calls


@pytest.mark.slow
@pytest.mark.fresh_process
def test_original_four_sdk_panel_replacement_requires_actual_task_terminal_publication(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=select_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,old_receipts=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            prior_material=g._material(prior)
            bundle.state['handler']=original_wire
            final,_,_,new_receipts=invoke_actual_processor(runtime,config,bundle,
                prior_result=result,reviewed_outcomes=reviewed)
            assert final is not prior and final.status=='clean'
            assert result.outcomes==[final] and reviewed['unit.py:caller'] is final
            assert result.reviewed==result.clean==1 and result.errors==0
            publication=g.require_original_completion_or_publication(final)
            assert publication is not None
            ticket=g._ticket(final);decision=g._g_read(ticket,'evidence')
            held=panel._owned_decision(decision)
            assert held is not None and len(held)==7
            physical=held[6]
            assert physical[0] is held[1] and physical[3] is True
            assert len(physical[1])==2
            assert all(type(key) is panel._OriginalPanelSubmission for key in physical[1])
            assert all(r.unit_lease.closed.is_set() for r in (*old_receipts,*new_receipts))
            assert new_receipts[0].unit_lease is new_receipts[1].unit_lease
            assert all(r.unit_lease is not old_receipts[0].unit_lease for r in new_receipts)
            assert g._same_material(prior,prior_material)
            rows=journal.require_complete_entries(config.out_dir)
            assert len(rows)==2 and all(row_admitted(row,out_dir=config.out_dir) for row in rows)
            packet=descriptor(rows[-1])
            assert packet['disposition']=='actual-original-forced-source-panel-replacement'
            assert len(packet['contributors'])==4 and packet['accounting_complete'] is True
            assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
            assert_caps_and_known(bundle,4)
        runtime.close('actual lifetime positive complete')
        assert all(mapping=={} for mapping in g._PANEL_METADATA_CUSTODY[1])
        assert panel._SUBMISSIONS==panel._SUBMISSION_PINS=={}
        assert panel._DISPATCH_LIFETIMES==panel._DISPATCH_LIFETIME_PINS=={}


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('protected_abort',[False,True])
def test_actual_competing_plan_cannot_remove_newer_original_G_ack(
        sdk_clients,tmp_path,protected_abort):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,_=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            prior_material=g._material(prior)
            bundle.state['handler']=original_wire
            copied=threading.Event();release=threading.Event();finished=threading.Event()
            observations=[];errors=[];answer=[]
            marker=KeyboardInterrupt('owned actual stale planner stop')
            copy_code=g._copy_outcome.__code__;claim_code=panel.claim_original_panel_slot.__code__
            def observe(frame,event,value):
                if (event=='return' and frame.f_code is copy_code and frame.f_back is not None
                        and frame.f_back.f_code is claim_code and not observations):
                    if frame.f_locals.get('incoming') is prior:
                        observations.append(value)
                        copied.set()
                        if not release.wait(240):
                            errors.append('real stale planner was not released')
                        if protected_abort:raise marker
            def slow_planner():
                previous=sys.getprofile();sys.setprofile(observe)
                try:
                    try:
                        answer.append(invoke_actual_processor(runtime,config,bundle,
                            prior_result=result,reviewed_outcomes=reviewed))
                    except BaseException as error:answer.append(error)
                finally:
                    sys.setprofile(previous);finished.set()
            thread=threading.Thread(target=slow_planner,name='original-stale-panel-planner')
            thread.start()
            winner=None
            try:
                assert _wait_for_original_boundary(copied,120,actor_results=answer,observer_errors=errors),'actual original pre-removal copy was not observed'
                # A has not performed its exclusion/slot CAS and has issued no
                # new SDK request. B runs every original producer and G writer.
                assert len(bundle.state['requests'])==2 and result.outcomes==[prior]
                winner,_,_,winner_receipts=invoke_actual_processor(runtime,config,bundle,
                    prior_result=result,reviewed_outcomes=reviewed)
                assert len(winner_receipts)==2 and winner is not prior
                assert g.require_original_completion_or_publication(winner) is not None
                assert result.outcomes==[winner] and result.reviewed==result.clean==1
            finally:
                release.set();thread.join(60)
            assert finished.is_set() and not thread.is_alive() and not errors
            assert len(answer)==1 and isinstance(answer[0],BaseException)
            if protected_abort:
                assert answer[0] is marker
                assert any(tb.tb_frame.f_code is observe.__code__ for tb in _tracebacks(marker.__traceback__))
            else:
                assert isinstance(answer[0],KnowledgeCallRefused)
                assert answer[0].reason=='original_panel_replacement_result_changed'
            assert result.outcomes==[winner] and reviewed['unit.py:caller'] is winner
            assert result.reviewed==result.clean==1 and result.errors==0
            assert g.require_original_completion_or_publication(winner) is not None
            assert g._same_material(prior,prior_material)
            assert result.total_cost_usd==pytest.approx(bundle.client.reported_spend_usd)
            assert_caps_and_known(bundle,4)
            assert panel._PANEL_CLAIMS==panel._PANEL_CLAIM_PINS=={}
            assert panel._PANEL_CLAIM_BY_SLOT==panel._PANEL_CLAIM_BY_OWNER=={}
        runtime.close('actual newer canonical preserved')


@pytest.mark.slow
@pytest.mark.fresh_process
def test_early_completed_actual_future_while_task_return_is_held_cannot_publish(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,_=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            original_material=g._material(prior)
            bundle.state['handler']=original_wire
            held=threading.Event();release=threading.Event();task_left=threading.Event();outer_done=threading.Event()
            observations=[];observer_errors=[];answer=[]
            task_codes=panel._codes()[2]
            previous_thread_profile=threading.getprofile()
            def worker_observer(frame,event,value):
                if previous_thread_profile is not None:previous_thread_profile(frame,event,value)
                if (event!='return' or frame.f_code not in task_codes
                        or len(bundle.state['requests'])<3 or observations):return
                handle=frame.f_locals['model']
                if handle.slot!=1:return
                try:
                    actual=_actual_original_workitem_frame(frame).f_locals['self']
                    future=actual.future
                    token=frame.f_locals['started_record'][0]
                    row=panel._SUBMISSION_PINS[id(token)]
                    assert row[2][3] is True and row[2][4] is None
                    assert row[2][0] is future and not future.done()
                    observations.append((future,value,token))
                    held.set()
                    if not release.wait(240):observer_errors.append('original task return was not released')
                except BaseException as error:
                    observer_errors.append((type(error).__name__,str(error)[:240]))
                finally:task_left.set()
            def invoke():
                try:
                    try:answer.append(invoke_actual_processor(runtime,config,bundle,
                        prior_result=result,reviewed_outcomes=reviewed))
                    except BaseException as error:answer.append(error)
                finally:outer_done.set()
            threading.setprofile(worker_observer)
            actor=threading.Thread(target=invoke,name='original-panel-early-Future')
            actor.start()
            future=None;prior_future_state=None
            try:
                assert _wait_for_original_boundary(held,120,actor_results=answer,observer_errors=observer_errors),'original task FINALLY/return window did not occur'
                future,actual_return,token=observations[0]
                # This is the real submitted Future and the REAL original task
                # return value, not a fake Future or manufactured model DTO.
                with future._condition:
                    prior_future_state=(future._state,future._result,future._exception)
                future.set_result(actual_return)
                assert outer_done.wait(120),'early terminal protocol did not fail closed'
                assert not task_left.is_set(),'the actual original task must still be held'
                assert len(answer)==1 and isinstance(answer[0],(KnowledgeCallRefused,ValueError))
                assert result.outcomes==[prior] and result.reviewed==result.clean==1 and result.errors==0
                assert g._same_material(prior,original_material)
                assert len(journal.require_complete_entries(config.out_dir))==1
                live=panel._SUBMISSION_PINS[id(token)]
                assert live[2][5] is True and live[2][4] is None
                # A second original attempt cannot remove the prior while the
                # real task remains live, even though Future.done() is true.
                with pytest.raises(KnowledgeCallRefused,match='previous_tasks_not_quiescent'):
                    invoke_actual_processor(runtime,config,bundle,prior_result=result,reviewed_outcomes=reviewed)
                assert result.outcomes==[prior] and result.reviewed==result.clean==1
                assert_caps_and_known(bundle,4)
            finally:
                # Restore ONLY the deliberately faulted stdlib Future protocol
                # so the actual WorkItem can perform its original terminal
                # publication. No native, ledger, source or private poison
                # state is reset; the rejected panel can never be adopted.
                if future is not None and prior_future_state is not None:
                    with future._condition:
                        future._state,future._result,future._exception=prior_future_state
                release.set();actor.join(60)
                threading.setprofile(previous_thread_profile)
            assert task_left.wait(60) and outer_done.is_set() and not actor.is_alive()
            assert not observer_errors,observer_errors
            assert len(answer)==1 and isinstance(answer[0],(KnowledgeCallRefused,ValueError))
            assert result.outcomes==[prior] and reviewed['unit.py:caller'] is prior
            assert g._same_material(prior,original_material)
            assert len(journal.require_complete_entries(config.out_dir))==1
            assert_caps_and_known(bundle,4)
        runtime.close('early actual Future rejected after genuine terminal cleanup')


def _tracebacks(tb):
    while tb is not None:
        yield tb
        tb=tb.tb_next


@pytest.mark.slow
@pytest.mark.fresh_process
def test_two_real_quiescence_readers_observe_one_original_terminal_notification(
        sdk_clients,tmp_path):
    import linecache
    from types import CodeType
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        callback_code,=tuple(code for code in panel.start_original_panel_task.__code__.co_consts
            if type(code) is CodeType and code.co_name=='original_future_finished')
        query_code=panel.original_panel_task_quiescent.__code__
        callback_held=threading.Event();release_callback=threading.Event()
        readers_ready=threading.Barrier(3)
        observed=[];observer_errors=[];answers=[];reader_answers=[None,None]
        reader_done=[threading.Event(),threading.Event()]
        previous_profile=threading.getprofile();previous_trace=threading.gettrace()
        def profile(frame,event,value):
            if previous_profile is not None:previous_profile(frame,event,value)
            if event!='call' or frame.f_code is not callback_code or observed:return
            try:
                fixed=frame.f_locals['original_fixed']
                if fixed[6].slot!=1:return
                key=frame.f_locals['key']
                actual=panel._SUBMISSION_PINS[id(key)]
                assert actual[2][3] is True and actual[2][4] is None
                observed.append((key,fixed[15][3]))
                callback_held.set()
                if not release_callback.wait(240):observer_errors.append('original terminal callback not released')
            except BaseException as error:
                observer_errors.append((type(error).__name__,str(error)[:240]))
        def trace(frame,event,value):
            if frame.f_code is not query_code:
                return previous_trace(frame,event,value) if previous_trace is not None else None
            if (event=='line' and threading.current_thread().name.startswith('original-quiescence-reader-')
                    and linecache.getline(frame.f_code.co_filename,frame.f_lineno).strip().startswith('woke=acquire(')):
                try:
                    assert frame.f_locals['state'][4] is None
                    readers_ready.wait(60)
                except BaseException as error:
                    observer_errors.append((type(error).__name__,str(error)[:240]))
            return trace
        def invoke():
            try:answers.append(invoke_actual_processor(runtime,config,bundle,reviewed_outcomes={}))
            except BaseException as error:answers.append(error)
        def read(index,key):
            try:reader_answers[index]=panel.original_panel_task_quiescent(key)
            except BaseException as error:reader_answers[index]=error
            finally:reader_done[index].set()
        readers=[];actor=None;signal=None
        threading.setprofile(profile);threading.settrace(trace)
        with g._original_ordinary_g_candidate(config,runtime):
            try:
                actor=threading.Thread(target=invoke,name='original-panel-terminal-race')
                actor.start()
                assert callback_held.wait(120),'real WorkItem terminal publication was not held'
                key,signal=observed[0]
                for index in range(2):
                    reader=threading.Thread(target=read,args=(index,key),
                        name=f'original-quiescence-reader-{index}')
                    readers.append(reader);reader.start()
                # Both probes captured the actual pre-witness row. They may
                # race with the original parent probe, so notification must
                # be nonconsuming and every reader must reread the witness.
                readers_ready.wait(60)
                release_callback.set()
                completed=[event.wait(30) for event in reader_done]
                assert completed==[True,True],completed
                assert reader_answers==[True,True],reader_answers
            finally:
                release_callback.set()
                # Bounded old-code failure cleanup only: wake stuck probes on
                # the REAL notification lock after recording their failures.
                # It has no native/ACK authority; exact witness reads remain.
                for _ in range(8):
                    if signal is not None and signal.locked():
                        try:signal.release()
                        except RuntimeError:pass
                    for reader in readers:reader.join(.1)
                    if all(not reader.is_alive() for reader in readers):break
                for reader in readers:reader.join(5)
                if actor is not None:actor.join(60)
                threading.setprofile(previous_profile);threading.settrace(previous_trace)
            assert not observer_errors,observer_errors
            assert all(not reader.is_alive() for reader in readers)
            assert actor is not None and not actor.is_alive()
            assert len(answers)==1 and type(answers[0]) is tuple,answers
            outcome,result,gap,receipts=answers[0]
            assert len(receipts)==2 and result.outcomes==[outcome]
            assert result.reviewed==result.clean==1 and result.errors==0
            assert g.require_original_completion_or_publication(outcome) is not None
            assert_caps_and_known(bundle,2)
        runtime.close('actual concurrent physical witness probes complete')


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_waiter_publishes_proof_before_delayed_callback_tombstone(
        sdk_clients,tmp_path):
    import linecache
    from types import CodeType
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        callback_code,=tuple(code for code in panel.start_original_panel_task.__code__.co_consts
            if type(code) is CodeType and code.co_name=='original_future_finished')
        query_code=panel.original_panel_task_quiescent.__code__
        callback_headers=sorted({line for _,_,line in callback_code.co_lines()
            if line is not None and linecache.getline(callback_code.co_filename,line).strip()=='with cleanup_lock:'})
        assert len(callback_headers)==2
        second_header=callback_headers[1]
        entry=threading.Event();allow_witness=threading.Event();waiting=threading.Event()
        after_signal=threading.Event();allow_tombstone=threading.Event();finished=threading.Event()
        selected=[];errors=[];answers=[]
        previous_profile=threading.getprofile();previous_trace=threading.gettrace()
        def profile(frame,event,value):
            if previous_profile is not None:previous_profile(frame,event,value)
            if event!='call' or frame.f_code is not callback_code or selected:return
            try:
                fixed=frame.f_locals['original_fixed']
                if fixed[6].slot!=1:return
                selected.append(frame.f_locals['key']);entry.set()
                if not allow_witness.wait(240):errors.append('witness entry was not released')
            except BaseException as error:errors.append((type(error).__name__,str(error)[:240]))
        def trace(frame,event,value):
            if frame.f_code is not callback_code and frame.f_code is not query_code:
                return previous_trace(frame,event,value) if previous_trace is not None else None
            if event!='line':return trace
            try:
                line=linecache.getline(frame.f_code.co_filename,frame.f_lineno).strip()
                if (frame.f_code is query_code and line.startswith('woke=acquire(')
                        and threading.current_thread().name=='original-panel-proof-publication'):
                    assert frame.f_locals['state'][4] is None
                    waiting.set()
                if (frame.f_code is callback_code and frame.f_lineno==second_header
                        and not after_signal.is_set() and frame.f_locals.get('attested') is not None
                        and selected and frame.f_locals['key'] is selected[0]):
                    # The genuine witness and signal are already published;
                    # callback's optional physical tombstone phase is held.
                    after_signal.set()
                    if not allow_tombstone.wait(240):errors.append('callback tombstone was not released')
            except BaseException as error:errors.append((type(error).__name__,str(error)[:240]))
            return trace
        def invoke():
            try:
                try:answers.append(invoke_actual_processor(runtime,config,bundle,reviewed_outcomes={}))
                except BaseException as error:answers.append(error)
            finally:finished.set()
        threading.setprofile(profile);threading.settrace(trace)
        actor=threading.Thread(target=invoke,name='original-panel-proof-publication')
        with g._original_ordinary_g_candidate(config,runtime):
            actor.start()
            try:
                assert entry.wait(120),'actual terminal callback entry was not reached'
                assert waiting.wait(120),'original consumer did not reach bounded witness wait'
                allow_witness.set()
                assert after_signal.wait(60),'actual callback post-signal boundary was not held'
                assert finished.wait(120),'original decision depended on callback tombstone scheduling'
                assert len(answers)==1 and type(answers[0]) is tuple,answers
                outcome,result,gap,receipts=answers[0]
                assert len(receipts)==2 and result.outcomes==[outcome]
                assert result.reviewed==result.clean==1 and result.errors==0
                assert g.require_original_completion_or_publication(outcome) is not None
                assert_caps_and_known(bundle,2)
            finally:
                allow_witness.set();allow_tombstone.set();actor.join(60)
                threading.setprofile(previous_profile);threading.settrace(previous_trace)
            assert not actor.is_alive() and not errors,errors
        runtime.close('actual atomic physical proof publication complete')


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_destroyed_workitem_releases_poisoned_physical_rows_without_admission(
        sdk_clients,tmp_path,caplog):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,_=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            original_material=g._material(prior)
            bundle.state['handler']=original_wire
            held=threading.Event();release=threading.Event();task_left=threading.Event();outer_done=threading.Event()
            observations=[];observer_errors=[];answer=[]
            task_codes=panel._codes()[2]
            previous_thread_profile=threading.getprofile()
            def worker_observer(frame,event,value):
                if previous_thread_profile is not None:previous_thread_profile(frame,event,value)
                if (event!='return' or frame.f_code not in task_codes
                        or len(bundle.state['requests'])<3 or observations):return
                handle=frame.f_locals['model']
                if handle.slot!=1:return
                try:
                    actual=_actual_original_workitem_frame(frame).f_locals['self']
                    future=actual.future
                    token=frame.f_locals['started_record'][0]
                    row=panel._SUBMISSION_PINS[id(token)]
                    assert row[2][3] is True and row[2][4] is None
                    assert row[2][0] is future and not future.done()
                    observations.append((future,value,token))
                    held.set()
                    if not release.wait(240):observer_errors.append('original task return was not released')
                except BaseException as error:
                    observer_errors.append((type(error).__name__,str(error)[:240]))
                finally:task_left.set()
            def invoke():
                try:
                    try:answer.append(invoke_actual_processor(runtime,config,bundle,
                        prior_result=result,reviewed_outcomes=reviewed))
                    except BaseException as error:answer.append(error)
                finally:outer_done.set()
            threading.setprofile(worker_observer)
            actor=threading.Thread(target=invoke,name='original-panel-early-Future')
            actor.start()
            future=None
            try:
                assert _wait_for_original_boundary(held,120,actor_results=answer,observer_errors=observer_errors),'original task FINALLY/return window did not occur'
                future,actual_return,token=observations[0]
                work_reference=panel._SUBMISSION_PINS[id(token)][2][2][0]
                # This is the real submitted Future and the REAL original task
                # return value, not a fake Future or manufactured model DTO.
                future.set_result(actual_return)
                assert outer_done.wait(120),'early terminal protocol did not fail closed'
                assert not task_left.is_set(),'the actual original task must still be held'
                assert len(answer)==1 and isinstance(answer[0],(KnowledgeCallRefused,ValueError))
                assert result.outcomes==[prior] and result.reviewed==result.clean==1 and result.errors==0
                assert g._same_material(prior,original_material)
                assert len(journal.require_complete_entries(config.out_dir))==1
                live=panel._SUBMISSION_PINS[id(token)]
                assert live[2][5] is True and live[2][4] is None
                # A second original attempt cannot remove the prior while the
                # real task remains live, even though Future.done() is true.
                with pytest.raises(KnowledgeCallRefused,match='previous_tasks_not_quiescent'):
                    invoke_actual_processor(runtime,config,bundle,prior_result=result,reviewed_outcomes=reviewed)
                assert result.outcomes==[prior] and result.reviewed==result.clean==1
                assert_caps_and_known(bundle,4)
            finally:
                # Keep the early Future completion fault in place. Actual
                # original WorkItem.set_result will reject it; only genuine
                # WorkItem destruction can retire these physical references.
                release.set();actor.join(60)
                threading.setprofile(previous_thread_profile)
            assert task_left.wait(60) and outer_done.is_set() and not actor.is_alive()
            assert not observer_errors,observer_errors
            import gc
            from concurrent.futures import InvalidStateError
            deadline=monotonic()+30
            worker_errors=[]
            while monotonic()<deadline:
                worker_errors=[(record.name,record.exc_info[0],id(record.exc_info[1]))
                    for record in caplog.records if record.name=='concurrent.futures'
                    and record.levelno>=40 and record.exc_info is not None]
                if worker_errors:break
                threading.Event().wait(.01)
            assert len(worker_errors)==1,worker_errors
            assert worker_errors[0][0]=='concurrent.futures'
            assert worker_errors[0][1] is InvalidStateError
            assert type(worker_errors[0][2]) is int
            from concurrent.futures.thread import _WorkItem
            expected_records=[record for record in caplog.records
                if record.name=='concurrent.futures' and record.levelno>=40]
            assert len(expected_records)==1
            expected_record=expected_records[0]
            assert expected_record.exc_info is not None and expected_record.exc_info[0] is InvalidStateError
            assert id(expected_record.exc_info[1])==worker_errors[0][2]
            def original_worker_traceback(traceback):
                return any(item.tb_frame.f_code is _WorkItem.run.__code__
                    and item.tb_frame.f_locals.get('self') is work_reference()
                    for item in _traceback_frames(traceback))
            assert original_worker_traceback(expected_record.exc_info[2])
            formatted_error=expected_record.exc_text
            assert type(formatted_error) is str and 'InvalidStateError' in formatted_error
            # Pytest caplog and report handlers retain this SAME LogRecord.
            # Preserve the original rendered error and exact primitive evidence;
            # detach only its TEST-held traceback, never the Future/error/store.
            expected_record.exc_info=None
            assert expected_record.exc_text==formatted_error
            deadline=monotonic()+30
            while work_reference() is not None and monotonic()<deadline:
                gc.collect();threading.Event().wait(.01)
            assert work_reference() is None,'actual original WorkItem is still alive'
            assert token in [row[0] for row in panel._SUBMISSION_PINS.values()]
            runtime.close('actual poisoned WorkItem weak destruction drain')
            assert id(token) not in panel._SUBMISSIONS and id(token) not in panel._SUBMISSION_PINS
            assert all(row[1][0] is not runtime for row in panel._DISPATCH_LIFETIME_PINS.values())
            assert not any(key[0]==id(runtime) for key in panel._LIFETIME_BY_OCCURRENCE)
            # Real close revokes live authority; signed historical rows remain.
            assert len(journal.require_complete_entries(config.out_dir))==1
            assert len(answer)==1 and isinstance(answer[0],(KnowledgeCallRefused,ValueError))
            assert result.outcomes==[prior] and reviewed['unit.py:caller'] is prior
            assert g._same_material(prior,original_material)
            assert len(journal.require_complete_entries(config.out_dir))==1
            assert_caps_and_known(bundle,4)
        runtime.close('repeat real close after physical-only weak drain')


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_copied_context_losing_original_unit_is_refused_before_enqueue(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,_=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            material=g._material(prior);bundle.state['handler']=original_wire
            observed=[];errors=[];previous=sys.getprofile()
            original_code=panel.capture_original_panel_submission.__code__
            unit_variable=panel._fields(runtime)['_unit_invocation']
            def observe(frame,event,value):
                if previous is not None:previous(frame,event,value)
                if event!='call' or frame.f_code is not original_code or observed:return
                try:
                    actual_copy=frame.f_locals['copied_context']
                    original_unit=actual_copy.get(unit_variable)
                    assert original_unit is not None
                    # Corrupt only the real copied Context before its original
                    # pre-enqueue validation. The caller's Context stays live.
                    actual_copy.run(unit_variable.set,None)
                    assert actual_copy.get(unit_variable) is None
                    assert unit_variable.get() is original_unit
                    observed.append(actual_copy)
                except BaseException as error:errors.append((type(error).__name__,str(error)[:240]))
            sys.setprofile(observe)
            try:
                with pytest.raises((KnowledgeCallRefused,ValueError)):
                    invoke_actual_processor(runtime,config,bundle,prior_result=result,reviewed_outcomes=reviewed)
            finally:sys.setprofile(previous)
            assert len(observed)==1 and not errors,errors
            assert result.outcomes==[prior] and reviewed['unit.py:caller'] is prior
            assert result.reviewed==result.clean==1 and result.errors==0
            assert g._same_material(prior,material)
            assert len(journal.require_complete_entries(config.out_dir))==1
            assert_caps_and_known(bundle,2)
        runtime.close('actual invalid copied Context cleanup')
        for mapping in (panel._SUBMISSIONS,panel._SUBMISSION_PINS):
            assert not any(row[1][1] is runtime for row in mapping.values())
        for mapping in (panel._DISPATCH_LIFETIMES,panel._DISPATCH_LIFETIME_PINS):
            assert not any(row[1][0] is runtime for row in mapping.values())

@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_task_protected_return_preserves_primary_and_settled_invoices(
        sdk_clients,tmp_path):
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,_=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            material=g._material(prior);bundle.state['handler']=original_wire
            marker=KeyboardInterrupt('original task physical-return protected stop')
            observed=[];returned=[];other_returned=threading.Event()
            previous=threading.getprofile();codes=panel._codes()[2]
            def observe(frame,event,value):
                if previous is not None:previous(frame,event,value)
                if event!='return' or frame.f_code not in codes:return
                token=frame.f_locals['started_record'][0]
                row=panel._SUBMISSION_PINS[id(token)]
                assert row[2][3] is True
                returned.append(token)
                if frame.f_locals['model'].slot==0:
                    other_returned.set();return
                if observed:return
                observed.append(token)
                assert other_returned.wait(120),'other actual post-SDK task did not return'
                raise marker
            threading.setprofile(observe)
            try:
                with pytest.raises(KeyboardInterrupt) as caught:
                    invoke_actual_processor(runtime,config,bundle,prior_result=result,reviewed_outcomes=reviewed)
                assert caught.value is marker
                assert any(frame.tb_frame.f_code is observe.__code__ for frame in _traceback_frames(marker.__traceback__))
            finally:threading.setprofile(previous)
            assert len(observed)==1
            assert len(returned)==2 and returned[0] is not returned[1]
            def original_terminal(token):
                row=panel._SUBMISSION_PINS.get(id(token))
                if row is not None:
                    return row[0] is token and row[2][3] is True and row[2][4] is not None
                closed=panel._QUIESCENT_SUBMISSIONS.get(id(token))
                return (type(closed) is tuple and len(closed)==3 and closed[0] is token
                    and closed[1][1]==id(runtime) and closed[2][0] is True
                    and closed[2][1] is True and closed[2][4] is True)
            deadline=monotonic()+60
            while not all(original_terminal(token) for token in returned) and monotonic()<deadline:
                threading.Event().wait(.01)
            assert all(original_terminal(token) for token in returned)
            assert result.outcomes==[prior] and reviewed['unit.py:caller'] is prior
            assert result.reviewed==result.clean==1 and result.errors==0
            assert g._same_material(prior,material)
            assert len(journal.require_complete_entries(config.out_dir))==1
            assert_caps_and_known(bundle,4)
        runtime.close('actual protected task exit cleanup')
        assert panel._SUBMISSIONS==panel._SUBMISSION_PINS=={}
        assert panel._DISPATCH_LIFETIMES==panel._DISPATCH_LIFETIME_PINS=={}


def _traceback_frames(traceback):
    while traceback is not None:
        yield traceback
        traceback=traceback.tb_next

@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_wait_boundary_timeout_retains_live_task_until_original_terminal(
        sdk_clients,tmp_path):
    from concurrent.futures import as_completed
    with original_native_case(sdk_clients,tmp_path,token_cap=65000,model_name=MODEL,
            include_unrelated=True,before_runtime_configure=lifetime_before_factory) as (runtime,config,ctx,bundle):
        original_wire=bundle.state['handler'];reviewed={}
        with g._original_ordinary_g_candidate(config,runtime):
            prior,result,gap,_=invoke_actual_processor(runtime,config,bundle,reviewed_outcomes=reviewed)
            material=g._material(prior);bundle.state['handler']=original_wire
            held=threading.Event();release=threading.Event();left=threading.Event()
            observed=[];errors=[];timeout_observed=[];other_returned=threading.Event()
            previous_worker=threading.getprofile();previous_main=sys.getprofile()
            codes=panel._codes()[2]
            def worker(frame,event,value):
                if previous_worker is not None:previous_worker(frame,event,value)
                if event!='return' or frame.f_code not in codes:return
                if frame.f_locals['model'].slot==0:
                    other_returned.set();return
                if observed:return
                try:
                    token=frame.f_locals['started_record'][0]
                    row=panel._SUBMISSION_PINS[id(token)]
                    assert row[2][3] is True and row[2][4] is None
                    observed.append(token);held.set()
                    if not release.wait(240):errors.append('original task was not released')
                except BaseException as error:errors.append((type(error).__name__,str(error)[:240]))
                finally:left.set()
            def main(frame,event,value):
                if previous_main is not None:previous_main(frame,event,value)
                if event!='call' or frame.f_code is not as_completed.__code__ or timeout_observed:return
                # A real wait-boundary fault exercises the maintained timeout
                # branch; this does not claim an elapsed 600-second timeout.
                assert held.wait(120)
                assert other_returned.wait(120),'other actual post-SDK task did not return'
                timeout_observed.append(True)
                raise TimeoutError('actual original panel wait-boundary timeout fault')
            threading.setprofile(worker);sys.setprofile(main)
            try:
                with pytest.raises((KnowledgeCallRefused,ValueError)):
                    invoke_actual_processor(runtime,config,bundle,prior_result=result,reviewed_outcomes=reviewed)
                assert timeout_observed==[True] and len(observed)==1 and not left.is_set()
                token=observed[0];row=panel._SUBMISSION_PINS[id(token)]
                assert row[2][3] is True and row[2][4] is None
                assert result.outcomes==[prior] and reviewed['unit.py:caller'] is prior
                assert result.reviewed==result.clean==1 and result.errors==0
                assert g._same_material(prior,material)
                assert len(journal.require_complete_entries(config.out_dir))==1
                runtime.close('actual timeout immediate native revocation')
                assert id(token) in panel._SUBMISSION_PINS
                assert panel._SUBMISSION_PINS[id(token)][2][6] is True
            finally:
                sys.setprofile(previous_main);release.set();threading.setprofile(previous_worker)
            assert left.wait(60) and not errors,errors
            deadline=monotonic()+60
            while id(token) in panel._SUBMISSION_PINS and monotonic()<deadline:
                threading.Event().wait(.01)
            assert id(token) not in panel._SUBMISSION_PINS
            assert result.outcomes==[prior] and g._same_material(prior,material)
            assert len(journal.require_complete_entries(config.out_dir))==1
            assert_caps_and_known(bundle,4)
        runtime.close('repeat actual timeout physical cleanup')
