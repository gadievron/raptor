"""Genuine original policy drift and foreign-exception transport controls."""
import ast
import inspect
import sys
import threading
import pytest
from core.audit import executor
from core.audit import ordinary_primary_publication as g
from core.audit import original_caller_panel_continuation as producer
from core.audit import original_panel_handoff as panel
from core.audit import original_study_failure_data as failure_data
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.audit.tests.test_original_study_panel_continuation_sdk import (
    test_original_study_answer_reaches_reserved_native_panel_and_report as _exercise,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

class _ForeignSource(SourceFoundationUnavailable):
    pass

def _state(error):
    tb=BaseException.__traceback__.__get__(error)
    while tb is not None:
        if tb.tb_frame.f_code is _exercise.__code__:return tb.tb_frame.f_locals
        tb=tb.tb_next
    raise AssertionError('original helper traceback unavailable')

def _closed(state):
    runtime=state['observed']['runtime']
    assert runtime._closed and not runtime._active and not runtime._active_units
    assert len(state['bundle'].state['requests'])==5
    store=state['bundle'].client._attempt_reservation_store
    assert len(store.reported())==5 and not store.pending()
    assert len(state['native_returns'])==4
    assert all(receipt.unit_lease.closed.is_set() for receipt in state['receipts'])
    assert not panel._SESSIONS and not panel._SESSION_PINS and not panel._MEMBERS and not panel._MEMBER_PINS
    assert not producer._ISSUED and not producer._HANDOFF_PINS and not producer._SCHEDULED

@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('fault',['config-unit','joint-unit','bool-unit'])
def test_actual_final_policy_drift_denies_without_joint_rebaseline(tmp_path,monkeypatch,sdk_clients,fault):
    assert sys.getprofile() is None and threading.getprofile() is None
    seen={}
    def observe(frame,event,value):
        if event!='return':return
        parent=frame.f_back
        if parent is None or parent.f_code is not producer.publish_original_caller_panel.__code__ or 'ack_entry' not in parent.f_locals:return
        assert not seen
        config=parent.f_locals['config'];runtime=parent.f_locals['runtime'];data=parent.f_locals['data']
        assert data['config'] is config and data['runtime'] is runtime
        old=config.unit_model_call_limit
        assert type(old) is int and runtime._policy['max_model_calls']==old
        seen.update(config=config,runtime=runtime,old=old,prior=parent.f_locals['prior'],policy=runtime._policy)
        config.unit_model_call_limit=True if fault=='bool-unit' else old+1
        if fault=='joint-unit':runtime._policy['max_model_calls']=old+1
    observer=TargetedFrameObserver(observe,((producer._original_counter_functions.__code__,('return',)),),all_threads=True).start()
    try:
        with pytest.raises(SourceFoundationUnavailable) as caught:
            _exercise(tmp_path,monkeypatch,sdk_clients,2,None)
    finally:observer.close()
    assert seen
    assert type(caught.value) is failure_data._RequiredStudySourceFailure
    assert type(caught.value.__cause__) is SourceFoundationUnavailable
    assert BaseException.args.__get__(caught.value,type(caught.value))==('original_ordinary_G_completion_or_publication_unavailable',)
    assert seen['runtime']._policy is seen['policy']
    state=_state(caught.value)
    assert state['observed']['prior'] is seen['prior']
    result=state['observed']['result']
    assert result.outcomes==[seen['prior']] and result.errors==0
    _closed(state)

@pytest.mark.slow
@pytest.mark.parametrize('fault',['foreign-exact','foreign-subclass','copied-old-trace'])
def test_actual_policy_gate_does_not_promote_foreign_source_exception(tmp_path,monkeypatch,sdk_clients,fault):
    previous,threads=sys.gettrace(),threading.gettrace()
    assert previous is None and threads is None
    assert sys.getprofile() is None and threading.getprofile() is None
    if fault=='copied-old-trace':
        with pytest.raises(SourceFoundationUnavailable) as original:
            g.require_original_completion_or_publication(None)
        foreign=original.value;old_trace=BaseException.__traceback__.__get__(foreign)
    else:
        foreign=(_ForeignSource if fault=='foreign-subclass' else SourceFoundationUnavailable)('owned foreign callback source error')
        old_trace=None
    seen={}
    def observe(frame,event,value):
        if frame.f_code is executor._record_task_failure.__code__:
            if frame.f_locals['exc'] is foreign:
                stats=frame.f_locals['stats']
                assert type(stats) is executor.ExecutorStats
                if event=='call':
                    seen['recorded']=foreign
                    seen['counts_before']=(stats.failed,stats.completed)
                elif event=='return':
                    before=seen['counts_before']
                    seen['record_completed']=(stats.failed==before[0]+1 and stats.completed==before[1]+1)
            return
        if event!='return':return
        parent=frame.f_back
        if parent is None or parent.f_code is not producer.publish_original_caller_panel.__code__ or 'ack_entry' not in parent.f_locals:return
        assert not seen.get('mutated')
        config=parent.f_locals['config']
        config.unit_model_call_limit+=1
        seen.update(mutated=True,prior=parent.f_locals['prior'])
    def trace(frame,event,arg):
        if frame.f_code is not g.require_original_completion_or_publication.__code__:return None
        if (event=='line' and frame.f_lineno==frame.f_code.co_firstlineno+15
                and frame.f_back is not None and frame.f_back.f_code is producer._MainProcessing.__exit__.__code__):
            assert frame.f_back.f_locals['policy_changed'] is True
            assert frame.f_locals['outcome'] is seen['prior']
            assert type(frame.f_locals['error']) is SourceFoundationUnavailable and frame.f_locals['error'] is not foreign
            seen['injected']=True
            raise BaseException.with_traceback(foreign,old_trace)
        return trace
    observer=TargetedFrameObserver(observe,((producer._original_counter_functions.__code__,('return',)),(executor._record_task_failure.__code__,('call','return'))),all_threads=True).start()
    sys.settrace(trace);threading.settrace(trace)
    stopped=None
    try:
        _exercise(tmp_path,monkeypatch,sdk_clients,2,None)
    except BaseException as error:stopped=error
    finally:
        threading.settrace(threads);sys.settrace(previous);observer.close()
    assert seen.get('injected') and seen.get('recorded') is foreign
    assert type(stopped) is ValueError and seen.get('record_completed') is True
    # The unchanged positive helper requires one selected outcome. Original
    # ordinary-error policy preserves the prior and appends the error instead.
    lines,start=inspect.getsourcelines(_exercise)
    syntax=ast.parse(''.join(lines))
    unpack_lines=[start+node.lineno-1 for node in ast.walk(syntax)
        if isinstance(node,ast.Assign) and len(node.targets)==1
        and isinstance(node.targets[0],ast.Tuple) and len(node.targets[0].elts)==1
        and isinstance(node.targets[0].elts[0],ast.Name) and node.targets[0].elts[0].id=='selected'
        and isinstance(node.value,ast.Attribute) and node.value.attr=='outcomes'
        and isinstance(node.value.value,ast.Name) and node.value.value.id=='result']
    assert len(unpack_lines)==2
    terminal=BaseException.__traceback__.__get__(stopped)
    while terminal.tb_next is not None:terminal=terminal.tb_next
    assert terminal.tb_frame.f_code is _exercise.__code__
    assert terminal.tb_lineno==max(unpack_lines)
    state=_state(stopped)
    result=state['result']
    assert result.errors==1 and len(result.outcomes)==2
    assert result.outcomes[0] is seen['prior'] and result.outcomes[1].status=='error'
    _closed(state)
    with pytest.raises(SourceFoundationUnavailable):g.require_original_completion_or_publication(seen['prior'])
