"""Actual original receipt/report interruption and cleanup controls."""
import inspect
import sys
import threading
import pytest
from core.audit import orchestrator as orch
from core.audit import original_study_failure_data as failure_data
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.audit.tests.test_original_study_panel_continuation_sdk import (
    test_original_study_answer_reaches_reserved_native_panel_and_report as _exercise,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

@pytest.mark.slow
@pytest.mark.parametrize('fault', ['reader-replacement','copied-row','report-ordinary','report-protected','report-and-cleanup'])
def test_actual_interrupted_receipt_refuses_foreign_reader_and_preserves_primary(tmp_path,monkeypatch,sdk_clients,fault):
    previous,previous_threads=sys.gettrace(),threading.gettrace()
    assert previous is None and previous_threads is None
    assert sys.getprofile() is None and threading.getprofile() is None
    finalizer=failure_data.finalize_original_study_failure_after_unit
    report=orch._finalize_original_study_failure_report
    reader=failure_data.original_study_failure_snapshot
    seen={};foreign=[]
    report_error=(ValueError('owned secondary report error') if fault=='report-ordinary'
        else KeyboardInterrupt('owned secondary report cancellation'))
    cleanup_error=KeyboardInterrupt('owned physical cleanup cancellation')
    lines,start=inspect.getsourcelines(finalizer)
    cleanup_line=next(start+i for i,line in enumerate(lines) if line.strip()=='for key in (unit_key,active_key):')
    def foreign_reader(*args,**kwargs):
        foreign.append(True)
        raise AssertionError('foreign snapshot reader executed')
    def trace(frame,event,arg):
        if frame.f_code is not finalizer.__code__:
            return None
        if event=='line' and 'same_receipt' in frame.f_locals and not seen.get('changed') and fault in ('reader-replacement','copied-row'):
            assert frame.f_locals['retention_primary'] is not None
            assert frame.f_locals['same_receipt'] is True
            seen['changed']=True
            if fault=='reader-replacement':
                failure_data.original_study_failure_snapshot=foreign_reader
            else:
                table=frame.f_locals['original_retained'];prior=frame.f_locals['prior']
                original=table[id(prior)];copied=tuple(list(original))
                assert original is frame.f_locals['receipt'] and copied is not original and copied==original
                seen.update(table=table,key=id(prior),original=original,copied=copied)
                table[id(prior)]=copied  # Deliberate copy of REAL row; no issued receipt is created.
        if event=='line' and frame.f_lineno==cleanup_line and fault=='report-and-cleanup' and not seen.get('cleanup'):
            seen['cleanup']=True
            raise cleanup_error
        return trace
    def restore_reader():
        failure_data.original_study_failure_snapshot=reader
        if fault=='copied-row' and seen.get('changed') and seen['table'].get(seen['key']) is seen['copied']:seen['table'][seen['key']]=seen['original']
    def observe(frame,event,value):
        if frame.f_code is finalizer.__code__:
            # Line events are needed in this frame only. Traced from the start,
            # the whole audit becomes slower than its own deadline allows.
            if event=='call':
                assert sys.gettrace() is None
                frame.f_trace=trace
                sys.settrace(trace)
            else:
                sys.settrace(None)
                restore_reader()
            return
        if event=='call' and fault.startswith('report-'):
            assert frame.f_code is report.__code__
            parent=frame.f_back
            assert parent is not None and parent.f_code is finalizer.__code__
            assert parent.f_locals['retention_primary'] is not None
            assert not seen.get('report')
            seen['report']=True
            raise report_error
    observer=TargetedFrameObserver(observe,((report.__code__,('call',)),(finalizer.__code__,('call','return'))),all_threads=True).start()
    try:
        # The unchanged helper requires a complete exported report. These
        # deliberate report refusals must reach precisely that strict assertion.
        with pytest.raises(KeyError,match='retained_dispositions') as caught:
            _exercise(tmp_path,monkeypatch,sdk_clients,2,'postprocess-cancel',failure_variant='persistence-cancel')
    finally:
        sys.settrace(previous)
        observer.close()
        restore_reader()
    assert not foreign
    tb=BaseException.__traceback__.__get__(caught.value)
    while tb is not None and tb.tb_frame.f_code is not _exercise.__code__:tb=tb.tb_next
    assert tb is not None
    state=tb.tb_frame.f_locals
    assert state['caught'].value is state['protected']
    assert state['observed']['secondary'] is state['secondary']
    assert state['observed']['failure_receipt_issued'] is True
    assert state['runtime']._closed
    assert len(state['bundle'].state['requests'])==5
    store=state['bundle'].client._attempt_reservation_store
    assert len(store.reported())==5 and not store.pending()
    assert len(state['native_returns'])==4
    assert all(not table for table in failure_data._CUSTODY[1:])
    if fault in ('reader-replacement','copied-row'):assert seen['changed']
    else:assert seen['report']
    if fault=='report-and-cleanup':assert seen['cleanup']
