"""Real reference packet layout and final-publication refusal controls."""
import ast
import inspect
import sys
import threading
import pytest
from core.audit import original_caller_panel_continuation as producer
from core.audit import original_panel_handoff as panel
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.audit.tests.test_original_study_panel_continuation_sdk import (
    test_original_study_answer_reaches_reserved_native_panel_and_report as _exercise,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

_NAMES=('request_id','status','entries','reason','missing_facts','pack_version','selection_origin','selection_kind')

@pytest.mark.slow
def test_actual_reference_packet_seals_class_labels_and_refuses_instance_shadows(tmp_path,monkeypatch,sdk_clients):
    assert sys.getprofile() is None and threading.getprofile() is None
    seen=[]
    def observe(frame,event,value):
        if event!='return' or seen:return
        reservation=frame.f_locals['reservation']
        if id(reservation) not in producer._SCHEDULED:return
        answer,=reservation.packet.references
        layout=producer._PACKET_LAYOUTS[type(answer)]
        assert layout[1]==_NAMES and tuple(answer.__dict__)==_NAMES
        original=producer._packet_pin(answer)
        for name,replacement in (('representation','foreign-reference'),('applicability_domain','target-proof'),('correspondence_ids',('foreign',))):
            previous=type.__getattribute__(type(answer),'__dict__')[name]
            type.__setattr__(type(answer),name,replacement)
            try:
                with pytest.raises(ValueError):producer._packet_pin(answer)
            finally:type.__setattr__(type(answer),name,previous)
            assert producer._packet_pin(answer)==original
            object.__setattr__(answer,name,replacement)
            try:
                with pytest.raises(ValueError,match='^original_caller_panel_reference_instance_shape_changed$'):
                    producer._packet_pin(answer)
            finally:object.__delattr__(answer,name)
            assert producer._packet_pin(answer)==original
            seen.append(name)
    observer=TargetedFrameObserver(observe,((producer.capture_original_caller_reservation.__code__,('return',)),),all_threads=True).start()
    try:_exercise(tmp_path,monkeypatch,sdk_clients,None,None,control_variant='reference-only')
    finally:observer.close()
    assert seen==['representation','applicability_domain','correspondence_ids']

@pytest.mark.slow
def test_actual_final_reference_shadow_refuses_after_last_counter_delegate(tmp_path,monkeypatch,sdk_clients):
    assert sys.getprofile() is None and threading.getprofile() is None
    seen={}
    def observe(frame,event,value):
        if event!='return' or seen:return
        parent=frame.f_back
        if parent is None or parent.f_code is not producer.publish_original_caller_panel.__code__ or 'ack_entry' not in parent.f_locals:return
        answer,=parent.f_locals['reservation'].packet.references
        assert tuple(answer.__dict__)==_NAMES
        seen.update(answer=answer,prior=parent.f_locals['prior'],runtime=parent.f_locals['runtime'])
        object.__setattr__(answer,'representation','foreign-reference')
    observer=TargetedFrameObserver(observe,((producer._original_counter_functions.__code__,('return',)),),all_threads=True).start()
    try:
        with pytest.raises(AssertionError) as caught:
            _exercise(tmp_path,monkeypatch,sdk_clients,None,None,control_variant='reference-only')
    finally:
        observer.close()
        if seen:object.__delattr__(seen['answer'],'representation')
    assert seen
    tb=BaseException.__traceback__.__get__(caught.value)
    while tb is not None and tb.tb_frame.f_code is not _exercise.__code__:tb=tb.tb_next
    assert tb is not None
    # The unchanged positive helper rejects retaining the original predecessor.
    # Bind that one exact assertion; an earlier arbitrary assertion is not a pass.
    last=tb
    while last.tb_next is not None:last=last.tb_next
    assert last.tb_frame.f_code is _exercise.__code__
    helper_source,first_line=inspect.getsourcelines(_exercise)
    helper_tree=ast.parse(''.join(helper_source))
    statements=[node for block in ast.walk(helper_tree) if isinstance(block,ast.If)
        and ast.unparse(block.test)=="control_variant == 'reference-only'"
        for node in block.body if isinstance(node,ast.Assert)
        and ast.unparse(node.test)=="selected is not observed['prior']"]
    assert len(statements)==1 and last.tb_lineno==first_line+statements[0].lineno-1
    state=tb.tb_frame.f_locals
    assert state['observed']['publication']=='committed_review_not_selected'
    result=state['observed']['result']
    assert state['selected'] is seen['prior']
    assert state['observed']['prior'] is seen['prior']
    assert state['runtime'] is seen['runtime']
    assert len(result.outcomes)==1 and result.outcomes[0] is seen['prior'] and result.errors==0
    assert len(state['bundle'].state['requests'])==4 and len(state['native_returns'])==4
    store=state['bundle'].client._attempt_reservation_store
    assert len(store.reported())==4 and not store.pending()
    assert seen['runtime']._closed and not seen['runtime']._active and not seen['runtime']._active_units
    assert not producer._ISSUED and not producer._HANDOFF_PINS and not producer._SCHEDULED
    assert not panel._SESSIONS and not panel._MEMBERS
