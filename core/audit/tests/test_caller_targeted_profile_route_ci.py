"""SOURCE ONLY: genuine original helper route contrasts; no oracle replacements."""
import sys
import threading

import pytest

from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.audit.tests import _targeted_frame_observer as targeted
from core.audit.tests.test_original_caller_panel_continuation_sdk import (
    test_actual_original_caller_panel_keeps_reservation_and_both_histories as original_case,
)


@pytest.mark.slow
@pytest.mark.parametrize('route', [
    'monitoring', 'prior-main', 'prior-thread', 'unavailable',
    'generator-fallback', 'close-extra-capsule', 'close-rebased-capsule',
    'choice-dual', 'export-dual',
])
def test_actual_caller_targeted_profile_route(tmp_path, monkeypatch, sdk_clients, route):
    prior_main=sys.getprofile();prior_thread=threading.getprofile()
    assert prior_main is None and prior_thread is None
    starts=[]
    actual_class=targeted.TargetedFrameObserver

    def generator():
        yield None

    class Observed(actual_class):
        def start(self):
            starts.append(self)
            if route=='unavailable':
                raise targeted.AllThreadMonitoringUnavailable('owned unsupported contrast')
            if route=='generator-fallback':
                # Real helper rejects a generator target in all-thread monitoring;
                # fallback must reinstall the ORIGINAL full observer, not its profile shim.
                code=generator.__code__
                self.targets[id(code)]=(code,frozenset({'call','return'}))
            result=super().start()
            assert self.mode=='monitoring'
            assert self.all_threads is True
            return result

    monkeypatch.setattr(targeted,'TargetedFrameObserver',Observed)
    def previous(frame,event,value):
        return None
    if route=='prior-main':sys.setprofile(previous)
    if route=='prior-thread':threading.setprofile(previous)
    fault=route if route in ('close-extra-capsule','close-rebased-capsule') else 'counter-handoff-reservation'
    tamper=route if route in ('choice-dual','export-dual') else None
    if tamper is not None:fault='caller-after-ACK'
    try:
        original_case(tmp_path,monkeypatch,sdk_clients,fault,binding_tamper=tamper)
        assert sys.getprofile() is (previous if route=='prior-main' else None)
        assert threading.getprofile() is (previous if route=='prior-thread' else None)
        legacy=route in ('prior-main','prior-thread','close-extra-capsule','close-rebased-capsule')
        assert len(starts)==(0 if legacy else 1)
        if starts and route not in ('unavailable','generator-fallback'):
            assert starts[0].mode is None
            assert starts[0].tool_id is None
            if tamper is not None:
                from core.audit import original_panel_handoff as panel
                for function in (panel.capture_original_panel_report,panel.write_original_panel_report):
                    row=starts[0].targets[id(function.__code__)]
                    assert row[0] is function.__code__
                    assert row[1]==frozenset({'call','return'})
    finally:
        try:sys.setprofile(prior_main)
        finally:threading.setprofile(prior_thread)


@pytest.mark.slow
@pytest.mark.parametrize('point', ['startup-after-install', 'close', 'close-with-primary'])
def test_actual_caller_observer_cleanup_fault(tmp_path, monkeypatch, sdk_clients, point):
    from core.audit.tests import test_original_caller_panel_continuation_sdk as original
    prior_main=sys.getprofile();prior_thread=threading.getprofile()
    assert prior_main is None and prior_thread is None
    class RawStop(BaseException):
        pass
    selected=RawStop('selected body primary')
    cleanup=RawStop('owned observer cleanup fault')
    actual_class=targeted.TargetedFrameObserver
    instances=[]
    class Faulted(actual_class):
        def start(self):
            instances.append(self)
            result=super().start()
            if point=='startup-after-install':
                # A partially successful adapter must be recoverable even when
                # assignment to targeted_observer has not yet occurred.
                raise cleanup
            return result
        def close(self):
            super().close()
            if point!='startup-after-install':raise cleanup
    monkeypatch.setattr(targeted,'TargetedFrameObserver',Faulted)
    if point=='close-with-primary':
        def stop(*args,**kwargs):raise selected
        monkeypatch.setattr(original.orch,'run_orchestrator',stop)
    try:
        with pytest.raises(RawStop) as caught:
            original_case(tmp_path,monkeypatch,sdk_clients,'counter-handoff-reservation')
        assert caught.value is (selected if point=='close-with-primary' else cleanup)
        assert sys.getprofile() is prior_main
        assert threading.getprofile() is prior_thread
        assert len(instances)==1 and instances[0].mode is None
        assert instances[0].tool_id is None
        tb=caught.value.__traceback__
        frames=[]
        while tb is not None:
            if tb.tb_frame.f_code is original_case.__code__:frames.append(tb.tb_frame)
            tb=tb.tb_next
        if point=='close':
            assert frames and all(frame is frames[0] for frame in frames)
        else:
            assert len(frames)==1
        locals_=frames[0].f_locals
        assert locals_['sibling_release'].is_set()
        assert locals_['foreign_release'].is_set()
        worker=locals_['foreign_thread']
        assert worker is None or not worker.is_alive()
    finally:
        try:sys.setprofile(prior_main)
        finally:threading.setprofile(prior_thread)
