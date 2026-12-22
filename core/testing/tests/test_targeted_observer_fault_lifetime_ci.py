"""Actual frame observation must survive an injected callback exception."""
import sys
import threading
import pytest
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver

@pytest.mark.parametrize('worker', [False, True])
def test_original_callback_exception_keeps_later_actual_frame_observable(worker):
    previous = sys.getprofile()
    previous_thread = threading.getprofile()
    assert previous is None and previous_thread is None
    failure = OSError('owned original callback fault')
    seen = []
    errors = []
    def first():
        return 17
    def second():
        return 23
    def observe(frame, event, value):
        if event != 'return':
            return
        if frame.f_code is first.__code__:
            if value is None:
                return  # Actual PY_UNWIND after the original callback fault.
            assert value == 17
            seen.append(('first', threading.get_ident()))
            raise failure
        assert frame.f_code is second.__code__ and value == 23
        seen.append(('second', threading.get_ident()))
    observer = TargetedFrameObserver(observe, ((first.__code__, ('return',)),
        (second.__code__, ('return',))), all_threads=True).start()
    tool = observer.tool_id
    assert observer.mode == 'monitoring'
    def run():
        try:
            with pytest.raises(OSError) as caught:
                first()
            assert caught.value is failure
            assert second() == 23
        except BaseException as error:
            errors.append(error)
    try:
        if worker:
            thread = threading.Thread(target=run)
            thread.start()
            thread.join(5)
            assert not thread.is_alive()
        else:
            run()
    finally:
        observer.close()
    assert not errors
    assert [row[0] for row in seen] == ['first', 'second']
    assert seen[0][1] == seen[1][1]
    assert sys.getprofile() is previous and threading.getprofile() is previous_thread
    assert sys.monitoring.get_tool(tool) is None
