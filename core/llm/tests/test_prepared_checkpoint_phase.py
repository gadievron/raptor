"""SOURCE ONLY: real private prepared-owner state/threads, not a provider run."""
from threading import Event,Thread

import pytest

from core.llm.budget_errors import LLMCallAdmissionRefused
from core.llm.prepared_admission import _PreparedAttempt


def test_optional_phase_releases_owner_lock_and_close_prevents_request_return():
    entered=Event();closed=Event();errors=[];calls=[]
    state=None
    def after(request):
        entered.set()
        def closer():
            try:
                # _admitted takes the lock: this cannot finish if observer IO
                # still owns that lock. _close itself remains nonblocking.
                assert state.admitted
                state._close()
            except BaseException as error:errors.append(error)
            finally:closed.set()
        worker=Thread(target=closer);worker.start()
        try:assert closed.wait(2),"owner lock held across optional observer"
        finally:worker.join(2)
        assert not worker.is_alive() and not errors
        calls.append(request)
    state=_PreparedAttempt(lambda request:None,after)
    request=object();state._admit(request)
    with pytest.raises(LLMCallAdmissionRefused,match="closed during observation"):
        state._after_admit(request)
    assert entered.is_set() and calls==[request] and state.admitted


@pytest.mark.parametrize("terminal",[False,True])
def test_optional_phase_failure_keeps_original_consumed_state_and_cannot_repeat(terminal):
    calls=[]
    error=KeyboardInterrupt("owned terminal") if terminal else OSError("owned descriptive store failure")
    def after(request):calls.append(request);raise error
    state=_PreparedAttempt(lambda request:None,after);request=object();state._admit(request)
    with pytest.raises(type(error)) as observed:state._after_admit(request)
    assert observed.value is error and state.admitted and state._issued and state._failure is error
    with pytest.raises(LLMCallAdmissionRefused):state._after_admit(request)
    with pytest.raises(type(error)) as repeated:state._admit(request)
    assert repeated.value is error and calls==[request]


def test_optional_phase_concurrent_duplicate_cannot_call_observer_twice():
    entered=Event();release=Event();errors=[];calls=[]
    def after(request):calls.append(request);entered.set();assert release.wait(2)
    state=_PreparedAttempt(lambda request:None,after);request=object();state._admit(request)
    def first():
        try:state._after_admit(request)
        except BaseException as error:errors.append(error)
    worker=Thread(target=first);worker.start()
    try:
        assert entered.wait(2)
        with pytest.raises(LLMCallAdmissionRefused):state._after_admit(request)
    finally:
        release.set();worker.join(2)
    assert not worker.is_alive() and not errors and calls==[request]
