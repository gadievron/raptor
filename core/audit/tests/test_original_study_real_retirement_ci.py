"""Genuine original SDK work refuses corruption at real post-retirement take."""

import sys
import threading

import pytest

from core.audit import original_study_failure_data as failure_data
from core.audit import ordinary_primary_publication as g
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.tests.test_original_study_panel_continuation_sdk import (
    test_original_study_answer_reaches_reserved_native_panel_and_report as _exercise,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

pytestmark = pytest.mark.fresh_process

@pytest.mark.slow
@pytest.mark.parametrize("fault", ["prior-material", "take-interrupt"])
def test_actual_unit_post_take_corruption_preserves_prior_and_cleanup(tmp_path, monkeypatch, sdk_clients, fault):
    previous, previous_threads = sys.gettrace(), threading.gettrace()
    assert previous is None and previous_threads is None
    stop = KeyboardInterrupt("owned original retirement cancellation")
    seen = {}
    access_code = failure_data._ACCESS.__code__

    def observe(frame, event, token):
        if frame.f_code is not access_code:
            return None
        if event == "return" and frame.f_locals.get("action") == "deferred-take" and token is not None:
            assert not seen, "the actual pending work must be consumed once"
            assert type(token) is tuple and len(token) == 7
            issuance = token[0]
            prior, result = issuance[3](), issuance[1]()
            runtime, unit = token[4][:2]
            assert unit.retired.is_set() and unit.lease.closed.is_set()
            assert result.outcomes == [prior]
            assert failure_data.original_study_failure_snapshot(result, issuance[2](), prior) is None
            seen.update(prior=prior, result=result, runtime=runtime, unit=unit)
            if fault == "take-interrupt":
                raise stop
            # Mutate the actual selected original object, never fabricate a
            # table row, receipt, unit, verdict, source answer or SDK result.
            prior.body += " changed after real deferred take"
        return observe

    sys.settrace(observe)
    threading.settrace(observe)
    expected = KeyboardInterrupt if fault == "take-interrupt" else SourceFoundationUnavailable
    try:
        with pytest.raises(expected) as caught:
            _exercise(tmp_path, monkeypatch, sdk_clients, 2, None,
                      failure_variant="task-budget-context")
    finally:
        threading.settrace(previous_threads)
        sys.settrace(previous)
    assert seen
    traceback = BaseException.__traceback__.__get__(caught.value)
    original = None
    while traceback is not None:
        if traceback.tb_frame.f_code is _exercise.__code__:
            original = traceback.tb_frame.f_locals
            break
        traceback = traceback.tb_next
    assert original is not None
    counts = original["calls"]
    assert {name: dict.get(counts, name, 0) for name in ("initial", "study", "continuation")} == {
        "initial": 2, "study": 1, "continuation": 2,
    }
    assert len(original["bundle"].state["requests"]) == 5
    assert len(original["native_returns"]) == 4
    store = original["bundle"].client._attempt_reservation_store
    assert len(store.reported()) == 5 and not store.pending()
    if fault == "take-interrupt":
        assert caught.value is stop
    else:
        assert type(caught.value) is failure_data._RequiredStudySourceFailure
    assert seen["result"].outcomes == [seen["prior"]]
    assert seen["result"].errors == 0
    assert seen["runtime"]._closed is True
    assert all(not table for table in failure_data._CUSTODY[1:])
    assert failure_data.original_study_failure_snapshot(seen["result"], None, seen["prior"]) is None
    with pytest.raises(SourceFoundationUnavailable):
        g.require_original_completion_or_publication(seen["prior"])


class _ForeignValueFault(ValueError):
    pass


@pytest.mark.slow
@pytest.mark.parametrize("error_type", [ValueError, _ForeignValueFault])
def test_foreign_post_take_value_error_keeps_ordinary_policy(tmp_path, monkeypatch, sdk_clients, error_type):
    from core.audit import executor

    previous, previous_threads = sys.gettrace(), threading.gettrace()
    assert previous is None and previous_threads is None
    error, seen = error_type("owned foreign callback error"), {}
    access_code = failure_data._ACCESS.__code__
    original_record = executor._record_task_failure

    def record(task, caught, *args, **kwargs):
        seen["ordinary_error"] = caught
        return original_record(task, caught, *args, **kwargs)

    monkeypatch.setattr(executor, "_record_task_failure", record)

    def observe(frame, event, token):
        if frame.f_code is not access_code:
            return None
        if event == "return" and frame.f_locals.get("action") == "deferred-take" and token is not None:
            assert "token" not in seen
            issuance = token[0]
            seen.update(token=token, result=issuance[1](), prior=issuance[3](), runtime=token[4][0])
            raise error  # Foreign diagnostic error, not an original issuer guard.
        return observe

    sys.settrace(observe)
    threading.settrace(observe)
    try:
        # The unchanged positive helper rejects the deliberately injected
        # ordinary task-error result. Assert that result below, rather than
        # weakening its original prior-preservation assertions.
        with pytest.raises(AssertionError) as helper_failure:
            _exercise(tmp_path, monkeypatch, sdk_clients, 2, None,
                      failure_variant="task-budget-context")
    finally:
        threading.settrace(previous_threads)
        sys.settrace(previous)
    assert seen.get("ordinary_error") is error
    assert seen["result"].errors == 1
    assert len(seen["result"].outcomes) == 2
    assert seen["result"].outcomes[0] is seen["prior"]
    assert seen["result"].outcomes[1].status == "error"
    assert seen["runtime"]._closed is True
    assert all(not table for table in failure_data._CUSTODY[1:])
    traceback = BaseException.__traceback__.__get__(helper_failure.value)
    original = None
    while traceback is not None:
        if traceback.tb_frame.f_code is _exercise.__code__:
            original = traceback.tb_frame.f_locals
            break
        traceback = traceback.tb_next
    assert original is not None
    assert len(original["bundle"].state["requests"]) == 5
    assert len(original["native_returns"]) == 4
    store = original["bundle"].client._attempt_reservation_store
    assert len(store.reported()) == 5 and not store.pending()
