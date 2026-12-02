"""Test-only observer coverage; no SDK, production calls or provider access."""
import sys
import threading

import pytest

from core.audit.tests._targeted_frame_observer import AllThreadMonitoringUnavailable
from core.audit.tests.test_original_source_callee_followup import _start_callee_frame_observer


def _normal_probe():
    return 17


def _exception_probe():
    raise ValueError("owned observer control")


@pytest.mark.parametrize("probe", [_normal_probe, _exception_probe])
def test_real_worker_call_and_return_coverage(probe):
    previous, previous_thread = sys.getprofile(), threading.getprofile()
    assert previous is None and previous_thread is None, (
        "positive monitoring control requires an unprofiled owned thread"
    )
    events, errors, raw_codes = [], [], []

    def observe(frame, event, value):
        raw_codes.append(frame.f_code)
        if previous is not None:
            previous(frame, event, value)
        if frame.f_code is probe.__code__ and event in {"call", "return"}:
            events.append((threading.get_ident(), event, value))

    targeted = _start_callee_frame_observer(
        observe, [(probe.__code__, {"call", "return"})], previous, previous_thread,
    )
    try:
        assert targeted is not None
        assert targeted.mode == "monitoring"

        def worker():
            try:
                probe()
            except ValueError as error:
                errors.append(type(error))

        thread = threading.Thread(target=worker)
        thread.start()
        thread.join(timeout=10)
        assert not thread.is_alive()
        assert [(event, value) for _, event, value in events] == [
            ("call", None), ("return", 17 if probe is _normal_probe else None),
        ]
        assert all(identity == thread.ident for identity, _, _ in events)
        assert errors == ([] if probe is _normal_probe else [ValueError])
        if targeted is not None:
            assert raw_codes and all(code is probe.__code__ for code in raw_codes)
    finally:
        if targeted is None:
            sys.setprofile(previous)
            threading.setprofile(previous_thread)
        else:
            targeted.close()
    assert sys.getprofile() is previous
    assert threading.getprofile() is previous_thread


def test_ambient_handlers_keep_original_worker_forwarding_and_restore():
    original, original_thread = sys.getprofile(), threading.getprofile()
    prior_calls, prior_thread_calls, observed = [], [], []

    def previous(frame, event, value):
        if original is not None:
            original(frame, event, value)
        if frame.f_code is _normal_probe.__code__ and event in {"call", "return"}:
            prior_calls.append(event)

    def previous_thread(frame, event, value):
        if original_thread is not None:
            original_thread(frame, event, value)
        if frame.f_code is _normal_probe.__code__:
            prior_thread_calls.append(event)

    def observe(frame, event, value):
        previous(frame, event, value)
        if frame.f_code is _normal_probe.__code__ and event in {"call", "return"}:
            observed.append(event)

    sys.setprofile(previous)
    threading.setprofile(previous_thread)
    try:
        targeted = _start_callee_frame_observer(
            observe, [(_normal_probe.__code__, {"call", "return"})],
            previous, previous_thread,
        )
        assert targeted is None
        try:
            thread = threading.Thread(target=_normal_probe)
            thread.start()
            thread.join(timeout=10)
            assert not thread.is_alive()
            assert observed == ["call", "return"]
            assert prior_calls == ["call", "return"]
            # Preserve the original fixture: it forwards captured main handler,
            # not the overwritten inherited-thread handler.
            assert prior_thread_calls == []
        finally:
            sys.setprofile(previous)
            threading.setprofile(previous_thread)
        assert sys.getprofile() is previous
        assert threading.getprofile() is previous_thread
    finally:
        sys.setprofile(original)
        threading.setprofile(original_thread)


def test_monitor_unavailability_keeps_both_original_profile_hooks(monkeypatch):
    from core.audit.tests import _targeted_frame_observer as helper

    original, original_thread = sys.getprofile(), threading.getprofile()
    observed = []

    def unavailable(self):
        raise AllThreadMonitoringUnavailable("owned unavailable-tool control")

    monkeypatch.setattr(helper.TargetedFrameObserver, "start", unavailable)

    def observe(frame, event, value):
        if original is not None:
            original(frame, event, value)
        if frame.f_code is _normal_probe.__code__ and event in {"call", "return"}:
            observed.append(event)

    targeted = _start_callee_frame_observer(
        observe, [(_normal_probe.__code__, {"call", "return"})], original, original_thread,
    )
    assert targeted is None
    try:
        thread = threading.Thread(target=_normal_probe)
        thread.start()
        thread.join(timeout=10)
        assert not thread.is_alive()
        assert observed == ["call", "return"]
    finally:
        sys.setprofile(original)
        threading.setprofile(original_thread)
    assert sys.getprofile() is original
    assert threading.getprofile() is original_thread
