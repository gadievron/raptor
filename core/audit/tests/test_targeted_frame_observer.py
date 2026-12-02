"""Owned toy functions only: frame fidelity/cleanup, no product or provider work."""
import sys
import threading

import pytest

from core.audit.tests._targeted_frame_observer import TargetedFrameObserver


@pytest.mark.parametrize('force_legacy', [False, True])
def test_real_frame_call_return_locals_and_pre_return_value(force_legacy):
    body, seen = [], []
    argument = object()

    def target(value):
        body.append(True)
        result = {'value': value}
        return result

    def caller():
        return target(argument)

    def observe(frame, event, value):
        assert frame.f_code is target.__code__
        assert frame.f_back.f_code is caller.__code__
        assert frame.f_locals['value'] is argument
        if event == 'call':
            assert body == []
            assert value is None
        else:
            assert body == [True]
            assert frame.f_locals['result'] is value
            value['injected_before_return'] = True
        seen.append((event, id(frame)))

    observer = TargetedFrameObserver(observe, ((target.__code__, ('call', 'return')),), force_legacy=force_legacy)
    observer.start()
    try:
        assert observer.mode == ('profile' if force_legacy else 'monitoring')
        returned = caller()
    finally:
        observer.close()
    assert returned == {'value': argument, 'injected_before_return': True}
    assert [event for event, _ in seen] == ['call', 'return']
    assert seen[0][1] == seen[1][1]


@pytest.mark.parametrize('force_legacy', [False, True])
def test_exception_unwind_is_legacy_return_none(force_legacy):
    failure = ValueError('owned toy failure')
    seen = []

    def target(error):
        raise error

    def observe(frame, event, value):
        assert event == 'return' and value is None
        assert frame.f_code is target.__code__
        assert frame.f_locals['error'] is failure
        seen.append(True)

    observer = TargetedFrameObserver(observe, ((target.__code__, ('return',)),), force_legacy=force_legacy)
    observer.start()
    try:
        assert observer.mode == ('profile' if force_legacy else 'monitoring')
        with pytest.raises(ValueError) as caught:
            target(failure)
        assert caught.value is failure
    finally:
        observer.close()
    assert seen == [True]


@pytest.mark.parametrize('force_legacy', [False, True])
def test_thread_filter_previous_profiler_once_and_tool_cleanup(force_legacy):
    previous = sys.getprofile()
    profile_events, observer_events = [], []

    def target():
        return 7

    def old_profile(frame, event, value):
        if previous is not None:
            previous(frame, event, value)
        if frame.f_code is target.__code__ and event in ('call', 'return'):
            profile_events.append(event)

    def observe(frame, event, value):
        observer_events.append(event)

    sys.setprofile(old_profile)
    observer = TargetedFrameObserver(observe, ((target.__code__, ('call', 'return')),), force_legacy=force_legacy)
    tool = None
    try:
        observer.start()
        assert observer.mode == ('profile' if force_legacy else 'monitoring')
        mode, tool = observer.mode, observer.tool_id
        if mode == 'monitoring':
            assert sys.getprofile() is old_profile
        thread = threading.Thread(target=target)
        thread.start()
        thread.join(timeout=5)
        assert not thread.is_alive()
        assert observer_events == []
        assert target() == 7
    finally:
        observer.close()
        assert sys.getprofile() is old_profile
        sys.setprofile(previous)
    assert observer_events == profile_events == ['call', 'return']
    if tool is not None:
        assert sys.monitoring.get_tool(tool) is None
        assert sys.monitoring.get_events(tool) == 0
        assert sys.monitoring.get_local_events(tool, target.__code__) == 0


def test_busy_tool_ids_fall_back_without_replacing_other_tools():
    mon = getattr(sys, 'monitoring', None)
    if mon is None:
        pytest.skip('monitoring absent: fallback covered above')
    owned = []
    prior = {tool: mon.get_tool(tool) for tool in (3, 4)}
    for tool in (3, 4):
        if prior[tool] is None:
            mon.use_tool_id(tool, 'owned-toy-existing-tool')
            owned.append(tool)
    names = {tool: mon.get_tool(tool) for tool in (3, 4)}
    seen = []
    def target():
        return 9
    observer = TargetedFrameObserver(lambda _frame, event, _value: seen.append(event),
                                    ((target.__code__, ('call', 'return')),))
    try:
        observer.start()
        assert observer.mode == 'profile'
        assert target() == 9
        observer.close()
        assert {tool: mon.get_tool(tool) for tool in (3, 4)} == names
    finally:
        observer.close()
        for tool in owned:
            mon.free_tool_id(tool)
    assert seen == ['call', 'return']


def test_callback_failure_cleans_owned_tool_and_preserves_exception():
    failure = RuntimeError('owned observer failure')
    body = []
    def target():
        body.append(True)
    def observe(_frame, _event, _value):
        raise failure
    observer = TargetedFrameObserver(observe, ((target.__code__, ('call',)),))
    observer.start()
    tool = observer.tool_id
    try:
        with pytest.raises(RuntimeError) as caught:
            target()
        assert caught.value is failure
    finally:
        observer.close()
    assert body == []
    if tool is not None:
        assert sys.monitoring.get_tool(tool) is None
        assert sys.monitoring.get_local_events(tool, target.__code__) == 0


def test_generator_target_uses_legacy_semantics_without_monitoring():
    def generator():
        yield 1
    observer = TargetedFrameObserver(lambda *_: None,
                                    ((generator.__code__, ('call', 'return')),))
    observer.start()
    try:
        assert observer.mode == 'profile'
        assert list(generator()) == [1]
    finally:
        observer.close()
