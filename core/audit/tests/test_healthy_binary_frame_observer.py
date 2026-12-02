"""Actual owned VM functions only; no target, compiler, SDK or provider work."""
import sys
import threading
from types import FunctionType

import pytest

from core.audit.tests._healthy_binary_frame_observer import HealthyBinaryFrameObserver
from core.audit.tests._targeted_frame_observer import AllThreadMonitoringUnavailable


def _observer(callback, targets, billing):
    if not hasattr(sys, 'monitoring'):
        pytest.skip('real PEP 669 monitoring unavailable')
    value = HealthyBinaryFrameObserver(callback, targets, billing.__code__)
    value.start()
    assert value.mode == 'monitoring'
    return value


def _closed(observer, tool, codes):
    assert observer.mode is None and observer.billing_window is False
    assert sys.monitoring.get_tool(tool) is None
    assert sys.monitoring.get_events(tool) == 0
    assert all(sys.monitoring.get_local_events(tool, code) == 0 for code in codes)


def test_actual_call_return_frames_locals_and_value():
    argument, body, seen = object(), [], []
    def billing():
        return None
    def target(value):
        body.append(True)
        result = {'value': value}
        return result
    def caller():
        return target(argument)
    def callback(frame, event, value):
        assert frame.f_code is target.__code__ and frame.f_back.f_code is caller.__code__
        assert frame.f_locals['value'] is argument
        if event == 'call':
            assert body == [] and value is None
        else:
            assert body == [True] and frame.f_locals['result'] is value
            value['observed_before_return'] = True
        seen.append((event, id(frame)))
    codes = (target.__code__,)
    observer = _observer(callback, ((codes[0], ('call', 'return')),), billing)
    tool = observer.tool_id
    try:
        result = caller()
    finally:
        observer.close()
    assert result == {'value': argument, 'observed_before_return': True}
    assert [row[0] for row in seen] == ['call', 'return'] and seen[0][1] == seen[1][1]
    _closed(observer, tool, codes)


def test_actual_exception_unwind_preserves_exception_and_locals():
    error, seen = ValueError('owned target failure'), []
    def billing():
        return None
    def target(value):
        raise value
    def callback(frame, event, value):
        assert frame.f_code is target.__code__ and frame.f_locals['value'] is error
        assert event == 'return' and value is None
        seen.append(True)
    observer = _observer(callback, ((target.__code__, ('return',)),), billing)
    tool = observer.tool_id
    try:
        with pytest.raises(ValueError) as caught:
            target(error)
        assert caught.value is error
    finally:
        observer.close()
    assert seen == [True]
    _closed(observer, tool, (target.__code__,))


@pytest.mark.parametrize('raise_from_billing', [False, True])
def test_all_non_target_starts_inside_billing_and_none_outside(raise_from_billing):
    seen, argument = [], object()
    failure = ValueError('owned billing unwind')
    def unselected(value):
        return value
    def second_unselected(value):
        return unselected(value)
    def billing(value):
        assert second_unselected(value) is value
        if raise_from_billing:
            raise failure
        return value
    def callback(frame, event, value):
        if frame.f_code is unselected.__code__:
            assert event == 'call' and value is None
            assert frame.f_locals['value'] is argument
            seen.append(('unselected', id(frame)))
        elif frame.f_code is second_unselected.__code__:
            assert event == 'call' and frame.f_locals['value'] is argument
            seen.append(('second', id(frame)))
    observer = _observer(callback, ((billing.__code__, ('call', 'return')),), billing)
    tool = observer.tool_id
    try:
        assert unselected(argument) is argument
        assert seen == []
        if raise_from_billing:
            with pytest.raises(ValueError) as caught:
                billing(argument)
            assert caught.value is failure
        else:
            assert billing(argument) is argument
        assert [row[0] for row in seen] == ['second', 'unselected']
        assert observer.billing_window is False
        assert not sys.monitoring.get_events(tool) & sys.monitoring.events.PY_START
        assert unselected(argument) is argument
        assert len(seen) == 2
    finally:
        observer.close()
    _closed(observer, tool, (billing.__code__,))


def test_callback_failure_during_global_window_cleans_tool():
    class OwnedStop(BaseException):
        pass
    failure, body = OwnedStop('owned callback stop'), []
    def unselected():
        body.append('must not execute')
    def billing():
        unselected()
    def callback(frame, event, value):
        if frame.f_code is unselected.__code__:
            assert event == 'call' and value is None
            raise failure
    observer = _observer(callback, ((billing.__code__, ('call', 'return')),), billing)
    tool = observer.tool_id
    try:
        with pytest.raises(OwnedStop) as caught:
            billing()
        assert caught.value is failure
    finally:
        observer.close()
    assert body == []
    _closed(observer, tool, (billing.__code__,))


def test_actual_worker_thread_target_and_billing_starts_are_observed():
    seen, errors = [], []
    main_thread = threading.get_ident()
    def unselected(value):
        return value
    def billing(value):
        return unselected(value)
    def callback(frame, event, value):
        if frame.f_code is billing.__code__ or frame.f_code is unselected.__code__:
            assert threading.get_ident() != main_thread
            seen.append((frame.f_code is billing.__code__, event))
    observer = _observer(callback, ((billing.__code__, ('call', 'return')),), billing)
    tool = observer.tool_id
    def worker():
        try:
            assert billing(17) == 17
        except BaseException as error:
            errors.append(error)
    thread = threading.Thread(target=worker, name='owned-binary-monitor-vm')
    try:
        thread.start()
        thread.join(5)
        assert not thread.is_alive()
    finally:
        thread.join(5)
        observer.close()
    assert errors == []
    assert seen == [(True, 'call'), (False, 'call'), (True, 'return')]
    _closed(observer, tool, (billing.__code__,))


def test_foreign_code_constants_are_not_hashed():
    calls = []
    class ForeignConstant:
        def __hash__(self):
            calls.append('hash')
            raise AssertionError('foreign code constant hashed')
        def __eq__(self, _other):
            calls.append('equality')
            raise AssertionError('foreign code constant compared')
    def original(value):
        return value
    code = original.__code__.replace(co_consts=original.__code__.co_consts + (ForeignConstant(),))
    target = FunctionType(code, globals(), 'owned_foreign_constant_target')
    seen = []
    def billing():
        return None
    def callback(frame, event, value):
        assert frame.f_code is code
        seen.append(event)
    observer = _observer(callback, ((code, ('call', 'return')),), billing)
    tool = observer.tool_id
    try:
        assert target(23) == 23
    finally:
        observer.close()
    assert seen == ['call', 'return'] and calls == []
    _closed(observer, tool, (code,))


@pytest.mark.parametrize('hook_kind', ['current', 'future-thread'])
def test_prior_profile_hooks_require_legacy_fallback_without_state_change(hook_kind):
    before, before_thread = sys.getprofile(), threading.getprofile()
    seen = []
    def old(frame, event, value):
        if frame.f_code is target.__code__:
            seen.append(event)
    def target():
        return 29
    setter = sys.setprofile if hook_kind == 'current' else threading.setprofile
    setter(old)
    observer = HealthyBinaryFrameObserver(lambda *_: None,
        ((target.__code__, ('call', 'return')),), target.__code__)
    try:
        with pytest.raises(AllThreadMonitoringUnavailable):
            observer.start()
        assert observer.mode is None and observer.tool_id is None
        assert sys.getprofile() is (old if hook_kind == 'current' else before)
        assert threading.getprofile() is (old if hook_kind == 'future-thread' else before_thread)
        assert target() == 29
    finally:
        observer.close()
        sys.setprofile(before)
        threading.setprofile(before_thread)
    if hook_kind == 'current':
        assert seen == ['call', 'return']


def test_busy_tools_preserve_existing_real_callbacks_and_masks():
    if not hasattr(sys, 'monitoring'):
        pytest.skip('real PEP 669 monitoring unavailable')
    mon, owned, saved = sys.monitoring, [], []
    seen = []
    def target():
        return 31
    def old(code, _offset):
        assert code is target.__code__
        seen.append(code is target.__code__)
    try:
        for tool in (3, 4):
            if mon.get_tool(tool) is None:
                mon.use_tool_id(tool, 'owned-binary-existing-monitor')
                owned.append(tool)
                prior = mon.register_callback(tool, mon.events.PY_START, old)
                mask = mon.get_local_events(tool, target.__code__)
                saved.append((tool, prior, mask))
                mon.set_local_events(tool, target.__code__, mon.events.PY_START)
        names = {tool: mon.get_tool(tool) for tool in (3, 4)}
        masks = {tool: mon.get_local_events(tool, target.__code__) for tool in (3, 4)}
        observer = HealthyBinaryFrameObserver(lambda *_: None,
            ((target.__code__, ('call', 'return')),), target.__code__)
        with pytest.raises(AllThreadMonitoringUnavailable):
            observer.start()
        assert observer.tool_id is None and observer.mode is None
        assert {tool: mon.get_tool(tool) for tool in (3, 4)} == names
        assert {tool: mon.get_local_events(tool, target.__code__) for tool in (3, 4)} == masks
        assert target() == 31
        assert len(seen) == len(owned)
    finally:
        for tool, previous, mask in reversed(saved):
            mon.set_local_events(tool, target.__code__, mask)
            mon.register_callback(tool, mon.events.PY_START, previous)
        for tool in owned:
            mon.free_tool_id(tool)


def test_duplicate_exact_code_targets_refuse_before_monitoring_changes():
    def target():
        return None
    names = {tool: sys.monitoring.get_tool(tool) for tool in (3, 4)}
    with pytest.raises(ValueError, match='exact unique'):
        HealthyBinaryFrameObserver(lambda *_: None,
            ((target.__code__, ('call',)), (target.__code__, ('return',))), target.__code__)
    assert {tool: sys.monitoring.get_tool(tool) for tool in (3, 4)} == names


def test_unselected_foreign_constants_inside_actual_billing_never_hash_or_compare():
    calls = []
    class ForeignConstant:
        def __hash__(self):
            calls.append('hash')
            raise AssertionError('unselected billing-frame constant hashed')
        def __eq__(self, _other):
            calls.append('equality')
            raise AssertionError('unselected billing-frame constant compared')
    def dependency(value):
        return value
    # Keep actual CodeType references alive: integer IDs are never authority
    # for a code object that can die and be recycled during observation.
    dependency_codes = (dependency.__code__,)
    dependency_code_ids = frozenset(map(id, dependency_codes))
    foreign_code = dependency.__code__.replace(
        co_consts=dependency.__code__.co_consts + (ForeignConstant(),))
    foreign = FunctionType(foreign_code, globals(), 'foreign_billing_call')
    # Equal content is not the selected function identity. No structural
    # equality assertion is used by the observer or retained-code membership.
    equal_code = dependency.__code__.replace()
    equal_copy = FunctionType(equal_code, globals(), 'equal_copy_billing_call')
    assert equal_code is not dependency.__code__
    seen = []
    unexpected = []
    active = [False]
    def billing(value):
        assert dependency(value) is value
        assert foreign(value) is value
        assert equal_copy(value) is value
        return value
    def callback(frame, event, value):
        if frame.f_code is billing.__code__:
            if event == 'call':
                active[0] = True
            elif event == 'return':
                active[0] = False
        if event == 'call' and active[0]:
            # Same exact identity-only predicate as the actual native fixture.
            if id(frame.f_code) in dependency_code_ids:
                unexpected.append(frame.f_code.co_name)
            if frame.f_code is foreign_code:
                assert frame.f_locals['value'] is argument
                seen.append('foreign')
            elif frame.f_code is equal_code:
                assert frame.f_locals['value'] is argument
                seen.append('equal-copy')
    argument = object()
    observer = _observer(callback, ((billing.__code__, ('call', 'return')),), billing)
    tool = observer.tool_id
    try:
        assert billing(argument) is argument
    finally:
        observer.close()
    assert unexpected == ['dependency']
    assert seen == ['foreign', 'equal-copy']
    assert calls == [] and active == [False]
    _closed(observer, tool, (billing.__code__,))


def test_actual_native_fixture_keeps_dependency_codes_alive_and_compares_identity():
    """Prevent a fixture-only regression that VM observer unit tests cannot see."""
    import ast
    from pathlib import Path
    path = Path(__file__).with_name('test_original_native_binary_callee.py')
    tree = ast.parse(path.read_text())
    assignments = [node for node in ast.walk(tree) if isinstance(node, ast.Assign)]
    retained = [node for node in assignments if any(
        isinstance(target, ast.Name) and target.id == 'dependency_codes'
        for target in node.targets)]
    assert len(retained) == 1 and isinstance(retained[0].value, ast.Tuple)
    selected = [node for node in ast.walk(tree) if isinstance(node, ast.Compare)
                and any(isinstance(op, ast.In) for op in node.ops)
                and any(isinstance(value, ast.Name) and value.id == 'dependency_code_ids'
                        for value in node.comparators)]
    assert len(selected) == 1
    assert ast.unparse(selected[0].left) == 'id(frame.f_code)'
    assert not any(isinstance(node, ast.Compare)
                   and any(isinstance(op, ast.In) for op in node.ops)
                   and any(isinstance(value, ast.Name) and value.id == 'dependency_codes'
                           for value in node.comparators) for node in ast.walk(tree))
