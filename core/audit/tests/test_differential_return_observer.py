"""Pure observer controls; no SDK, executor, target or producer is replaced."""
import sys
from types import FunctionType

import pytest

from core.audit.tests.test_original_differential_native import original_return_observer


def test_exact_return_observer_retains_actual_frame_and_value():
    seen = []
    def selected():
        return 17
    code = selected.__code__
    def observer(frame, event, value):
        if frame.f_code is code and event == 'return':
            seen.append((frame, value))
    previous = sys.getprofile()
    with original_return_observer(observer, targets=[(code, {'call', 'return'})]):
        assert selected() == 17
    assert len(seen) == 1 and seen[0][0].f_code is code and seen[0][1] == 17
    assert sys.getprofile() is previous


def test_selected_return_callback_preserves_original_exception():
    failure = OSError('owned return observer failure')
    seen = []
    def selected():
        return 23
    code = selected.__code__
    def observer(frame, event, value):
        if frame.f_code is code and event == 'return' and not seen:
            seen.append(value)
            raise failure
    previous = sys.getprofile()
    with pytest.raises(OSError) as caught:
        with original_return_observer(observer, targets=[(code, {'call', 'return'})]):
            selected()
    assert caught.value is failure and seen == [23]
    assert sys.getprofile() is previous


def test_existing_profiler_order_and_broad_fallback_remain_original():
    seen = []
    def selected():
        return 31
    code = selected.__code__
    def prior(frame, event, value):
        if frame.f_code is code and event in ('call', 'return'):
            seen.append(('prior', event))
    def observer(frame, event, value):
        if frame.f_code is code and event in ('call', 'return'):
            seen.append(('observer', event))
    previous = sys.getprofile()
    try:
        sys.setprofile(prior)
        with original_return_observer(observer, targets=[(code, {'call', 'return'})]):
            assert selected() == 31
        assert sys.getprofile() is prior
    finally:
        sys.setprofile(previous)
    assert seen == [('prior', 'call'), ('observer', 'call'),
                    ('prior', 'return'), ('observer', 'return')]


def test_unselected_called_code_never_hashes_foreign_constants():
    hashed = []
    class Foreign:
        def __hash__(self):
            hashed.append(True)
            raise AssertionError('unselected CodeType constants must not be hashed')
    def donor():
        return 1
    foreign = FunctionType(donor.__code__.replace(co_consts=(None, Foreign())), {})
    def selected():
        foreign()
        return 41
    code = selected.__code__
    seen = []
    def observer(frame, event, value):
        if frame.f_code is code and event == 'return':
            seen.append(value)
    previous = sys.getprofile()
    with original_return_observer(observer, targets=[(code, {'call', 'return'})]):
        assert selected() == 41
    assert seen == [41] and hashed == []
    assert sys.getprofile() is previous
