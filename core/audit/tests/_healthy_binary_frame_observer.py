"""Test-only healthy binary observation; no production callable is wrapped."""
import sys

from core.audit.tests._targeted_frame_observer import TargetedFrameObserver


class HealthyBinaryFrameObserver(TargetedFrameObserver):
    """Local real-frame events, plus all Python starts during billing reads.

    This is only for the existing healthy fixture. Other injection modes retain
    their original profiling/trace path. Existing profile hooks and unavailable
    monitoring tool slots require the caller's original all-thread fallback.
    """

    def __init__(self, observer, targets, billing_reader_code):
        super().__init__(observer, targets, all_threads=True)
        self.billing_reader_code = billing_reader_code
        self.billing_window = False

    def close(self):
        try:
            super().close()
        finally:
            self.billing_window = False

    def _install(self):
        mon, tool = self.monitoring, self.tool_id
        baseline = mon.events.PY_UNWIND

        def actual_frame(code):
            # Called only by the event callback; its caller is the callback
            # and that callback's caller must be the actual instrumented frame.
            frame = sys._getframe(2)
            if frame.f_code is not code:
                raise RuntimeError('monitoring did not expose actual binary frame')
            return frame

        def start(code, _offset):
            if self.billing_window or self._wanted(code, 'call'):
                self.observer(actual_frame(code), 'call', None)
            if code is self.billing_reader_code:
                self.billing_window = True
                # The original observer examines every Python call while this
                # real reader is active. Do not restrict that window to a list
                # of expected dependencies or hash arbitrary code constants.
                mon.set_events(tool, baseline | mon.events.PY_START)

        def returned(code, _offset, value):
            if self._wanted(code, 'return'):
                try:
                    self.observer(actual_frame(code), 'return', value)
                finally:
                    if code is self.billing_reader_code:
                        self.billing_window = False
                        mon.set_events(tool, baseline)

        def unwound(code, _offset, _exception):
            if self._wanted(code, 'return'):
                try:
                    self.observer(actual_frame(code), 'return', None)
                finally:
                    if code is self.billing_reader_code:
                        self.billing_window = False
                        mon.set_events(tool, baseline)

        for event, callback in ((mon.events.PY_START, start),
                                (mon.events.PY_RETURN, returned),
                                (mon.events.PY_UNWIND, unwound)):
            previous = mon.register_callback(tool, event, callback)
            self.callbacks.append((event, previous))
            if previous is not None:
                raise ValueError('unused binary monitoring tool retains callback')
        for code, events in self.targets.values():
            mask = ((mon.events.PY_START if 'call' in events else 0)
                    | (mon.events.PY_RETURN if 'return' in events else 0))
            mon.set_local_events(tool, code, mask)
        mon.set_events(tool, baseline)
