"""Test-only ordinary-frame observer; no production functions are wrapped."""
import inspect
import sys
import threading
from types import CodeType


class AllThreadMonitoringUnavailable(RuntimeError):
    """All-thread mode cannot preserve the original profile hooks."""


class TargetedFrameObserver:
    """Use local monitoring events, preserving legacy profiling as fallback."""

    def __init__(self, observer, targets, *, force_legacy=False, all_threads=False):
        self.observer = observer
        self.targets = {id(code): (code, frozenset(events)) for code, events in targets}
        if len(self.targets) != len(targets) or any(
            type(code) is not CodeType or not events <= {'call', 'return'}
            for code, events in self.targets.values()
        ):
            raise ValueError('exact unique Python code/event targets required')
        self.force_legacy = force_legacy
        self.all_threads = all_threads
        self.mode = None
        self.tool_id = None
        self.previous = None
        self.thread_id = None
        self.monitoring = None
        self.callbacks = []

    def _wanted(self, code, event):
        row = self.targets.get(id(code))
        return (row is not None and row[0] is code and event in row[1]
                and (self.all_threads or threading.get_ident() == self.thread_id))

    def start(self):
        if self.mode is not None:
            raise RuntimeError('observer already started')
        if self.all_threads and (sys.getprofile() is not None
                                 or threading.getprofile() is not None):
            raise AllThreadMonitoringUnavailable(
                "original main/thread profile handlers require original fallback")
        self.thread_id = threading.get_ident()
        self.previous = sys.getprofile()
        mon = getattr(sys, 'monitoring', None)
        ordinary = not any(code.co_flags & (
            inspect.CO_GENERATOR | inspect.CO_COROUTINE | inspect.CO_ASYNC_GENERATOR
        ) for code, _events in self.targets.values())
        api = ('use_tool_id', 'free_tool_id', 'get_tool', 'get_events',
               'set_events', 'get_local_events', 'set_local_events', 'register_callback')
        if (not self.force_legacy and ordinary and mon is not None
                and all(hasattr(mon, key) for key in api)
                and all(hasattr(mon.events, key) for key in ('PY_START', 'PY_RETURN', 'PY_UNWIND'))):
            for tool_id in (3, 4):
                try:
                    mon.use_tool_id(tool_id, 'owned-native-frame-observer')
                except ValueError:
                    continue
                self.monitoring, self.tool_id = mon, tool_id
                try:
                    if mon.get_events(tool_id) or any(mon.get_local_events(tool_id, code) for code, _ in self.targets.values()):
                        mon.free_tool_id(tool_id)
                        self.tool_id = None
                        continue
                    self._install()
                except ValueError:
                    self._clear_monitoring()
                    continue
                except BaseException:
                    self._clear_monitoring()
                    raise
                self.mode = 'monitoring'
                return self
        if self.all_threads:
            raise AllThreadMonitoringUnavailable("all-thread monitoring unavailable")
        self.mode = 'profile'
        sys.setprofile(self._legacy)
        return self

    def _install(self):
        mon, tool = self.monitoring, self.tool_id

        def on_start(code, _offset):
            if self._wanted(code, 'call'):
                frame = sys._getframe(1)
                if frame.f_code is not code:
                    raise RuntimeError('monitoring did not expose the actual callee frame')
                self.observer(frame, 'call', None)

        def on_return(code, _offset, value):
            if self._wanted(code, 'return'):
                frame = sys._getframe(1)
                if frame.f_code is not code:
                    raise RuntimeError('monitoring did not expose the actual return frame')
                self.observer(frame, 'return', value)

        def on_unwind(code, _offset, _exception):
            if self._wanted(code, 'return'):
                frame = sys._getframe(1)
                if frame.f_code is not code:
                    raise RuntimeError('monitoring did not expose the actual unwinding frame')
                self.observer(frame, 'return', None)

        for event, callback in ((mon.events.PY_START, on_start),
                                (mon.events.PY_RETURN, on_return),
                                (mon.events.PY_UNWIND, on_unwind)):
            previous = mon.register_callback(tool, event, callback)
            self.callbacks.append((event, previous))
            if previous is not None:
                raise ValueError('unused tool id retains callback')
        for code, events in self.targets.values():
            mask = ((mon.events.PY_START if 'call' in events else 0)
                    | (mon.events.PY_RETURN if 'return' in events else 0))
            mon.set_local_events(tool, code, mask)
        if any('return' in events for _code, events in self.targets.values()):
            mon.set_events(tool, mon.events.PY_UNWIND)

    def _legacy(self, frame, event, value):
        if self.previous is not None:
            self.previous(frame, event, value)
        if self._wanted(frame.f_code, event):
            self.observer(frame, event, value)

    def _clear_monitoring(self):
        mon, tool = self.monitoring, self.tool_id
        if mon is None or tool is None:
            return
        try:
            for code, _events in self.targets.values():
                mon.set_local_events(tool, code, 0)
            mon.set_events(tool, 0)
            for event, previous in reversed(self.callbacks):
                mon.register_callback(tool, event, previous)
            self.callbacks.clear()
        finally:
            mon.free_tool_id(tool)
            self.tool_id = None

    def close(self):
        if self.mode == 'monitoring':
            self._clear_monitoring()
        elif self.mode == 'profile':
            sys.setprofile(self.previous)
        self.mode = None
