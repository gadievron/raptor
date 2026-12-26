"""The real audit signal fixture keeps cleanup without eager engine imports."""

import builtins
from importlib import import_module
import signal
import sys
from pathlib import Path
from types import ModuleType

import pytest

from core.testing.module_views import module_function_view


def _foreign(signum, frame):
    raise AssertionError("the marker handler must never be invoked")


def _changed(signum, frame):
    raise AssertionError("the replacement handler must never be invoked")


def _guard(holder, signals=signal):
    fixture_module = import_module("core.audit.tests.conftest")
    audit_view = ModuleType("core.audit")
    audit_view._SIGTERM_LIFECYCLE = holder
    inherited_import = builtins.__import__

    def import_owned(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name == "core.audit":
            assert fromlist == ("_SIGTERM_LIFECYCLE",), (
                "the signal guard must not request the audit orchestrator"
            )
            return audit_view
        if level == 0 and name == "core.audit.orchestrator":
            raise AssertionError("signal cleanup imported the audit engine")
        if level == 0 and name == "signal":
            return signals
        return inherited_import(name, globals, locals, fromlist, level)

    view = module_function_view(
        fixture_module,
        bindings={
            "_hermetic_sigterm_disposition":
                fixture_module._hermetic_sigterm_disposition.__wrapped__,
        },
        import_hook=import_owned,
    )
    return view._hermetic_sigterm_disposition()


def _finish(guard, mode):
    if mode == "normal":
        with pytest.raises(StopIteration):
            next(guard)
    elif mode == "close":
        guard.close()
    else:
        error = KeyboardInterrupt if mode == "interrupt" else RuntimeError
        with pytest.raises(error, match="owned fixture interruption"):
            guard.throw(error("owned fixture interruption"))


def _borrow_disposition(signals=signal):
    previous = signals.getsignal(signals.SIGTERM)
    if previous is None:
        raise RuntimeError("cannot preserve a borrowed C-installed disposition")
    return previous


def _restore(previous):
    signal.signal(signal.SIGTERM, previous)


@pytest.mark.parametrize("mode", ["normal", "close", "error", "interrupt"])
def test_cold_guard_restores_foreign_handler_without_engine_import(mode):
    previous = _borrow_disposition()
    guard = None
    try:
        signal.signal(signal.SIGTERM, _foreign)
        guard = _guard([None])
        next(guard)
        signal.signal(signal.SIGTERM, _changed)
        _finish(guard, mode)
        assert signal.getsignal(signal.SIGTERM) is _foreign
    finally:
        try:
            if guard is not None:
                guard.close()
        finally:
            _restore(previous)


def test_cold_guard_preserves_unrepresentable_c_handler_semantics():
    signals = ModuleType("owned_signal")
    signals.SIGTERM = signal.SIGTERM
    signals.SIG_DFL = signal.SIG_DFL
    current = [None]
    signals.getsignal = lambda signum: current[0]

    def unexpected_restore(signum, handler):
        raise AssertionError("a C-installed None baseline cannot be restored")

    signals.signal = unexpected_restore
    guard = _guard([None], signals)
    try:
        next(guard)
        current[0] = _changed
        _finish(guard, "normal")
        assert current[0] is _changed
    finally:
        guard.close()


def _exercise_real_lifecycle_publication(case, mode, fail_before_finish=False):
    # This genuine product import belongs to the timed test call. It is not
    # prewarmed by a session fixture or moved into collection to hide its cost.
    import core.audit as audit
    from core.audit import orchestrator
    from core.testing.audit_shutdown import isolated_audit_shutdown

    binding = next(owner for owner in reversed(audit._SIGTERM_LIFECYCLE)
                   if owner is not None
                   and owner[0] is orchestrator.uninstall_sigterm_grace
                   and owner[1] is orchestrator._handle_sigterm)
    assert binding is not None
    assert binding[0] is orchestrator.uninstall_sigterm_grace
    assert binding[1] is orchestrator._handle_sigterm
    previous = _borrow_disposition()
    guard = None
    try:
        with isolated_audit_shutdown(orchestrator):
            try:
                orchestrator._sigterm_state.clear()
                orchestrator._sigterm_state.update(installed=False, count=0)
                signal.signal(signal.SIGTERM, _foreign)
                holder = [binding] if case in {"preloaded", "poisoned"} else [None]
                if case == "poisoned":
                    assert orchestrator.install_sigterm_grace()
                    orchestrator._sigterm_state.update(installed=False, prev=None)
                guard = _guard(holder)
                next(guard)
                # The guard observes the same stable holder after a real lifecycle
                # binding becomes available. This is late publication, not a claim
                # that an already-cached module underwent a new cold import.
                holder.append(binding)
                if case != "poisoned":
                    assert orchestrator.install_sigterm_grace()
                if case == "lost":
                    orchestrator._sigterm_state.update(installed=False, prev=None)
                elif case == "foreign":
                    signal.signal(signal.SIGTERM, _changed)
                with pytest.MonkeyPatch.context() as patch:
                    if case == "hidden":
                        # No cache/package lookup can recover this genuine owner;
                        # the guard must retain its authoritative callbacks.
                        patch.setitem(sys.modules, "core.audit.orchestrator", ModuleType("partial"))
                        patch.setattr(audit, "orchestrator", ModuleType("partial"))
                        signal.signal(signal.SIGTERM, _changed)
                    if fail_before_finish:
                        raise RuntimeError("owned failure before fixture finish")
                    _finish(guard, mode)
                    expected = signal.SIG_DFL if case == "poisoned" else _foreign
                    assert signal.getsignal(signal.SIGTERM) is expected
                    assert orchestrator._sigterm_state["installed"] is False
                    assert "prev" not in orchestrator._sigterm_state or case in {"lost", "poisoned"}
            finally:
                closing, guard = guard, None
                if closing is not None:
                    closing.close()
    finally:
        _restore(previous)


@pytest.mark.parametrize(("case", "mode"), [
    ("preloaded", "normal"),
    ("late", "normal"),
    ("hidden", "normal"),
    ("foreign", "normal"),
    ("lost", "normal"),
    ("poisoned", "normal"),
    ("late", "close"),
    ("late", "error"),
    ("late", "interrupt"),
])
def test_real_lifecycle_publication_survives_late_owner_and_module_mocks(case, mode):
    _exercise_real_lifecycle_publication(case, mode)


def test_early_failure_closes_guard_before_borrowed_shutdown_state_returns():
    from core.audit import orchestrator
    from core.testing.audit_shutdown import isolated_audit_shutdown

    with isolated_audit_shutdown(orchestrator):
        borrowed = orchestrator._sigterm_state
        borrowed.clear()
        borrowed.update(installed=True, count=7, prev=_changed)
        snapshot = dict(borrowed)
        previous = _borrow_disposition()
        with pytest.raises(RuntimeError, match="owned failure before fixture finish"):
            _exercise_real_lifecycle_publication("late", "normal", fail_before_finish=True)
        assert orchestrator._sigterm_state is borrowed
        assert borrowed == snapshot
        assert signal.getsignal(signal.SIGTERM) is previous


def _owned_signal_view():
    signals = ModuleType("owned_signal")
    signals.SIGTERM = signal.SIGTERM
    signals.SIG_DFL = signal.SIG_DFL
    current = [_foreign]
    signals.getsignal = lambda signum: current[0]
    signals.signal = lambda signum, handler: current.__setitem__(0, handler)
    return signals, current


def _genuine_owner_view(signals):
    from core.audit import orchestrator

    inherited_import = builtins.__import__

    def owned_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name == "signal":
            return signals
        return inherited_import(name, globals, locals, fromlist, level)

    # Keep the actual lifecycle code and private lookup globals. This is not a
    # native/G owner or a model of production admission, only signal cleanup.
    return module_function_view(
        orchestrator,
        bindings={"_sigterm_state": {"installed": False, "count": 0}},
        import_hook=owned_import,
    )


@pytest.mark.parametrize("lost_before", [False, True])
def test_changed_genuine_owners_unwind_late_first_and_never_restore_old_grace(lost_before):
    signals, current = _owned_signal_view()
    before = _genuine_owner_view(signals)
    after = _genuine_owner_view(signals)
    calls = []

    def uninstall_before():
        calls.append("before")
        return before.uninstall_sigterm_grace()

    def uninstall_after():
        calls.append("after")
        return after.uninstall_sigterm_grace()

    assert before.install_sigterm_grace()
    if lost_before:
        before._sigterm_state.update(installed=False, prev=None)
    holder = [(uninstall_before, before._handle_sigterm)]
    guard = _guard(holder, signals)
    try:
        next(guard)
        assert after.install_sigterm_grace()
        holder.append((uninstall_after, after._handle_sigterm))
        _finish(guard, "normal")
        assert calls == ["after", "before"]
        assert before._sigterm_state["installed"] is False
        assert after._sigterm_state["installed"] is False
        assert current[0] is (signals.SIG_DFL if lost_before else _foreign)
    finally:
        guard.close()


def test_new_binding_tuple_does_not_uninstall_same_callable_twice():
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    calls = []

    def uninstall():
        calls.append("uninstall")
        return owner.uninstall_sigterm_grace()

    holder = [(uninstall, owner._handle_sigterm)]
    guard = _guard(holder, signals)
    try:
        next(guard)
        before = holder[0]
        holder.append(tuple([uninstall, owner._handle_sigterm]))
        assert holder[-1] is not before
        assert owner.install_sigterm_grace()
        _finish(guard, "normal")
        assert calls == ["uninstall"]
        assert current[0] is _foreign
        assert owner._sigterm_state["installed"] is False
    finally:
        guard.close()


def test_actual_package_reexecution_preserves_lifecycle_holder():
    import core.audit as audit

    namespace = ModuleType("owned_audit_package")
    path = Path(audit.__file__)
    code = compile(path.read_text(), str(path), "exec")
    exec(code, vars(namespace))
    holder = namespace._SIGTERM_LIFECYCLE
    marker = object()
    holder.append(marker)
    exec(code, vars(namespace))
    assert namespace._SIGTERM_LIFECYCLE is holder
    assert holder[0] is marker


def test_whole_audit_fixture_module_does_not_prewarm_orchestrator():
    path = Path(__file__).resolve().parents[3] / "core/audit/tests/conftest.py"
    inherited_import = builtins.__import__

    def no_engine_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "core.audit.orchestrator" or (
            name == "core.audit" and "orchestrator" in fromlist
        ):
            raise AssertionError("fixture module prewarmed the audit engine")
        return inherited_import(name, globals, locals, fromlist, level)

    namespace = ModuleType("owned_audit_fixture_module")
    namespace.__file__ = str(path)
    namespace.__package__ = "core.audit.tests"
    namespace.__builtins__ = dict(vars(builtins), __import__=no_engine_import)
    exec(compile(path.read_text(), str(path), "exec"), vars(namespace))
    assert hasattr(namespace, "_hermetic_sigterm_disposition")


def test_real_signal_controls_refuse_unrestorable_c_baseline_before_mutation():
    signals = ModuleType("owned_signal")
    signals.SIGTERM = signal.SIGTERM
    signals.getsignal = lambda signum: None
    calls = []
    signals.signal = lambda *args: calls.append(args)
    with pytest.raises(RuntimeError, match="cannot preserve a borrowed C-installed"):
        _borrow_disposition(signals)
    assert calls == []




def _v3_tracked_binding(owner, name, trace):
    def uninstall():
        trace.append(name)
        try:
            return owner.uninstall_sigterm_grace()
        finally:
            trace.append(name + "-done")
    return uninstall, owner._handle_sigterm


def _v3_explicit_error_present(error, target, seen=None):
    """Require propagation, not a local variable or implicit context alone."""
    if error is target:
        return True
    if error is None:
        return False
    if seen is None:
        seen = set()
    if id(error) in seen:
        return False
    seen.add(id(error))
    if isinstance(error, BaseExceptionGroup):
        if any(_v3_explicit_error_present(child, target, seen)
               for child in BaseExceptionGroup.exceptions.__get__(error, BaseExceptionGroup)):
            return True
    return _v3_explicit_error_present(BaseException.__cause__.__get__(error, BaseException), target, seen)


@pytest.mark.parametrize("lost_a", [False, True])
def test_intermediate_installed_owner_survives_latest_published_only_generation(lost_a):
    signals, current = _owned_signal_view()
    first = _genuine_owner_view(signals)
    middle = _genuine_owner_view(signals)
    latest = _genuine_owner_view(signals)
    trace = []
    assert first.install_sigterm_grace()
    if lost_a:
        first._sigterm_state.update(installed=False, prev=None)
    holder = [_v3_tracked_binding(first, "A", trace)]
    guard = _guard(holder, signals)
    try:
        next(guard)  # The captured disposition is already A's grace handler.
        holder.append(_v3_tracked_binding(middle, "B", trace))
        assert middle.install_sigterm_grace()
        holder.append(_v3_tracked_binding(latest, "C", trace))
        assert latest._sigterm_state["installed"] is False
        _finish(guard, "normal")
        assert [x for x in trace if x in {"A", "B", "C"}] == ["C", "B", "A"]
        assert current[0] is (signals.SIG_DFL if lost_a else _foreign)
        assert all(owner._sigterm_state["installed"] is False
                   for owner in (first, middle, latest))
    finally:
        guard.close()


def _v3_body_failure(mode):
    if mode == "ordinary":
        return ValueError("owned interrupted fixture body")
    if mode == "keyboard":
        return KeyboardInterrupt("owned interrupted fixture body")
    if mode == "system":
        return SystemExit("owned interrupted fixture body")
    return None


def _v3_finish_faulting_guard(guard, mode, body_error):
    if mode == "normal":
        next(guard)
    elif mode == "close":
        guard.close()
    else:
        guard.throw(body_error)


def _v3_assert_failure_propagation(raised, body, cleanup, mode):
    assert _v3_explicit_error_present(raised, cleanup), "cleanup fault was swallowed"
    if mode in {"keyboard", "system"}:
        assert raised is body, "cleanup replaced the original protected body interruption"
    elif mode == "ordinary":
        assert _v3_explicit_error_present(raised, body), "ordinary body failure vanished"
    # Generator.close suppresses a raw GeneratorExit. Reaching this assertion
    # requires a raised cleanup error/group, rather than a silent close return.
    if mode == "close":
        assert not isinstance(raised, GeneratorExit)


@pytest.mark.parametrize("mode", ["normal", "ordinary", "keyboard", "system", "close"])
@pytest.mark.parametrize("cleanup_type", [RuntimeError, KeyboardInterrupt])
def test_genuine_watchdog_cancel_fault_keeps_other_owner_and_fallback_cleanup(mode, cleanup_type):
    signals, current = _owned_signal_view()
    trace = []
    ordinary_get = signals.getsignal

    def getsignal(signum):
        trace.append("get")
        return ordinary_get(signum)

    signals.getsignal = getsignal
    first = _genuine_owner_view(signals)
    second = _genuine_owner_view(signals)
    holder = [_v3_tracked_binding(first, "before", trace)]
    guard = _guard(holder, signals)
    armed = [True]
    cleanup_error = cleanup_type("owned cancellation fault")
    body_error = _v3_body_failure(mode)

    class CancelFault:
        def set(self):
            trace.append("cancel-after")
            if armed[0]:
                raise cleanup_error

    try:
        next(guard)  # Legitimate foreign baseline, before either installation.
        assert first.install_sigterm_grace()
        holder.append(_v3_tracked_binding(second, "after", trace))
        assert second.install_sigterm_grace()
        # The unchanged genuine uninstall reaches its unchanged cancellation
        # helper and this owned object's set(), without arming a timer/thread.
        second._sigterm_state["watchdog_cancel"] = CancelFault()
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, body_error)
        _v3_assert_failure_propagation(result.value, body_error, cleanup_error, mode)
        assert [x for x in trace if x in {"before", "after"}] == ["after", "before"]
        before_done = trace.index("before-done")
        assert any(i > before_done and event == "get" for i, event in enumerate(trace))
        assert current[0] is _foreign
        # Genuine cancellation faults occur after its bookkeeping was cleared.
        assert first._sigterm_state["installed"] is False
        assert second._sigterm_state["installed"] is False
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("mode", ["normal", "ordinary", "keyboard", "system", "close"])
@pytest.mark.parametrize("cleanup_type", [RuntimeError, KeyboardInterrupt])
def test_unexpected_genuine_signal_restore_fault_still_attempts_fallback(mode, cleanup_type):
    signals, current = _owned_signal_view()
    first = _genuine_owner_view(signals)
    second = _genuine_owner_view(signals)
    trace = []
    armed = [False]
    cleanup_error = cleanup_type("owned unexpected restore fault")
    body_error = _v3_body_failure(mode)
    ordinary_signal = signals.signal

    def restore(signum, handler):
        if armed[0] and handler is first._handle_sigterm:
            armed[0] = False
            trace.append("restore-fault")
            raise cleanup_error
        if handler is _foreign:
            trace.append("restore-foreign")
        return ordinary_signal(signum, handler)

    signals.signal = restore
    holder = [_v3_tracked_binding(first, "before", trace)]
    guard = _guard(holder, signals)
    try:
        next(guard)
        assert first.install_sigterm_grace()
        holder.append(_v3_tracked_binding(second, "after", trace))
        assert second.install_sigterm_grace()
        armed[0] = True
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, body_error)
        _v3_assert_failure_propagation(result.value, body_error, cleanup_error, mode)
        assert [x for x in trace if x in {"before", "after"}] == ["after", "before"]
        assert trace.index("restore-foreign") > trace.index("before-done")
        assert current[0] is _foreign
        assert first._sigterm_state["installed"] is False
        # The genuine callback aborted before it could clear this owner. The
        # fixture must surface that failure, not fabricate successful cleanup.
        assert second._sigterm_state["installed"] is True
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("mode", ["normal", "keyboard"])
def test_multiple_genuine_cancel_failures_are_all_reported_after_fallback(mode):
    signals, current = _owned_signal_view()
    first = _genuine_owner_view(signals)
    second = _genuine_owner_view(signals)
    trace = []
    armed = [True]
    errors = [RuntimeError("owned before cancellation"), RuntimeError("owned after cancellation")]
    body_error = _v3_body_failure(mode)

    class CancelFault:
        def __init__(self, error):
            self.error = error

        def set(self):
            if armed[0]:
                raise self.error

    holder = [_v3_tracked_binding(first, "before", trace)]
    guard = _guard(holder, signals)
    try:
        next(guard)
        assert first.install_sigterm_grace()
        holder.append(_v3_tracked_binding(second, "after", trace))
        assert second.install_sigterm_grace()
        first._sigterm_state["watchdog_cancel"] = CancelFault(errors[0])
        second._sigterm_state["watchdog_cancel"] = CancelFault(errors[1])
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, body_error)
        assert all(_v3_explicit_error_present(result.value, error) for error in errors)
        if mode == "keyboard":
            assert result.value is body_error
        assert [x for x in trace if x in {"before", "after"}] == ["after", "before"]
        assert current[0] is _foreign
        assert first._sigterm_state["installed"] is False
        assert second._sigterm_state["installed"] is False
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("mode", ["normal", "keyboard"])
def test_failed_duplicate_genuine_callback_is_attempted_once(mode):
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    calls = []
    armed = [True]
    cleanup_error = RuntimeError("owned repeated cancellation fault")
    body_error = _v3_body_failure(mode)

    class CancelFault:
        def set(self):
            if armed[0]:
                raise cleanup_error

    def uninstall():
        calls.append("uninstall")
        return owner.uninstall_sigterm_grace()

    holder = [(uninstall, owner._handle_sigterm)]
    guard = _guard(holder, signals)
    try:
        next(guard)
        holder.append(tuple([uninstall, owner._handle_sigterm]))
        assert owner.install_sigterm_grace()
        owner._sigterm_state["watchdog_cancel"] = CancelFault()
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, body_error)
        _v3_assert_failure_propagation(result.value, body_error, cleanup_error, mode)
        assert calls == ["uninstall"]
        assert current[0] is _foreign
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("mode", ["normal", "keyboard"])
def test_unexpected_fallback_failure_is_propagated_without_masking_body(mode):
    signals, current = _owned_signal_view()
    cleanup_error = RuntimeError("owned fallback failure")
    body_error = _v3_body_failure(mode)
    ordinary_signal = signals.signal
    attempts = []
    armed = [True]

    def restore(signum, handler):
        attempts.append(handler)
        if armed[0]:
            raise cleanup_error
        return ordinary_signal(signum, handler)

    guard = _guard([], signals)
    try:
        next(guard)
        current[0] = _changed
        signals.signal = restore
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, body_error)
        _v3_assert_failure_propagation(result.value, body_error, cleanup_error, mode)
        assert attempts == [_foreign]
        assert current[0] is _changed  # Failure is reported, not called cleanup success.
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("mode", ["normal", "keyboard"])
def test_explicit_prior_causes_are_preserved_with_genuine_cleanup_fault(mode):
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    cleanup_error = RuntimeError("owned cancellation with cause")
    cleanup_origin = OSError("owned original cleanup context")
    cleanup_error.__cause__ = cleanup_origin
    body_error = _v3_body_failure(mode)
    body_origin = ValueError("owned original body context")
    if body_error is not None:
        body_error.__cause__ = body_origin
    armed = [True]

    class CancelFault:
        def set(self):
            if armed[0]:
                raise cleanup_error

    holder = [(owner.uninstall_sigterm_grace, owner._handle_sigterm)]
    guard = _guard(holder, signals)
    try:
        next(guard)
        assert owner.install_sigterm_grace()
        owner._sigterm_state["watchdog_cancel"] = CancelFault()
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, body_error)
        _v3_assert_failure_propagation(result.value, body_error, cleanup_error, mode)
        assert _v3_explicit_error_present(result.value, cleanup_origin)
        if body_error is not None:
            assert _v3_explicit_error_present(result.value, body_origin)
        assert current[0] is _foreign
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("ambient_type", [KeyboardInterrupt, SystemExit])
def test_handled_caller_interruption_is_not_a_fixture_body_error(ambient_type):
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    cleanup_error = RuntimeError("owned cleanup while caller handles unrelated error")
    armed = [True]

    class CancelFault:
        def set(self):
            if armed[0]:
                raise cleanup_error

    guard = _guard([(owner.uninstall_sigterm_grace, owner._handle_sigterm)], signals)
    try:
        next(guard)
        assert owner.install_sigterm_grace()
        owner._sigterm_state["watchdog_cancel"] = CancelFault()
        try:
            raise ambient_type("owned previously handled caller interruption")
        except ambient_type:
            with pytest.raises(RuntimeError) as result:
                next(guard)  # No exception was delivered through the yield.
            assert result.value is cleanup_error
        assert current[0] is _foreign
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("mode", ["normal", "close"])
@pytest.mark.parametrize("cleanup_type", [SystemExit, GeneratorExit])
def test_cleanup_termination_failures_remain_observable(mode, cleanup_type):
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    cleanup_error = cleanup_type("owned cleanup termination")
    armed = [True]

    class CancelFault:
        def set(self):
            if armed[0]:
                raise cleanup_error

    guard = _guard([(owner.uninstall_sigterm_grace, owner._handle_sigterm)], signals)
    try:
        next(guard)
        assert owner.install_sigterm_grace()
        owner._sigterm_state["watchdog_cancel"] = CancelFault()
        with pytest.raises(BaseException) as result:
            _v3_finish_faulting_guard(guard, mode, None)
        assert _v3_explicit_error_present(result.value, cleanup_error)
        if cleanup_type is SystemExit:
            assert result.value is cleanup_error
        else:
            assert isinstance(result.value, BaseExceptionGroup)
            assert not isinstance(result.value, GeneratorExit)
        assert current[0] is _foreign
    finally:
        armed[0] = False
        guard.close()



def _v4_hostile_cause_exception(base, calls):
    class HostileCause(base):
        def __getattribute__(self, name):
            if name == "__cause__":
                calls.append(name)
                raise RuntimeError("exception metadata hook must not run")
            return super().__getattribute__(name)
    return HostileCause


@pytest.mark.parametrize("body_type", [KeyboardInterrupt, SystemExit])
def test_hostile_body_metadata_preserves_raw_interruption_after_genuine_cleanup(body_type):
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    calls = []
    body_error = _v4_hostile_cause_exception(body_type, calls)("owned protected interruption")
    prior = OSError("owned explicit prior body cause")
    BaseException.__cause__.__set__(body_error, prior)
    cleanup_error = RuntimeError("owned genuine cancellation fault")
    armed = [True]

    class CancelFault:
        def set(self):
            if armed[0]:
                raise cleanup_error

    guard = _guard([(owner.uninstall_sigterm_grace, owner._handle_sigterm)], signals)
    try:
        next(guard)
        assert owner.install_sigterm_grace()
        owner._sigterm_state["watchdog_cancel"] = CancelFault()
        with pytest.raises(BaseException) as result:
            guard.throw(body_error)
        assert result.value is body_error
        assert _v3_explicit_error_present(result.value, cleanup_error)
        assert _v3_explicit_error_present(result.value, prior)
        cause = BaseException.__cause__.__get__(body_error, BaseException)
        assert isinstance(cause, BaseExceptionGroup)
        children = BaseExceptionGroup.exceptions.__get__(cause, BaseExceptionGroup)
        assert any(child is cleanup_error for child in children)
        assert any(child is prior for child in children)
        assert calls == []
        assert current[0] is _foreign
        assert owner._sigterm_state["installed"] is False
    finally:
        armed[0] = False
        guard.close()


@pytest.mark.parametrize("cleanup_type", [RuntimeError, KeyboardInterrupt])
def test_hostile_cleanup_primary_metadata_preserves_raw_fault_and_prior_cause(cleanup_type):
    signals, current = _owned_signal_view()
    owner = _genuine_owner_view(signals)
    calls = []
    cleanup_error = _v4_hostile_cause_exception(cleanup_type, calls)("owned primary cleanup fault")
    prior = OSError("owned explicit prior cleanup cause")
    BaseException.__cause__.__set__(cleanup_error, prior)
    armed = [True]

    class CancelFault:
        def set(self):
            if armed[0]:
                raise cleanup_error

    guard = _guard([(owner.uninstall_sigterm_grace, owner._handle_sigterm)], signals)
    try:
        next(guard)
        assert owner.install_sigterm_grace()
        owner._sigterm_state["watchdog_cancel"] = CancelFault()
        with pytest.raises(BaseException) as result:
            next(guard)
        assert result.value is cleanup_error
        assert _v3_explicit_error_present(result.value, prior)
        cause = BaseException.__cause__.__get__(cleanup_error, BaseException)
        assert isinstance(cause, BaseExceptionGroup)
        assert any(child is prior for child in BaseExceptionGroup.exceptions.__get__(cause, BaseExceptionGroup))
        assert calls == []
        assert current[0] is _foreign
        assert owner._sigterm_state["installed"] is False
    finally:
        armed[0] = False
        guard.close()
