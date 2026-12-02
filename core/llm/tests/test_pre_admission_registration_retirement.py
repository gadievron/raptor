"""Unexecuted source control: real registered PRE context retirement, no wire.

Actual SDK/MockTransport fixture is inert accounting observation only. This is
not SDK transport, native runtime-owner, billing settlement or resume proof.
"""
from copy import deepcopy
import sys
from time import monotonic
from threading import Event, Thread

import httpx
import pytest

from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


class StartupCustodyUnknown(AssertionError):
    pass


class OwnedThreadControl:
    def __init__(self, target, release):
        self.release = release
        self.entry = Event()
        self.phase = "startNotAttempted"
        self.errors = []
        self.deadline = monotonic() + 5  # One original body+cleanup budget.
        self._start_attempted = False
        self._start_returned = False
        self._known_no_effect = False
        def actual_owned_target():
            # Only this target, invoked by real Thread.start, sets readiness.
            # Tests may not invoke run()/this callable or set entry directly.
            self.entry.set()
            target()
        self.worker = Thread(target=actual_owned_target)

    def remaining(self):
        return max(0.0, self.deadline - monotonic())

    def start(self, *, known_before_delegate_error=None):
        if self.phase != "startNotAttempted":
            raise AssertionError("owned start cannot be retried")
        if known_before_delegate_error is not None:
            # Source fault seam ONLY: no call to real start was made. It says
            # nothing about arbitrary real Thread.start exceptions.
            self._known_no_effect = True
            self.phase = "knownNoEffect"
            raise known_before_delegate_error
        self._start_attempted = True
        self.phase = "attemptedOutcomeUnknown"
        self.worker.start()  # Real native startup, no direct run()/fake ready.
        self._start_returned = True
        self.phase = "startReturned"  # Public start return is separate join-readiness proof.
        if self.entry.is_set():
            self.phase = "ownedWorkerEntered"

    def retire(self, primary=None):
        errors = []
        try:
            self.release.set()
        except BaseException as error:
            errors.append(error)
        if self._start_attempted and not self._known_no_effect:
            ready = False
            try:
                ready = self.entry.is_set()
            except BaseException as error:
                errors.append(error)
            if not ready and not self._start_returned:
                try:
                    ready = self.entry.wait(self.remaining())
                except BaseException as error:
                    errors.append(error)
            if ready or self._start_returned:
                self.phase = "ownedWorkerEntered" if ready else "startReturned"
                joined = False
                try:
                    self.worker.join(self.remaining())
                    joined = True
                except BaseException as error:
                    errors.append(error)
                alive = None
                try:
                    alive = self.worker.is_alive()
                except BaseException as error:
                    errors.append(error)
                if joined and alive is False:
                    self.phase = "terminalJoined"
                else:
                    self.phase = "attemptedOutcomeUnknown"
                    errors.append(StartupCustodyUnknown("owned worker termination unproven"))
            else:
                self.phase = "attemptedOutcomeUnknown"
                errors.append(StartupCustodyUnknown("owned target entry unobserved before original deadline"))
        # No ident/is_alive check is used to infer no-effect or readiness.
        self.errors.extend(errors)
        if not errors:
            return
        protected = primary is not None and (
            isinstance(primary, LLMBudgetExceededError) or not isinstance(primary, Exception))
        selected = primary if protected else next(
            (error for error in errors if not isinstance(error, Exception)),
            primary if primary is not None else errors[0])
        for error in errors:
            try:
                BaseException.add_note(selected, "Owned thread cleanup: " + type(error).__name__)
            except BaseException:
                pass
        if selected is not primary:
            if primary is not None:
                raise selected from primary
            raise selected


def _require_original_registered_prephase_api(prepared):
    """Fail an unmet selected-source prerequisite; never skip or synthesize API."""
    from inspect import signature
    missing = []
    factory = getattr(prepared, "prepared_attempt", None)
    if not callable(factory) or "before_admit" not in signature(factory).parameters:
        missing.append("prepared_attempt(before_admit=...)")
    actual_type = getattr(prepared, "_PreparedAttempt", None)
    for name in ("_prepare_admission", "_admit_reserved"):
        if not callable(getattr(actual_type, name, None)):
            missing.append("_PreparedAttempt." + name)
    if not callable(getattr(prepared, "admit_prepared_request", None)):
        missing.append("admit_prepared_request")
    assert not missing, "Selected original PRE source prerequisite unavailable: " + ", ".join(missing)


@pytest.mark.slow
@pytest.mark.parametrize("retire_before_return", [False, True], ids=["still-live", "context-retired"])
@pytest.mark.parametrize("callback_result", ["return", "budget", "cancel"])
def test_registered_context_retirement_during_real_pre_callback(tmp_path, sdk_clients,
                                                              retire_before_return, callback_result):
    import core.llm.prepared_admission as prepared
    _require_original_registered_prephase_api(prepared)

    bundle = sdk_clients(cap=20.0, token_cap=1000000, run_dir=tmp_path / "run")
    client = bundle.client
    store = client._attempt_reservation_store

    def accounting_snapshot():
        with store._lock:
            rows = deepcopy(store._rows)
            sequence = store._sequence
        return (client._governed_calls, client.reported_spend_usd,
                deepcopy(client.pending_usage_reservations), rows, sequence)

    before = accounting_snapshot()
    entered = Event()
    release = Event()
    phases = []
    failures = []
    actual = request_a = None
    owner = None
    terminal = (LLMBudgetExceededError("owned preparation budget") if callback_result == "budget"
                else KeyboardInterrupt("owned preparation cancellation") if callback_result == "cancel"
                else None)

    def reserve(request):
        assert request is request_a
        assert not actual._lock._is_owned()
        assert not actual._issued and not actual.admitted
        phases.append("pre-enter")
        entered.set()
        assert release.wait(owner.remaining()), "owned callback release timed out"
        phases.append("pre-return")
        if terminal is not None:
            raise terminal

    def commit(request):
        assert request is request_a
        assert actual._lock._is_owned() and actual._pre_ready
        phases.append("native-commit")

    def hook():
        try:
            prepared.admit_prepared_request(request_a)
        except BaseException as error:
            failures.append(error)

    owner = OwnedThreadControl(hook, release)

    def require_joined_without_cleanup_error():
        assert owner.phase == "terminalJoined", "owned thread custody is not established"
        assert owner.errors == [], "owned thread cleanup errors remain"

    def release_and_join():
        owner.retire(None)
        require_joined_without_cleanup_error()

    try:
        # The context is entered and exited in this same owner thread. Worker
        # holds the actual PRE callback outstanding across genuine unregister.
        with prepared.prepared_attempt(commit, before_admit=reserve) as actual:
            request_a = httpx.Request("POST", "https://scripted.invalid/owned",
                                     headers={prepared.WIRE_HEADER: actual.token})
            owner.start()
            assert entered.wait(owner.remaining()), "actual PRE callback was not reached"
            assert phases == ["pre-enter"]
            assert actual._pre_issued and actual._pre_request is request_a
            assert not actual._pre_ready and not actual._closed.is_set()
            assert not actual._issued and not actual.admitted
            with prepared._registry_lock:
                assert prepared._registry.get(actual.token) is actual
            if not retire_before_return:
                release_and_join()
            # In retired pair, leave scope with callback still blocked. Never
            # invoke _close directly or fabricate/remove a registry entry.
        if retire_before_return:
            assert not release.is_set() and phases == ["pre-enter"]
            assert actual._closed.is_set() and actual._pre_request is None
            with prepared._registry_lock:
                assert prepared._registry.get(actual.token) is not actual
            release_and_join()
    finally:
        owner.retire(sys.exception())

    require_joined_without_cleanup_error()
    assert actual._closed.is_set() and actual._pre_request is None
    with prepared._registry_lock:
        assert prepared._registry.get(actual.token) is not actual
    assert prepared.WIRE_HEADER not in request_a.headers
    if terminal is not None:
        assert failures == [terminal] and failures[0] is terminal
        assert actual._failure is terminal
        assert not actual._issued and not actual.admitted
        assert phases == ["pre-enter", "pre-return"]
    elif retire_before_return:
        assert len(failures) == 1 and type(failures[0]) is LLMCallAdmissionRefused
        assert actual._failure is None and not actual._pre_ready
        assert not actual._issued and not actual.admitted
        assert phases == ["pre-enter", "pre-return"]
    else:
        assert failures == [] and actual._issued and actual.admitted
        assert phases == ["pre-enter", "pre-return", "native-commit"]

    # Retired original state cannot admit A again or another request, and the
    # real hook cannot recover an unregistered token. No fresh owner is issued.
    with pytest.raises(LLMCallAdmissionRefused):
        actual._admit_reserved(request_a)
    replay = httpx.Request("POST", "https://scripted.invalid/owned",
                           headers={prepared.WIRE_HEADER: actual.token})
    with pytest.raises(LLMCallAdmissionRefused):
        prepared.admit_prepared_request(replay)
    assert phases.count("native-commit") == (0 if retire_before_return or terminal is not None else 1)
    assert accounting_snapshot() == before and bundle.state["requests"] == []


@pytest.mark.parametrize("case", ["original-budget", "original-cancel", "ordinary-new-terminal", "no-primary"])
def test_registered_control_cleanup_attempts_release_join_and_preserves_priority(case, monkeypatch):
    real_release = Event()
    owner = None
    def actual_target():
        assert real_release.wait(owner.remaining()), "owned target was not released"
    owner = OwnedThreadControl(actual_target, real_release)
    primary = (LLMBudgetExceededError("owned original budget") if case == "original-budget"
               else KeyboardInterrupt("owned original main stop") if case == "original-cancel"
               else OSError("owned original main failure") if case == "ordinary-new-terminal" else None)
    release_error = (KeyboardInterrupt("owned first cleanup stop") if case == "ordinary-new-terminal"
                     else OSError("owned release failure"))
    join_error = SystemExit(79)
    visits = []
    real_join = owner.worker.join
    real_alive = owner.worker.is_alive

    class ReleaseFault:
        def set(self):
            real_release.set()
            visits.append("release")
            raise release_error

    def join_then_fail(timeout):
        real_join(timeout)
        visits.append("join")
        raise join_error

    def observe_alive():
        visits.append("alive")
        return real_alive()

    try:
        owner.start()  # Real helper-owned Thread and actual target-entry handshake.
        assert owner.entry.wait(owner.remaining())
        with monkeypatch.context() as patch:
            patch.setattr(owner.worker, "join", join_then_fail)
            patch.setattr(owner.worker, "is_alive", observe_alive)
            owner.release = ReleaseFault()
            expected = (primary if case in {"original-budget", "original-cancel"}
                        else release_error if case == "ordinary-new-terminal" else join_error)
            if primary is not None:
                with pytest.raises(type(expected)) as caught:
                    try:
                        raise primary
                    finally:
                        owner.retire(sys.exception())
            else:
                with pytest.raises(type(expected)) as caught:
                    owner.retire(None)
            assert caught.value is expected
            assert visits == ["release", "join", "alive"]
            assert release_error in owner.errors and join_error in owner.errors
            assert any(isinstance(error, StartupCustodyUnknown) for error in owner.errors)
            assert owner.phase == "attemptedOutcomeUnknown"  # Raised join is not a successful join.
            assert not real_alive()
            assert any("Owned thread cleanup" in note for note in expected.__notes__)
    finally:
        owner.release = real_release
        owner.retire(sys.exception())  # Original deadline, no new budget.
    assert owner.phase == "terminalJoined" and not real_alive()
    # Expected fault diagnostics remain even after successful fallback join.
    assert release_error in owner.errors and join_error in owner.errors


def test_registered_control_start_error_is_preserved_without_unstarted_join(monkeypatch):
    release = Event()
    owner = OwnedThreadControl(lambda: None, release)
    start_error = OSError("owned known-before-delegate start seam failure")
    joined = []
    def forbidden_join(timeout=None):
        joined.append(True)
        raise AssertionError("known no-effect thread must not be joined")
    monkeypatch.setattr(owner.worker, "join", forbidden_join)
    with pytest.raises(OSError) as caught:
        try:
            owner.start(known_before_delegate_error=start_error)
        finally:
            owner.retire(sys.exception())
    assert caught.value is start_error and release.is_set()
    assert owner.phase == "knownNoEffect" and not owner._start_attempted
    assert not owner._start_returned and not owner.entry.is_set()
    assert joined == [] and owner.errors == []
