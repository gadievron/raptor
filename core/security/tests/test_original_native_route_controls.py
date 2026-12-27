"""Negative original-route controls; never a selected-route success witness.

Run only against an exact admitted adoption in an isolated unit worker.
No selector, store installer, syscall probe, helper, target or fork is used.
"""
import pytest


class ReachedInput(BaseException):
    pass


class CaptureInput(int):
    def __new__(cls):
        value = super().__new__(cls, 1)
        value.calls = 0
        return value

    def __int__(self):
        self.calls += 1
        raise ReachedInput("stopped at original capture conversion")


def invoke(entry, probe):
    return entry(
        ["never-launched"], target=None, output=None, block_network=True,
        nproc_limit=1, limits={}, writable_paths=(), readable_paths=None,
        allowed_tcp_ports=None, seccomp_profile=None, seccomp_block_udp=True,
        env={}, cwd=None, timeout=1, max_capture_bytes=probe,
    )


@pytest.fixture(autouse=True)
def finite_unowned_state(monkeypatch, tmp_path):
    from core.security import mac_key, _private_key_store as store
    from core.security import _journal_native_route as route
    from core.security import _journal_child_descriptors as descriptors
    from core.startup import _journal_initial_origin as origin

    def no_live_custody():
        assert store._STORE is None
        assert mac_key._NORMAL_METADATA_SCOPE is None
        assert not mac_key._NORMAL_DENIAL_RECORDS
        assert not tuple(mac_key._RETAINED_KEYS)
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert not mac_key._NORMAL_DENIAL_IMPORT_PENDING
        assert not mac_key._NORMAL_DENIAL_PREPARING
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert descriptors.active_scope() is None
        assert origin._CURRENT.get() is None
        assert route._ROUTE.get() is None

    no_live_custody()
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert store._FAILURE is False
    # This control is genuinely key-free. The mandatory tripwire normally
    # supplies a real synthetic models file, which now correctly requires
    # protected launch. No target is executed by these input-stop controls.
    absent_config = tmp_path / "absent-models-for-entry-control.json"
    assert not absent_config.exists()
    monkeypatch.setenv("RAPTOR_CONFIG", str(absent_config))
    # These cells create no descriptor custody. Do not clear any registry,
    # atfork registration, close-owner state or canonical source binding.
    monkeypatch.setattr(mac_key, "_NORMAL_DENIAL_FAILURE", False)
    monkeypatch.setattr(mac_key, "_NORMAL_DENIAL_SEALED", False)
    monkeypatch.setattr(store, "_FAILURE", False)
    yield
    no_live_custody()


def test_alias_globals_do_not_consume_binding_and_incomplete_selection_refuses():
    from core.sandbox import _spawn
    from core.security import _journal_native_route as route
    from core.startup._journal_initial_origin import (
        original_journal_invocation, _begin_original_selection,
        InitialJournalOriginRefused,
    )
    from core.testing.module_views import module_function_view

    bound, body = route._BOUND, route._BODY
    assert bound is _spawn.run_sandboxed
    # Existing module-function-view seam clones the actual original body
    # with private globals. It is not an independent import or authority.
    private = module_function_view(_spawn, bindings={"_candidate": body})
    candidate = private._candidate
    assert candidate.__globals__ is vars(private)
    assert candidate.__globals__ is not vars(_spawn)
    alias = route.bind_original_linux_native_body(candidate)
    assert route._BOUND is bound and route._BODY is body
    probe = CaptureInput()
    with original_journal_invocation():
        _begin_original_selection()  # No account/config/key lookup.
        with pytest.raises(InitialJournalOriginRefused):
            invoke(alias, probe)
    assert probe.calls == 0
    assert route._BOUND is bound and route._BODY is body


def test_unowned_captured_native_reference_keeps_original_input_path(monkeypatch):
    from core.sandbox import _spawn
    from core.security import _journal_native_route as route

    captured = _spawn.run_sandboxed
    called = []

    def spy(*args, **kwargs):
        called.append(True)
        raise AssertionError("captured reference delegated through replaced slot")

    monkeypatch.setattr(_spawn, "run_sandboxed", spy)
    probe = CaptureInput()
    with pytest.raises(ReachedInput):
        invoke(captured, probe)
    assert probe.calls == 1 and called == []
    assert route._BOUND is captured


@pytest.mark.parametrize("kind", ["ordinary", "budget", "interrupt"])
def test_original_origin_predicate_fault_is_terminal_before_inputs(monkeypatch, kind):
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.sandbox import _spawn
    from core.security._journal_refusal import JournalProtectionCheckFailed
    from core.startup import _journal_initial_origin as origin

    failure = {"ordinary": RuntimeError, "budget": LLMBudgetExceededError,
               "interrupt": KeyboardInterrupt}[kind]("synthetic origin predicate failure")

    def fail():
        raise failure

    monkeypatch.setattr(origin, "_initial_journal_origin_if_present", fail)
    probe = CaptureInput()
    expected = JournalProtectionCheckFailed if kind == "ordinary" else type(failure)
    with pytest.raises(expected) as caught:
        invoke(_spawn.run_sandboxed, probe)
    if kind == "ordinary":
        assert caught.value.original is failure
    else:
        assert caught.value is failure
    assert probe.calls == 0


@pytest.mark.parametrize("cleanup_kind", ["none", "ordinary", "budget", "interrupt"])
def test_error_selection_never_truth_tests_original_exception(cleanup_kind):
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security import _journal_native_route as route

    calls = []

    class HostileTruthError(Exception):
        def __bool__(self):
            calls.append("bool")
            raise RuntimeError("exception truth hook must not run")

    primary = HostileTruthError("original")
    cleanup = {
        "none": [], "ordinary": [OSError("cleanup")],
        "budget": [LLMBudgetExceededError("cleanup budget")],
        "interrupt": [KeyboardInterrupt("cleanup interrupt")],
    }[cleanup_kind]
    selected = route._select_original_native_error(primary, cleanup)
    expected = cleanup[0] if cleanup_kind in ("budget", "interrupt") else primary
    assert selected is expected
    assert calls == []


def test_error_selection_preserves_protected_primary_and_first_cleanup():
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security import _journal_native_route as route

    primary = LLMBudgetExceededError("primary")
    later = KeyboardInterrupt("later")
    first = OSError("first")
    assert route._select_original_native_error(primary, [later]) is primary
    assert route._select_original_native_error(None, [first, ValueError("second")]) is first
    assert route._select_original_native_error(None, [first, later]) is later
    assert route._select_original_native_error(None, []) is None
