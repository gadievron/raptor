"""Inert original context bridge controls; no selected success authority.

Admit separately after exact product adoption. No helper/target/fork/probe is
executed by these shape and early negative controls. Genuine selected positive
belongs to the existing two-UID private-root native fixture, not a mock here.
"""
import pytest

from core.security.tests.test_original_native_route_controls import (
    finite_unowned_state as finite_unowned_state,
)


def original_options():
    from core.sandbox import context

    entry = context.run
    names = entry.__code__.co_varnames[:entry.__code__.co_argcount]
    options = dict(zip(names[-len(entry.__defaults__):], entry.__defaults__))
    options.update(cmd=["never-launched"], kwargs={}, target="/own-target",
                   output="/own-output", block_network=True, profile="full",
                   restrict_reads=True, readable_paths=["/own-target"])
    return options


@pytest.mark.parametrize("name,value", [
    ("block_network", False), ("restrict_reads", False), ("profile", "none"),
    ("target", None), ("output", None), ("disabled", True), ("rootfs", "/image"),
    ("use_egress_proxy", True), ("audit", True), ("observe", True),
    ("sanitise_host_fingerprint", True), ("etc_overlay", {"x": "y"}),
    ("fake_home", True), ("readable_paths", []),
    ("kwargs", {"preexec_fn": lambda: None}),
    ("kwargs", {"_execution_input_owner": object()}),
    ("kwargs", {"pass_fds_declared": [3]}),
    ("kwargs", {"strict_env": False}), ("kwargs", {"strict_env": None}),
    ("kwargs", {"require_fresh_procfs": False}), ("kwargs", {"require_fresh_procfs": None}),
])
def test_unsupported_preparation_options_have_no_authority(name, value):
    from core.security import _journal_native_route as route

    assert route._PREPARATION.get() is None
    options = original_options()
    options[name] = value
    with pytest.raises(route.OriginalJournalExecutionUnsupported):
        route._validate_original_context_options(options)
    assert route._PREPARATION.get() is None


@pytest.mark.parametrize("required", [
    {}, {"strict_env": True}, {"require_fresh_procfs": True},
    {"strict_env": True, "require_fresh_procfs": True},
])
def test_supported_shape_alone_does_not_create_preparation_or_epoch(required):
    from core.security import mac_key, _journal_native_route as route

    options = original_options()
    options["kwargs"] = required
    route._validate_original_context_options(options)
    assert route._PREPARATION.get() is None
    assert route._ROUTE.get() is None
    assert mac_key._NORMAL_DENIAL_ACTIVE is None


@pytest.mark.parametrize("helper", [
    "enter_original_context_one_shot", "enter_original_context_construction",
    "enter_original_context_call", "enter_original_context_native_dispatch",
    "enter_original_context_floor_dispatch", "enter_original_context_floor_execution",
])
def test_incomplete_original_selection_cannot_enter_any_phase(helper):
    from core.security import _journal_native_route as route
    from core.security._journal_refusal import JournalProtectionRefused
    from core.startup._journal_initial_origin import original_journal_invocation, _begin_original_selection

    with original_journal_invocation():
        _begin_original_selection()  # Original negative state, no account/key lookup.
        with pytest.raises(JournalProtectionRefused):
            getattr(route, helper)()
    assert route._PREPARATION.get() is None and route._ROUTE.get() is None


def test_real_source_code_lookup_is_mechanical_only():
    from core.sandbox import context
    from core.security import _journal_native_route as route

    assert route._context_code("sandbox") is context.sandbox.__wrapped__.__code__
    assert route._context_code("sandbox.<locals>.run").co_name == "run"
    assert route._context_code("sandbox.<locals>.run.<locals>._run_spawn_backend").co_name == "_run_spawn_backend"
    assert route._context_code("sandbox.<locals>.run.<locals>._dispatch_floor_check").co_name == "_dispatch_floor_check"
    primary = route._context_primary_native_code()
    run = route._context_code("sandbox.<locals>.run")
    assert primary in run.co_consts
    assert primary.co_name == "<lambda>"
    assert primary.co_freevars == ("_run_spawn_backend", "_spawn_without_mount")
    assert route._PREPARATION.get() is None


@pytest.mark.parametrize("kind", ["ordinary", "budget", "interrupt"])
def test_unowned_public_entry_preserves_original_preparation_error(monkeypatch, kind):
    from core.sandbox import context
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security import _journal_native_route as route

    fault = (RuntimeError("own diagnostic") if kind == "ordinary" else
             LLMBudgetExceededError("own budget") if kind == "budget" else KeyboardInterrupt())
    events = []

    class Output:
        def fileno(self):
            events.append("fileno")
            raise fault

    def forbidden(*args, **kwargs):
        events.append("later probe")
        raise AssertionError("must stop before context resources")

    for name in ("check_net_available", "check_mount_available", "check_landlock_available"):
        monkeypatch.setattr(context, name, forbidden)
    with pytest.raises(type(fault)) as captured:
        context.run(["never-launched"], stdout=Output())
    assert captured.value is fault
    assert events == ["fileno"]
    assert route._PREPARATION.get() is None and route._ROUTE.get() is None


@pytest.mark.parametrize("name,value", [
    ("_cli_sandbox_profile", "none"), ("_cli_sandbox_disabled", True),
    ("_cli_sandbox_audit", True), ("_cli_sandbox_audit_verbose", True),
    ("_cli_sandbox_readable_paths", ["/"]), ("_cli_sandbox_tool_paths", ["/tool"]),
])
def test_unsupported_ambient_preparation_refuses_before_epoch(monkeypatch, name, value):
    from core.sandbox import context
    from core.security import mac_key, _journal_native_route as route

    monkeypatch.setattr(context.state, name, value)
    with pytest.raises(route.OriginalJournalExecutionUnsupported):
        route._validate_original_context_options(original_options())
    assert route._PREPARATION.get() is None and mac_key._NORMAL_DENIAL_ACTIVE is None


def test_original_primary_lambda_identity_excludes_existing_retry_constants():
    from core.security import _journal_native_route as route

    run = route._context_code("sandbox.<locals>.run")
    candidates = [code for code in run.co_consts
                  if hasattr(code, "co_freevars") and code.co_name == "<lambda>"
                  and code.co_freevars == ("_run_spawn_backend", "_spawn_without_mount")]
    # Current original source includes the NPROC retry shape. These code
    # objects can have matching semantics and still are NOT primary authority.
    assert len(candidates) >= 2
    primary = route._context_primary_native_code()
    assert primary is candidates[0]
    assert all(candidate is not primary for candidate in candidates[1:])
    assert primary.co_firstlineno < min(candidate.co_firstlineno for candidate in candidates[1:])
    assert route._PREPARATION.get() is None and route._ROUTE.get() is None
