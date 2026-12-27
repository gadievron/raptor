"""Original main routing controls; no selected-owner success is mocked.

These isolate dispatch ordering. Genuine Linux CLI/native and Darwin record
behavior remain the responsibility of their existing integration controls.
"""
from pathlib import Path
import runpy
import sys

import pytest


@pytest.fixture
def entry(monkeypatch):
    monkeypatch.setenv("_RAPTOR_TRUSTED", "1")
    source = Path(__file__).resolve().parents[3] / "libexec/raptor-audit"
    namespace = runpy.run_path(str(source), run_name="record_platform_controls")
    main = namespace["main"]
    assert Path(main.__code__.co_filename).resolve() == source.resolve()
    return main, main.__globals__


def record_args(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["raptor-audit", "record", "--out", "/not-opened",
                                     "--file", "owned.c", "--function", "f", "--status", "clean"])


@pytest.mark.parametrize("lifetime", ["none", "empty"])
def test_darwin_unowned_record_uses_original_dispatch_before_bootstrap(entry, monkeypatch, lifetime):
    from contextlib import nullcontext
    from core.startup import journal_owner
    from core.startup._journal_initial_origin import original_journal_invocation
    main, globals_ = entry
    record_args(monkeypatch)
    observed = []

    def forbidden():
        raise AssertionError("Darwin unowned dispatch attempted Linux bootstrap")

    def dispatch(args, parser, **kwargs):
        observed.append((args.command, args.file, args.function, kwargs))
        return 17

    monkeypatch.setattr(journal_owner, "select_original_record_owner", forbidden)
    monkeypatch.setitem(globals_, "_dispatch_original_parsed_audit", dispatch)
    monkeypatch.setattr(sys, "platform", "darwin")
    with (nullcontext() if lifetime == "none" else original_journal_invocation()):
        assert main() == 17
    assert observed == [("record", "owned.c", "f", {})]


def test_darwin_incomplete_selection_refuses_without_unowned_dispatch(entry, monkeypatch):
    from core.startup._journal_initial_origin import (
        original_journal_invocation, _begin_original_selection, InitialJournalOriginRefused,
    )
    main, globals_ = entry
    record_args(monkeypatch)
    calls = []
    monkeypatch.setitem(globals_, "_dispatch_original_parsed_audit", lambda *a, **k: calls.append(True))
    monkeypatch.setattr(sys, "platform", "darwin")
    with original_journal_invocation():
        _begin_original_selection()  # Real incomplete owner; no account or key lookup.
        with pytest.raises(InitialJournalOriginRefused) as caught:
            main()
        assert str(caught.value) == "original initial selection did not publish"
    assert calls == []


def test_darwin_owning_selector_still_refuses_unsupported_before_account_access(monkeypatch):
    from core.config._journal_account_location import AccountLocationRefused
    from core.startup.journal_owner import select_original_record_owner
    from core.startup._journal_initial_origin import original_journal_invocation
    monkeypatch.setattr(sys, "platform", "darwin")
    with original_journal_invocation():
        with pytest.raises(AccountLocationRefused) as caught:
            select_original_record_owner()
        assert str(caught.value) == "local Linux account backend required"


@pytest.mark.parametrize("kind", ["ordinary", "budget", "raw"])
def test_linux_bootstrap_failure_never_uses_unowned_fallback(entry, monkeypatch, capsys, kind):
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.startup import journal_owner
    main, globals_ = entry
    record_args(monkeypatch)
    calls = []
    fault = {"ordinary": RuntimeError, "budget": LLMBudgetExceededError,
             "raw": KeyboardInterrupt}[kind]("owned stop")

    def bootstrap():
        calls.append("bootstrap")
        raise fault

    monkeypatch.setattr(journal_owner, "select_original_record_owner", bootstrap)
    monkeypatch.setitem(globals_, "_dispatch_original_parsed_audit", lambda *a, **k: calls.append("fallback"))
    monkeypatch.setattr(sys, "platform", "linux")
    if kind == "ordinary":
        assert main() == 1
        assert "owned stop" in capsys.readouterr().err
    else:
        with pytest.raises(type(fault)) as caught:
            main()
        assert caught.value is fault
    assert calls == ["bootstrap"]
