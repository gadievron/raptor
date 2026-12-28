"""A stop that is no spent budget is an interruption, so the run can be resumed."""

from types import SimpleNamespace

import pytest

from core.audit.knowledge_resume_event_storage import ResumeStorageUncertain
from core.audit import binary_context, knowledge_resume_journal, orchestrator


@pytest.mark.parametrize("gap, cause", [
    ("attempt_usage_not_committed", "could not be saved or signed"),
    ("attempt_admission_not_committed", "could not be saved or signed"),
    ("attempt_recovery_write_failed", "could not be saved or signed"),
    ("prepared_usage_exceeded_reservation", "used more than was reserved"),
    ("recovered_budget_exhausted", None), (None, None)])
def test_a_stopped_budget_client_is_named(gap, cause):
    config = SimpleNamespace(llm_budget_client=SimpleNamespace(_attempt_recovery_gap=gap))
    result = orchestrator.OrchestratorResult()
    ended_by = result.terminated_by
    assert orchestrator._checkpoint_stop_booked(config, result) is (cause is not None)
    if cause is None:
        assert result.terminated_by == ended_by and not result.environment_fault
    else:
        assert result.terminated_by == "environment" and cause in result.environment_fault


@pytest.mark.parametrize("spent, ended_by", [(.5, "environment"), (1.0, "llm_budget_exceeded")])
def test_an_expensive_call_that_spends_the_budget_is_a_spent_budget(tmp_path, spent, ended_by):
    from time import monotonic
    client = SimpleNamespace(
        _attempt_recovery_gap="prepared_usage_exceeded_reservation",
        config=SimpleNamespace(max_cost_per_scan=1.0, enable_cost_tracking=True),
        reported_spend_usd=spent, provider_spend_usd=0.0,
        is_budget_exhausted=lambda **_: spent >= 1.0)
    config = orchestrator.OrchestratorConfig(tmp_path, tmp_path / "report", max_cost_usd=1.0)
    config.llm_budget_client = client
    result = orchestrator.OrchestratorResult()
    assert orchestrator._check_budget(config, monotonic(), result)
    assert result.terminated_by == ended_by


def test_a_decompiler_that_cannot_open_the_project_is_stopped(tmp_path, monkeypatch):
    from packages.ghidra import detect, server
    seen = []

    class Server:
        def __init__(self, project):
            self.start = lambda: seen.append("start")
            self.stop = lambda: seen.append("stop")

        def open(self):
            raise server.GhidraServerError("cannot open the project")
    project = tmp_path / "unit.gpr"
    project.write_bytes(b"")
    monkeypatch.setattr(detect, "pyghidra_available", lambda: True)
    monkeypatch.setattr(server, "GhidraServer", Server)
    monkeypatch.setattr("atexit.register", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(binary_context, "_SERVER_CACHE", {})
    assert binary_context._lazy_decompile(str(project), "main", None) is None
    assert binary_context._lazy_decompile(str(project), "main", None) is None
    assert seen == ["start", "stop"]  # Not left running, and not started again.


def test_the_first_cause_of_a_stopped_checkpoint_is_kept():
    journal = object.__new__(knowledge_resume_journal.OriginalJournal)
    journal._stopped, journal.stop_cause = False, ""
    for error in (OSError(28, "No space left on device", "/some/private/folder"),
                  ValueError("resume_new_admission_storage_uncertain")):
        assert journal._poisoned is (type(error) is ValueError)
        try:
            raise error
        except (OSError, ValueError):
            journal._poisoned = True
    assert journal._poisoned and journal.stop_cause == "No space left on device"


@pytest.mark.parametrize("error, shown", [
    (ValueError("resume_event_deadline"), "resume_event_deadline"),
    (ResumeStorageUncertain("resume_existing_mac_unavailable"),
     "resume_existing_mac_unavailable (a record could not be signed or checked)"),
    (RuntimeError("text of a record"), "RuntimeError"), (ValueError("text of a record"), "ValueError"),
    (None, "")])
def test_a_cause_shows_no_record_contents(error, shown):
    assert knowledge_resume_journal._describe(error) == shown
