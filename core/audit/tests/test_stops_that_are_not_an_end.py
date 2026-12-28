"""A stop that is no spent budget is an interruption, so the run can be resumed."""

from types import SimpleNamespace

import pytest

from core.audit import binary_context, orchestrator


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
