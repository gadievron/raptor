"""An audit that cannot save its cost record stops with a fault, not "budget exhausted"."""

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from core.audit import orchestrator as orch
from core.audit.tests.test_admitted_study_drain_budget import _generate, poll

pytest_plugins = ("core.llm.tests.test_prepared_attempt_reservation",)


def _announced(result):
    said = []
    orch._announce_budget_stop(
        result, SimpleNamespace(completed=0, repass_completed=0),
        type("Graph", (), {"pending": 3, "__len__": lambda self: 3})(),
        lambda index, total, outcome: said.append(outcome.body))
    return said[0]


def test_an_unsigned_cost_record_is_a_fault_and_not_a_budget_stop(sdk_clients, tmp_path, monkeypatch):
    from core.run import resume_state_provenance
    from core.security.mac_key import ExistingKeyRefused

    bundle = sdk_clients(run_dir=tmp_path / "run", cap=5, token_cap=30000)

    def refused(*args, **kwargs):
        raise ExistingKeyRefused("custom key reader requires verified child retirement")

    monkeypatch.setattr(resume_state_provenance, "stamp_spend_floor", refused)
    _generate(bundle)  # The paid answer is kept.
    assert bundle.client._attempt_recovery_gap == "attempt_usage_not_committed"
    with pytest.raises(Exception, match="attempt accounting"):
        _generate(bundle)  # Still no spending on an incomplete record.
    assert len(bundle.state["requests"]) == 1

    stopped, result = poll(bundle, tmp_path)
    assert stopped and result.terminated_by == "environment"
    assert "could not be saved or signed" in result.environment_fault
    message = _announced(result)
    assert "budget exhausted" not in message and "could not be saved or signed" in message
    assert "limit" not in message  # The last call may have reached one as well.


def test_a_first_record_that_cannot_be_written_is_a_fault(sdk_clients, tmp_path, monkeypatch):
    from core.audit import attempt_reservations

    bundle = sdk_clients(run_dir=tmp_path / "run", cap=5, token_cap=30000)

    def full(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(attempt_reservations, "_append_jsonl_bytes", full)
    for _call in range(2):
        with pytest.raises(Exception):
            _generate(bundle)
    assert bundle.state["requests"] == []  # Nothing was sent, so nothing was spent.

    stopped, result = poll(bundle, tmp_path)
    assert stopped and result.terminated_by == "environment"
    assert "could not be saved or signed" in _announced(result)


@pytest.mark.parametrize("gap", sorted(orch._UNSAVED_COST_RECORDS))
def test_every_failed_write_of_the_store_is_a_fault(gap):
    config = SimpleNamespace(llm_budget_client=SimpleNamespace(_attempt_recovery_gap=gap))
    result = SimpleNamespace(terminated_by="llm_budget_exceeded", environment_fault="")
    assert orch._environment_stop_booked(config, result)
    assert result.terminated_by == "environment" and gap in result.environment_fault


def test_the_executors_budget_stop_names_the_fault_and_sigterm_stays():
    config = SimpleNamespace(
        llm_budget_client=SimpleNamespace(_attempt_recovery_gap="attempt_usage_not_committed"))
    for before, after in (("llm_budget_exceeded", "environment"), ("complete", "environment"),
                          ("sigterm", "sigterm")):
        result = SimpleNamespace(terminated_by=before, environment_fault="")
        said = []
        orch._conclude_executor_budget_stop(
            config, result, SimpleNamespace(completed=0, repass_completed=0),
            type("Graph", (), {"pending": 3, "__len__": lambda self: 3})(),
            lambda index, total, outcome: said.append(outcome.body))
        assert result.terminated_by == after
        if after == "sigterm":
            assert said == []
        else:
            assert "budget exhausted" not in said[0] and "could not be saved or signed" in said[0]


class _HistoryResult(SimpleNamespace):
    def __init__(self):
        super().__init__(_lock=nullcontext(), processing_limitations=[])


@pytest.mark.parametrize("gap", [None, "attempt_usage_not_committed"])
def test_a_lost_history_row_ends_the_run_unless_the_fault_is_already_known(
        monkeypatch, tmp_path, gap):
    """The report and the resume command must still come after a known fault."""
    from core.audit.review_availability import AUDIT_HISTORY_INCOMPLETE

    def unwritable(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(orch, "append_audit_log", unwritable)
    config = SimpleNamespace(
        out_dir=tmp_path, llm_budget_client=SimpleNamespace(_attempt_recovery_gap=gap))
    result = _HistoryResult()
    if gap is None:
        with pytest.raises(PermissionError):
            orch._append_post_loop_event(config, result, {"action": "x"})
        assert result.processing_limitations == []
        return
    orch._append_post_loop_event(config, result, {"action": "x"})
    orch._append_post_loop_event(config, result, {"action": "y"})
    assert result.processing_limitations == [AUDIT_HISTORY_INCOMPLETE]


def test_a_real_budget_stop_keeps_its_name_and_message():
    for gap in (None, "prepared_usage_exceeded_reservation"):
        config = SimpleNamespace(llm_budget_client=SimpleNamespace(_attempt_recovery_gap=gap))
        result = SimpleNamespace(terminated_by="llm_budget_exceeded", environment_fault="")
        assert orch._environment_stop_booked(config, result) is False
        assert result.terminated_by == "llm_budget_exceeded"
        assert _announced(result).startswith("budget exhausted after 0/3 reviews")
