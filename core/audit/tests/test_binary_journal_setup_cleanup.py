"""Synthetic setup faults preserve binary fixture cleanup and error priority."""

from types import SimpleNamespace

import pytest

from core.audit.tests import test_binary_journal_binding as subject
from core.llm.budget_errors import LLMBudgetExceededError


@pytest.mark.usefixtures("_owned_audit_key_metadata")
@pytest.mark.parametrize(("review_fault", "close_fault"), [
    pytest.param("ordinary", None, id="ordinary-clean-close"),
    pytest.param("budget", "ordinary", id="budget-ordinary-close"),
    pytest.param("interrupt", "ordinary", id="interrupt-ordinary-close"),
    pytest.param("ordinary", "interrupt", id="ordinary-interrupt-close"),
    pytest.param("ordinary", "ordinary", id="ordinary-ordinary-close"),
    pytest.param("budget", "interrupt", id="budget-interrupt-close"),
    pytest.param("assertion", None, id="setup-assertion-clean-close"),
])
def test_setup_failure_closes_runtime_and_preserves_fault_priority(
    tmp_path, monkeypatch, review_fault, close_fault,
):
    faults = {
        "ordinary": ValueError("scripted setup failure"),
        "budget": LLMBudgetExceededError("scripted setup budget stop"),
        "interrupt": KeyboardInterrupt("scripted setup interruption"),
    }
    primary = faults.get(review_fault)
    # Use distinct exception objects when the two faults have the same type.
    cleanup = (KeyboardInterrupt("scripted close interruption")
               if close_fault == "interrupt" else ValueError("scripted close failure")
               if close_fault == "ordinary" else None)
    close_calls = []

    class SetupFaultRuntime:
        def wrap_review(self, reviewer):
            def invoke(*args, **kwargs):
                if primary is not None:
                    raise primary
                # The original call-count assertion fails before fixture yield.
                return SimpleNamespace(status="clean")
            return invoke

        def close(self, reason):
            close_calls.append(reason)
            if cleanup is not None:
                raise cleanup

    runtime = SetupFaultRuntime()
    monkeypatch.setattr(subject, "AuditKnowledgeRuntime", lambda *a, **k: runtime)
    original = subject.owned_binary_review.__wrapped__(tmp_path, None)
    protected = isinstance(primary, (LLMBudgetExceededError, KeyboardInterrupt))
    expected = primary if protected or cleanup is None else cleanup
    expected_type = type(expected) if expected is not None else AssertionError
    with pytest.raises(expected_type) as caught:
        next(original)
    if expected is not None:
        assert caught.value is expected
    assert close_calls == ["test_complete"]
