"""Inert negative original entry controls. No selected success mocks."""
import pytest


@pytest.mark.parametrize("selected", [False, True])
def test_direct_non_cli_call_cannot_authorize_record_or_touch_metadata(monkeypatch, selected):
    from core.startup import journal_owner
    from core.startup._journal_initial_origin import original_journal_invocation, _begin_original_selection
    from core.security import mac_key, _private_key_store as store

    events = []

    def forbidden(*args, **kwargs):
        events.append("metadata")
        raise AssertionError("non-CLI source must stop first")

    monkeypatch.setattr(store, "require_private_store_exclusions", forbidden)
    monkeypatch.setattr(mac_key, "_normal_register_models_configuration", forbidden)
    if selected:
        with original_journal_invocation():
            _begin_original_selection()  # Incomplete negative state, no account/key lookup.
            with pytest.raises(journal_owner.OriginalRecordPreconditionRefused):
                journal_owner.require_original_record_source_preconditions()
    else:
        with pytest.raises(journal_owner.OriginalRecordPreconditionRefused):
            journal_owner.require_original_record_source_preconditions()
    assert events == []
    assert mac_key._NORMAL_DENIAL_ACTIVE is None


@pytest.mark.parametrize("kind", ["budget", "policy"])
def test_required_classifier_terminal_is_not_fallback(monkeypatch, kind):
    # This documents the separately scoped required hunk; current source is
    # predicted FAIL, not a qualification of the helper or genuine CLI.
    from core.audit import evidence_grade
    from core.llm.budget_errors import LLMBudgetExceededError
    from core.security._journal_refusal import JournalProtectionRefused

    fault = LLMBudgetExceededError("own budget") if kind == "budget" else JournalProtectionRefused("own policy")
    calls = []

    def classifier(stamp):
        calls.append(stamp)
        raise fault

    monkeypatch.setattr(evidence_grade, "_channel_detection_classifier", lambda namespace: classifier)
    with pytest.raises(type(fault)) as captured:
        evidence_grade._is_detection_variant("joern:guard-dominance")
    assert captured.value is fault and calls == ["joern:guard-dominance"]
