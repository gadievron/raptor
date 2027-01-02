"""UNRUN actual source-study failure DATA and private receipt controls."""
import pytest
from core.audit.tests.test_original_study_panel_continuation_sdk import (
    test_original_study_answer_reaches_reserved_native_panel_and_report as _exercise,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('semantic_cap', [None, 2], ids=['physical-only','semantic2'])
@pytest.mark.parametrize('variant', ['no-ACK-postprocess-cancel','budget-after-ACK',
    'clean-budget-after-ACK','task-budget-context','schema-budget-text',
    'receipt-copy','before-issue-copy','retention-secondary-cancel','persistence-cancel',
    'close-selected-cell','close-namespace','post-reader-prior-mutation'])
def test_actual_original_study_failure_keeps_history_and_terminal(
        tmp_path,monkeypatch,sdk_clients,semantic_cap,variant):
    fault=('changed-status' if variant=='clean-budget-after-ACK' else
        None if variant in ('budget-after-ACK','task-budget-context','schema-budget-text') else
        'postprocess-cancel')
    _exercise(tmp_path,monkeypatch,sdk_clients,semantic_cap,fault,failure_variant=variant)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('semantic_cap', [None, 2], ids=['physical-only','semantic2'])
@pytest.mark.parametrize('variant', ['counterfeit-fail','counterfeit-complete','unrelated-publication','reference-only',
    'config-model-final','semantic-policy-final'])
def test_original_study_does_not_revoke_real_width_or_block_other_publication(
        tmp_path,monkeypatch,sdk_clients,semantic_cap,variant):
    _exercise(tmp_path,monkeypatch,sdk_clients,semantic_cap,None,control_variant=variant)


@pytest.mark.parametrize('terminal', ['complete','fail','close'])
def test_raw_original_reservation_preserves_width_until_real_terminal(tmp_path,terminal):
    # Compatibility control only; the actual native SDK study positives above
    # remain the source/admission/completion/publication qualification.
    from copy import copy
    from core.audit.tests.test_knowledge_runtime_coordinator import _runtime
    runtime,ctx=_runtime(tmp_path,max_model_calls=18)
    try:
        reservation,=runtime.ready_continuations(admission=lambda:True,required_calls=2)
        key=runtime._key(reservation.origin)
        cycle=runtime._cycles[key]
        assert runtime._active_units[key] is reservation and cycle.started==1
        assert runtime.fail(copy(reservation),'counterfeit') is False
        assert runtime.complete(copy(reservation),ctx) is False
        assert runtime._active_units[key] is reservation and cycle.started==1
        if terminal=='complete':assert runtime.complete(reservation,ctx)
        elif terminal=='fail':assert runtime.fail(reservation,'actual terminal')
        else:runtime.close('actual terminal')
        assert not runtime._active and not runtime._active_units
        assert cycle.started==1 and runtime._calls.get(key,0)==0
    finally:runtime.close('control complete')
