"""Rejournal retirement tolerance answers only to an orchestrator-issued window.

The membership-only owner custody read in
original_published_input_identity_current is a grant: while active, the three
end-of-run liveness terms are waived. The grant must be bound to the actual
authorized callers through an opaque issued token — a writable config
attribute is not proof of issued authority.
"""
import threading
from weakref import ref

import pytest

from core.audit import orchestrator as orch
from core.audit import primary_review_input as primary
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.inventory import save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
def test_config_attribute_assignment_outside_window_grants_nothing(sdk_clients, tmp_path):
    # The pre-correction attack: a bare attribute write on the config
    # selected membership-only custody for every subsequent identity read.
    # The dataclass field no longer exists; a stray attribute grants nothing.
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = fixture.invoke_actual_processor(runtime, config, bundle)
        receipt, = receipts
        assert primary.original_published_input_identity_current(receipt, receipt.context)
        runtime._assessment_owners.close()
        assert not primary.original_published_input_identity_current(receipt, receipt.context)
        config._rejournal_retired_custody = True
        try:
            assert not primary.original_published_input_identity_current(receipt, receipt.context)
        finally:
            del config._rejournal_retired_custody


@pytest.mark.slow
def test_window_tolerance_is_config_and_thread_bound(sdk_clients, tmp_path):
    # With a window open for THIS config on THIS thread, the identity read
    # swaps to membership-only custody; any other thread or config still
    # gets the plain end-of-run denial. The row is injected directly to
    # simulate an orchestrator-opened window (genuine issuance is covered by
    # test_run_orchestrator_opens_window_for_the_pass_and_always_closes).
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, ctx, bundle):
        outcome, result, gap, receipts = fixture.invoke_actual_processor(runtime, config, bundle)
        receipt, = receipts
        runtime._assessment_owners.close()
        assert not primary.original_published_input_identity_current(receipt, receipt.context)
        token = object()
        primary._REJOURNAL_CUSTODY_WINDOWS[id(config)] = (
            ref(config), token, threading.get_ident())
        try:
            assert primary._retired_custody_window_active(config)
            assert primary.original_published_input_identity_current(receipt, receipt.context)
            seen = []
            worker = threading.Thread(target=lambda: seen.append(
                primary.original_published_input_identity_current(receipt, receipt.context)))
            worker.start()
            worker.join()
            assert seen == [False]
            other = orch.OrchestratorConfig(target_path=config.target_path,
                                            out_dir=config.out_dir)
            assert not primary._retired_custody_window_active(other)
        finally:
            del primary._REJOURNAL_CUSTODY_WINDOWS[id(config)]
        assert not primary.original_published_input_identity_current(receipt, receipt.context)


def test_open_refused_for_unanchored_callers(tmp_path):
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / 'out')
    with pytest.raises(ValueError, match='rejournal_retired_custody_not_original_caller'):
        primary.open_retired_custody_window(config)
    # A forged module-level frame executing WITH the real orchestrator
    # globals still refuses: caller proof is code-object identity, never a
    # name or a globals lookup.
    code = compile("primary.open_retired_custody_window(config)", '<forged>', 'exec')
    with pytest.raises(ValueError, match='rejournal_retired_custody_not_original_caller'):
        exec(code, vars(orch), {'primary': primary, 'config': config})
    assert primary._REJOURNAL_CUSTODY_WINDOWS == {}
    # The anchor is single-shot: a re-anchor attempt refuses even with the
    # genuine code objects.
    with pytest.raises(ValueError, match='rejournal_custody_anchor_refused'):
        primary.anchor_rejournal_custody_callers(
            (orch._run_audit_body.__code__, orch._sigterm_salvage.__code__))


def test_close_refuses_wrong_token_wrong_config_and_double_close(tmp_path):
    config = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / 'out')
    token = object()
    primary._REJOURNAL_CUSTODY_WINDOWS[id(config)] = (
        ref(config), token, threading.get_ident())
    try:
        with pytest.raises(ValueError, match='rejournal_retired_custody_close_refused'):
            primary.close_retired_custody_window(config, object())
        other = orch.OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / 'other')
        with pytest.raises(ValueError, match='rejournal_retired_custody_close_refused'):
            primary.close_retired_custody_window(other, token)
        assert id(config) in primary._REJOURNAL_CUSTODY_WINDOWS
        primary.close_retired_custody_window(config, token)
    finally:
        primary._REJOURNAL_CUSTODY_WINDOWS.pop(id(config), None)
    assert primary._REJOURNAL_CUSTODY_WINDOWS == {}
    with pytest.raises(ValueError, match='rejournal_retired_custody_close_refused'):
        primary.close_retired_custody_window(config, token)


@pytest.mark.slow
@pytest.mark.parametrize('pass_raises', [False, True], ids=['legitimate', 'pass-failure'])
def test_run_orchestrator_opens_window_for_the_pass_and_always_closes(
        tmp_path, monkeypatch, pass_raises):
    # The genuine call site: the window is open exactly while the rejournal
    # pass runs (on the calling thread), and the finally closes it even when
    # the pass itself fails — the run still completes either way.
    target, out = tmp_path / 'target', tmp_path / 'out'
    target.mkdir()
    (target / 'unit.c').write_text('int f(int x) { return x + 1; }\n')
    save_checklist(out, {'target_path': str(target), 'files': [{'path': 'unit.c', 'language': 'c',
        'items': [{'name': 'f', 'kind': 'function', 'line_start': 1, 'line_end': 1}]}]})
    seen = []
    genuine = orch._rejournal_final_statuses

    def observing(result, config):
        seen.append(primary._retired_custody_window_active(config))
        if pass_raises:
            raise RuntimeError('owned rejournal pass failure')
        return genuine(result, config)

    monkeypatch.setattr(orch, '_rejournal_final_statuses', observing)

    def review(gap, config):
        return orch.ReviewOutcome(gap['file'], gap.get('name') or gap.get('function', 'f'),
                                  'clean', 'Owned clean verdict', line=gap.get('line_start', 1))

    config = orch.OrchestratorConfig(target_path=target, out_dir=out,
        resume=False, max_workers=1, batch_sloc_threshold=0, prefilter=False,
        prefilter_skip=False, triage=False, vendored_triage=False,
        validate=False, sweep_validate_findings=False, deepen_suspicious=False,
        clean_check=False, adversarial=False, enable_session_context=False,
        propagate_constraints=False, on_demand_synthesis=False, open_discovery=False,
        joern_overrides={'enabled': False}, no_binary_oracle=True,
        iris=False, sage_recall=False, domain_model_import=False,
        dynamic_validation=False, library_replay=False, cross_run_import=False,
        annotations_read=False)
    result = orch.run_orchestrator(config, review)
    assert seen == [True]
    assert primary._REJOURNAL_CUSTODY_WINDOWS == {}
    assert result.terminated_by == 'complete'
    assert result.reviewed == 1
