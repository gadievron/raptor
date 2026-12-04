"""Actual native owner epochs: optional zero-call refusal versus ambiguous debit.

Only ancillary IHV DATA is supplied by a test callback. Original native review,
SDK, unit lease, owner registry issuer, debit CAS, writer and ACK remain real.
"""
from pathlib import Path
from uuid import uuid4

import pytest

from core.audit import orchestrator as orch
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit.knowledge_calls import KnowledgeCallRefused, observed_client
from core.audit.knowledge_resume_runtime_hooks import original_controller
from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
from core.audit.tests.conftest import (
    _isolated_mac_keys as _isolated_mac_keys,
    _isolated_scorecard_sidecar as _isolated_scorecard_sidecar,
    _reset_llm_egress_state as _reset_llm_egress_state,
)
from core.audit.tests.test_original_ordinary_source_producer import (
    SOURCE_ONLY_REVIEW_SCHEMA, _reading_response, make_original_source_review,
    original_native_case,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    actual_row, closed_optional_metadata as closed_optional_metadata,
    invoke_actual_processor,
)
from core.coverage.ordinary_commit import KEY, row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

KEY_UNIT = ('unit.py', 'caller', 3)


@pytest.fixture(autouse=True)
def _actual_source_root_environment(monkeypatch):
    # External preimage collection does not inherit Source/conftest.py.
    # Mirror its actual-worktree RAPTOR_DIR ownership; maintained audit fixtures
    # above own MAC keys, scorecard and egress state under fresh test scratch.
    monkeypatch.setenv('RAPTOR_DIR', str(Path(orch.__file__).resolve().parents[2]))


def _wal(config):
    return {p.name: p.read_bytes() for p in config.out_dir.glob('.knowledge-resume*.delta.*.jsonl')}


def _auxiliary(bundle, source):
    return observed_client(bundle.client, purpose='synthesis').generate_structured(
        prompt=source, schema=SOURCE_ONLY_REVIEW_SCHEMA,
        system_prompt='Inspect only supplied source; return the bounded source-test JSON.',
    )


@pytest.mark.slow
def test_primary_then_zero_call_auxiliary_denial_keeps_real_refinement_and_ack(
        sdk_clients, tmp_path, monkeypatch):
    with original_native_case(sdk_clients, tmp_path, token_cap=300000) as (runtime, config, _ctx, bundle):
        snapshots = []

        def optional_verification(outcome, _config, _result, **_kwargs):
            assert _config is config and runtime._assessment_owners.current[KEY_UNIT] is not None
            controller = original_controller(runtime)
            before = (_wal(config), runtime._calls[KEY_UNIT], len(bundle.state['requests']),
                      dict(controller.state.floor(KEY_UNIT)))
            with pytest.raises(KnowledgeCallRefused):
                _auxiliary(bundle, 'def caller():\n    return foo_t()\n')
            # A known-zero optional denial must not poison a later real review.
            assert _wal(config) == before[0]
            assert runtime._calls[KEY_UNIT] == before[1] == 1
            assert len(bundle.state['requests']) == before[2] == 1
            assert controller.state.floor(KEY_UNIT) == before[3]
            assert KEY_UNIT not in runtime._unknown_calls
            assert bundle.client._attempt_reservation_store.pending() == []
            snapshots.append(before[1])
            return outcome

        monkeypatch.setattr(orch, '_verify_hypotheses_immediate', optional_verification)

        def configure(config, _shared, _gap):
            config.immediate_verify = True
            config.max_refinements = 1

        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle, statuses=('suspicious', 'finding'), configure=configure)
            assert snapshots == [1]
            assert len(receipts) == len(bundle.state['requests']) == 2
            assert receipts[0].owner is not receipts[1].owner
            assert receipts[1].owner.generation > receipts[0].owner.generation
            assert runtime._calls[KEY_UNIT] == 2 and KEY_UNIT not in runtime._unknown_calls
            row = actual_row(config)
            assert row_admitted(row, out_dir=config.out_dir)
            assert row.review_claims[KEY]['disposition'] == 'actual-original-refinement-merge'
            assert row.review_claims[KEY]['accounting_complete'] is True
            assert len(row.review_claims[KEY]['contributors']) == 2
            assert row.review_claims[KEY]['new_spend_usd'] == pytest.approx(bundle.client.reported_spend_usd)
            completion = primary._require_completion_or_publication(outcome)
            assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
            assert result.outcomes == [outcome]
            assert bundle.client._attempt_reservation_store.pending() == []


def _establish_owner(runtime, config, ctx, bundle):
    bundle.state['transform'] = _reading_response
    review = runtime.wrap_primary_source_review(make_original_source_review(bundle.client))
    runtime.wrap_unit(lambda _gap: review(ctx, config))(
        {'file': 'unit.py', 'name': 'caller', 'line_start': 3})
    owner = runtime._assessment_owners.current[KEY_UNIT]
    assert owner is not None and runtime._calls[KEY_UNIT] == 1
    return owner


@pytest.mark.slow
@pytest.mark.parametrize('when', ['before-debit', 'after-wal'], ids=['foreign-generation-known-zero', 'post-wal-drift-stays-unknown'])
def test_actual_foreign_owner_replacement_does_not_gain_auxiliary_admission(
        sdk_clients, tmp_path, when):
    with original_native_case(sdk_clients, tmp_path, token_cap=300000) as (runtime, config, ctx, bundle):
        original = _establish_owner(runtime, config, ctx, bundle)
        controller = original_controller(runtime)
        changed = []

        def replace_owner():
            # Use the real registry issuer; no fake owner/lease or direct map writes.
            origin = runtime._origin(ctx)
            foreign = runtime._assessment_owners.begin(origin, uuid4().hex, config)
            assert foreign is not None and foreign is not original
            assert foreign.generation > original.generation and foreign.attempt_id != original.attempt_id
            changed.append(foreign)

        def unit(_gap):
            assert runtime._current_issued_unit(KEY_UNIT) is not None
            before = _wal(config)
            if when == 'before-debit':
                replace_owner()
                with pytest.raises(KnowledgeCallRefused):
                    _auxiliary(bundle, ctx['source'])
                assert _wal(config) == before
                assert KEY_UNIT not in runtime._unknown_calls
                assert runtime._calls[KEY_UNIT] == 1
            else:
                code = type(controller).prepare_unit_debit.__code__

                def after_reserved(frame, event, returned):
                    if event == 'return' and returned is not None and not changed:
                        assert frame.f_locals['self'] is controller
                        assert _wal(config) != before
                        replace_owner()

                observer = TargetedFrameObserver(after_reserved, ((code, {'return'}),))
                observer.start()
                try:
                    with pytest.raises(KnowledgeCallRefused):
                        _auxiliary(bundle, ctx['source'])
                finally:
                    observer.close()
                assert _wal(config) != before
                assert KEY_UNIT in runtime._unknown_calls
                assert runtime._calls[KEY_UNIT] == 1
                assert not controller._pending_unit_debits and not controller._committed_unit_debits
            assert len(changed) == 1 and len(bundle.state['requests']) == 1
            assert bundle.client._attempt_reservation_store.pending() == []

        runtime.wrap_unit(unit)({'file': 'unit.py', 'name': 'caller', 'line_start': 3})


def test_opaque_review_does_not_gain_a_known_original_client_count(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=300000) as (runtime, config, ctx, bundle):
        bundle.state['transform'] = _reading_response
        original = make_original_source_review(bundle.client)

        def opaque(context, cfg):
            return original(context, cfg)

        selected = runtime.wrap_primary_source_review(opaque)
        with pytest.raises((KnowledgeCallRefused, ValueError)):
            runtime.wrap_unit(lambda _gap: selected(ctx, config))(
                {'file': 'unit.py', 'name': 'caller', 'line_start': 3})
        assert KEY_UNIT in runtime._unknown_calls
        assert bundle.state['requests'] == []
        assert bundle.client._attempt_reservation_store.pending() == []
