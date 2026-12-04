"""Genuine original two-SDK scalar refusal retains historical DATA only."""
import copy
import json

import pytest

from core.audit.tests.test_caller_review_continuation import (
    test_normal_audit_reviews_related_code_and_retains_original_assessment as actual_caller_case,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.audit import ordinary_generation_transition as generation
from core.audit import ordinary_primary_publication as g
from core.audit.primary_review_input import SourceFoundationUnavailable


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['observe', 'prior-body', 'copied-marker', 'signed-row', 'journal-signature', 'sealed-source'])
def test_original_scalar_refusal_history_requires_original_prior_and_signed_binding(
        tmp_path, monkeypatch, sdk_clients, fault):
    injected = []
    bundles = []
    restores = []

    def actual_clients(**kwargs):
        bundle = sdk_clients(**kwargs)
        bundles.append(bundle)
        return bundle

    def probe(frame, marker):
        assert not injected
        data = frame.f_locals['data']
        prior = data['prior']
        original_generation = frame.f_locals['generation']
        sealed = frame.f_locals['sealed']
        assert g._ticket(prior) is generation._record_field(sealed, 'ticket')
        # The old owner is already retired while the real run is still open.
        with pytest.raises(SourceFoundationUnavailable):
            g.require_original_completion_or_publication(prior)
        assert generation._record_field(original_generation, 'refusal') is marker
        declaration = generation._record_field(original_generation, 'declaration')
        assert type(declaration) is generation._ChildDeclaration
        assert generation._record_field(declaration, 'generation') is original_generation
        assert generation._record_field(original_generation, 'kind') == 'scalar-continuation'
        if fault == 'prior-body':
            restores.append(('attribute', prior, 'body', prior.body))
            prior.body += ' changed original historical body'
        elif fault == 'copied-marker':
            restores.append(('attribute', original_generation, 'refusal', marker))
            object.__setattr__(original_generation, 'refusal', copy.copy(marker))
        elif fault == 'signed-row':
            dependency = generation._record_field(sealed, 'commit_dependency')
            restores.append(('mapping', dependency, 'row_sha256', dependency['row_sha256']))
            dependency['row_sha256'] = '0' * 64
        elif fault == 'journal-signature':
            path = data['config'].out_dir / 'review-journal.jsonl'
            original_bytes = path.read_bytes()
            restores.append(('file', path, None, original_bytes))
            rows = [json.loads(line) for line in original_bytes.decode().splitlines()]
            assert len(rows) == 1 and type(rows[0]['integrity']) is str
            rows[0]['integrity'] = '0' * 64
            path.write_text(json.dumps(rows[0]) + '\n')
        elif fault == 'sealed-source':
            source = generation._record_field(sealed, 'source')
            restores.append(('attribute', sealed, 'source', source))
            object.__setattr__(sealed, 'source', (*source[:2], '0' * 64, *source[3:]))
        injected.append(fault)

    try:
        if fault == 'observe':
            actual_caller_case(tmp_path, monkeypatch, actual_clients, True, 'clean', _history_probe=probe)
        else:
            with pytest.raises((ValueError, SourceFoundationUnavailable)) as refusal:
                actual_caller_case(tmp_path, monkeypatch, actual_clients, True, 'clean', _history_probe=probe)
            message = str(refusal.value)
            assert (message.startswith('ordinary_scalar_history_')
                    or message == 'original_ordinary_G_completion_or_publication_unavailable'
                    or message == 'original_scalar_prior_canonical_material_changed')
    finally:
        try:
            assert injected == [fault], 'one fault only after actual original refusal issuance'
        finally:
            for kind, target, key, original in reversed(restores):
                if kind == 'attribute':
                    object.__setattr__(target, key, original)
                elif kind == 'mapping':
                    target[key] = original
                else:
                    target.write_bytes(original)
    assert len(bundles) == 1
    paid = bundles[0].client._attempt_reservation_store.reported()
    assert len(paid) == len(bundles[0].state['requests']) == 2
    assert bundles[0].client._attempt_reservation_store.pending() == []
    assert all(row['work_id'].startswith('review:') for row in paid)
    assert bundles[0].client.reported_spend_usd == pytest.approx(sum(row['cost_usd'] for row in paid))


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['states-key', 'seals-key', 'descriptor-key'])
def test_original_scalar_history_rejects_last_reader_foreign_keys_before_equality(
        tmp_path, monkeypatch, sdk_clients, fault):
    callbacks = []
    injected = []
    cleanups = []
    enabled = [False]

    class ForeignKey:
        def __init__(self, code):
            self.code = code

        def __hash__(self):
            return self.code

        def __eq__(self, other):
            # Fixture insertion must traverse an existing hash bucket; only
            # production reads after insertion are the callback-zero oracle.
            if enabled[0]:
                callbacks.append('foreign equality')
                raise AssertionError('foreign equality before original history refusal')
            return False

    def probe(frame):
        if injected:
            return
        if fault == 'states-key':
            table = generation._STATES
            original = frame.f_locals['generation']
            key = ForeignKey(hash(id(original)))
        elif fault == 'seals-key':
            table = generation._SEALS
            original = frame.f_locals['sealed']
            key = ForeignKey(hash(id(original)))
        else:
            table = frame.f_locals['row_descriptor']
            assert type(table) is dict and type(table['commit_id']) is str
            key = ForeignKey(hash('commit_id'))
        dict.__setitem__(table, key, None)
        cleanups.append((table, key))
        injected.append(fault)
        enabled[0] = True

    try:
        with pytest.raises(ValueError, match='ordinary_scalar_history_.*keys_changed'):
            actual_caller_case(tmp_path, monkeypatch, sdk_clients, True, 'clean',
                               _history_read_probe=probe)
    finally:
        try:
            assert injected == [fault]
            assert callbacks == []
        finally:
            enabled[0] = False
            for table, key in cleanups:
                dict.pop(table, key, None)


@pytest.mark.slow
@pytest.mark.parametrize('endpoint', ['refusal-helper', 'marker-issuer'])
def test_original_scalar_history_joint_live_alias_and_profile_cannot_replace_pre_sdk_endpoint(
        tmp_path, monkeypatch, sdk_clients, caplog, endpoint):
    from core.audit import original_source_continuation as scalar
    from core.audit import orchestrator as orch
    owned_patch = pytest.MonkeyPatch()
    original_guard_code = (scalar.retain_original_scalar_refusal.__code__ if endpoint == 'marker-issuer'
                           else orch._re_review_study_enriched.__code__)
    callbacks = []
    injected = []

    def foreign(*args, **kwargs):
        callbacks.append('foreign endpoint')
        raise AssertionError('foreign historical endpoint executed')

    def wire_probe():
        assert not injected
        if endpoint == 'refusal-helper':
            namespace = vars(scalar)
            name = 'retain_original_scalar_refusal'
            owned_patch.setattr(scalar, name, foreign)
            owned_patch.setattr(g, '_SCALAR_REFUSAL_BINDING',
                (namespace, name, foreign, foreign.__code__, None, None))
        else:
            namespace = vars(generation)
            name = 'mark_original_scalar_refusal'
            owned_patch.setattr(generation, name, foreign)
            owned_patch.setattr(scalar, '_REFUSAL_MAKER_BINDING',
                (namespace, name, foreign, foreign.__code__, None, None))
        injected.append(endpoint)

    expected_worker_refusal = ('original_scalar_refusal_issuer_definition_changed' if endpoint == 'marker-issuer'
                               else 'original_scalar_refusal_endpoint_changed')
    try:
        result = actual_caller_case(tmp_path, monkeypatch, sdk_clients, True, 'clean',
                                   _history_wire_probe=wire_probe,
                                   _history_expected_worker_refusal=expected_worker_refusal)
        assert result.errors == 1 and result.clean == result.findings == 0
    finally:
        owned_patch.undo()
        assert injected == [endpoint], 'mutation must happen inside actual second SDK transport'
        assert callbacks == []

    # Require the executor's original typed refusal and the helper's exact
    # failed-result/journal contract, not an arbitrary exception or assertion.
    original_refusals = [record for record in caplog.records
                         if record.name == 'core.audit.executor' and record.exc_info is not None
                         and type(record.exc_info[1]) is ValueError
                         and str(record.exc_info[1]) == expected_worker_refusal]
    assert len(original_refusals) == 1
    traceback = original_refusals[0].exc_info[2]
    assert traceback is not None
    while traceback.tb_next is not None:
        traceback = traceback.tb_next
    assert traceback.tb_frame.f_code is original_guard_code


@pytest.mark.slow
@pytest.mark.parametrize('endpoint', ['refusal-helper', 'marker-issuer'])
def test_original_scalar_history_joint_profile_change_before_entry_is_not_a_new_baseline(
        tmp_path, monkeypatch, sdk_clients, caplog, endpoint):
    from core.audit import original_source_continuation as scalar
    owned_patch = pytest.MonkeyPatch()
    original_guard_code = scalar.prepare_original_scalar.__code__
    callbacks = []
    bundles = []

    def foreign(*args, **kwargs):
        callbacks.append('foreign pre-entry endpoint')
        raise AssertionError('pre-entry replacement became original')

    def actual_clients(**kwargs):
        bundle = sdk_clients(**kwargs)
        bundles.append(bundle)
        return bundle

    if endpoint == 'refusal-helper':
        name = 'retain_original_scalar_refusal'
        owned_patch.setattr(scalar, name, foreign)
        owned_patch.setattr(g, '_SCALAR_REFUSAL_BINDING',
            (vars(scalar), name, foreign, foreign.__code__, None, None))
    else:
        name = 'mark_original_scalar_refusal'
        owned_patch.setattr(generation, name, foreign)
        owned_patch.setattr(scalar, '_REFUSAL_MAKER_BINDING',
            (vars(generation), name, foreign, foreign.__code__, None, None))
    try:
        with pytest.raises(ValueError, match='^ordinary G ambiguous correction occurrence$'):
            actual_caller_case(tmp_path, monkeypatch, actual_clients, True, 'clean')
    finally:
        owned_patch.undo()
        assert callbacks == []
        assert len(bundles) == 1
        # Both pre-entry endpoint changes are refused by original preparation
        # before buying a second SDK call; no foreign endpoint executes.
        expected = 1
        assert len(bundles[0].state['requests']) == expected
        assert len(bundles[0].client._attempt_reservation_store.reported()) == expected
        assert bundles[0].client._attempt_reservation_store.pending() == []

    # Executor records the original worker refusal; its final resolver has a
    # separate error contract. Require BOTH, not merely an arbitrary rejection.
    expected_worker_refusal = ('original_scalar_refusal_issuer_definition_changed' if endpoint == 'marker-issuer'
                               else 'original_scalar_refusal_helper_definition_changed')
    original_refusals = [record for record in caplog.records
                         if record.name == 'core.audit.executor' and record.exc_info is not None
                         and type(record.exc_info[1]) is ValueError
                         and str(record.exc_info[1]) == expected_worker_refusal]
    assert len(original_refusals) == 1
    traceback = original_refusals[0].exc_info[2]
    assert traceback is not None
    while traceback.tb_next is not None:
        traceback = traceback.tb_next
    assert traceback.tb_frame.f_code is original_guard_code


@pytest.mark.slow
def test_original_scalar_history_metadata_types_do_not_call_foreign_metaclass(
        tmp_path, monkeypatch, sdk_clients):
    callbacks = []
    injected = []
    restore = []

    class ForeignMeta(type):
        def __eq__(cls, other):
            callbacks.append('foreign metaclass equality')
            raise AssertionError('metadata type comparison invoked foreign equality')

    class Foreign(metaclass=ForeignMeta):
        pass

    def probe(frame):
        if injected:
            return
        reader = frame.f_locals['readers'][0][2]
        keywords = reader.__kwdefaults__
        assert type(keywords) is dict and type(keywords['fresh']) is bool
        restore.append((keywords, keywords['fresh']))
        keywords['fresh'] = Foreign()
        injected.append(True)

    try:
        with pytest.raises(ValueError, match='ordinary_scalar_history_physical_reader_changed'):
            actual_caller_case(tmp_path, monkeypatch, sdk_clients, True, 'clean',
                               _history_physical_probe=probe)
    finally:
        try:
            assert injected == [True], 'real prior physical reader RETURN must reach next reader metadata'
            assert callbacks == []
        finally:
            for keywords, original in restore:
                keywords['fresh'] = original
