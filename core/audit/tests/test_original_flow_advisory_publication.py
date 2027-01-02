"""Actual SDK/source/member ACK + signed retention + original advisory CAS."""
from copy import copy
from dataclasses import replace

import pytest
from core.audit import original_flow_members as flow
from core.audit import original_flow_publication as publication
from core.audit.tests.test_original_flow_native_route import original_two_member_flow
from core.coverage import journal
from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def _settled(bundle, spend):
    assert len(bundle.state['requests']) == 3
    assert bundle.client._attempt_reservation_store.known_spend_usd == spend
    assert bundle.client._attempt_reservation_store.pending() == []
    assert bundle.client.pending_usage_reservations == []
    assert not bundle.client._prepared_resource_reservations
    assert bundle.client.config.max_cost_per_scan == .12
    assert bundle.client.config.max_tokens_per_scan == 30000
    assert bundle.client.config.max_calls_per_scan == 8


def _no_ack(issued, observation):
    with pytest.raises(ValueError):
        publication._require_original_flow_advisory_ack(issued, observation)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_actual_SDK_advisory_ACK_is_live_distinct_and_not_JSON(sdk_clients, tmp_path):
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        before = [(row.key,row.verdict,row.body,row.cost_usd,row.integrity)
                  for row in journal.load_entries(config.out_dir, fresh=True)]
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            returned = flow.retain_original_flow_observation(issued, observation)
            ack = publication._require_original_flow_advisory_ack(issued, observation)
            assert publication._original_flow_advisory_ack_is_current(ack)
            assert not publication._original_flow_advisory_ack_is_current(copy(ack))
            assert not publication._original_flow_advisory_ack_is_current(returned)
            assert not publication._original_flow_advisory_ack_is_current(publication.OriginalFlowAdvisoryAck())
            loaded = flow.load_original_flow_observations(config.out_dir)
            assert len(loaded) == 1 and loaded[0] == returned
            assert not publication._original_flow_advisory_ack_is_current(loaded[0])
            assert loaded[0]['authoritative'] is False
            assert loaded[0]['mechanical_proof'] is False
            assert loaded[0]['publication_state'] == 'not_a_function_publication'
            _settled(bundle, spend)
            with pytest.raises(ValueError):
                flow.retain_original_flow_observation(issued, observation)
        assert not publication._original_flow_advisory_ack_is_current(ack)
        assert [(row.key,row.verdict,row.body,row.cost_usd,row.integrity)
                for row in journal.load_entries(config.out_dir, fresh=True)] == before
        assert len(flow.load_original_flow_observations(config.out_dir)) == 1
        _settled(bundle, spend)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_copied_original_observation_cannot_enroll_advisory_ACK(sdk_clients, tmp_path):
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            with pytest.raises(ValueError):
                flow.retain_original_flow_observation(issued, replace(observation))
            _no_ack(issued, observation)
            assert flow.load_original_flow_observations(config.out_dir) == []
            _settled(bundle, spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('when', [0,1,2,3])
@pytest.mark.parametrize('change', ['source','member_ack'])
def test_actual_member_source_or_ACK_change_before_final_advisory_CAS(
        sdk_clients, tmp_path, monkeypatch, when, change):
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            original = atomic.write_bytes_atomically
            touched = []
            def revoke():
                if change == 'source':
                    path = config.target_path / 'unit.py'
                    path.write_text(path.read_text()+'# changed original source after dispatch\n')
                else:
                    runtime._assessment_owners.primary_publications.pop(owners[1].occurrence)
            def actual_write(path, data, **kwargs):
                value = original(path, data, **kwargs)
                touched.append(path)
                if len(touched) == when:
                    revoke()
                return value
            monkeypatch.setattr(atomic, 'write_bytes_atomically', actual_write)
            if when == 0:
                revoke()
            with pytest.raises(ValueError):
                flow.retain_original_flow_observation(issued, observation)
            assert len(touched) == (0 if when == 0 else 3)
            _no_ack(issued, observation)
            _settled(bundle, spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('field', ['observation','cost'])
def test_actual_return_mutation_during_retention_cannot_rebaseline(
        sdk_clients, tmp_path, monkeypatch, field):
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            original = atomic.write_bytes_atomically
            calls = []
            def actual_write(path, data, **kwargs):
                value = original(path, data, **kwargs)
                calls.append(path)
                if len(calls) == 1:
                    object.__setattr__(observation, field,
                        'changed after capture' if field == 'observation' else observation.cost + .01)
                return value
            monkeypatch.setattr(atomic, 'write_bytes_atomically', actual_write)
            with pytest.raises(ValueError):
                flow.retain_original_flow_observation(issued, observation)
            _no_ack(issued, observation)
            _settled(bundle, spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('kind', [LLMBudgetExceededError,LLMCallAdmissionRefused,KeyboardInterrupt,SystemExit])
def test_actual_retention_protected_stop_preserves_original_identity_and_traceback(
        sdk_clients, tmp_path, monkeypatch, kind):
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        primary = kind('owned actual retention stop')
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            original = atomic.write_bytes_atomically
            def actual_write(path, data, **kwargs):
                original(path, data, **kwargs)
                raise primary
            monkeypatch.setattr(atomic, 'write_bytes_atomically', actual_write)
            with pytest.raises(kind) as caught:
                flow.retain_original_flow_observation(issued, observation)
            assert caught.value is primary
            frames = []
            cursor = caught.value.__traceback__
            while cursor:
                frames.append(cursor.tb_frame.f_code)
                cursor = cursor.tb_next
            assert actual_write.__code__ in frames
            _no_ack(issued, observation)
            _settled(bundle, spend)


@pytest.mark.fresh_process
@pytest.mark.slow
def test_actual_three_signed_files_without_final_ACK_remain_DATA(sdk_clients,tmp_path,monkeypatch):
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            primary = RuntimeError('owned lost acknowledgement before final CAS')
            def lost_ack(handle, files):
                assert len(flow.load_original_flow_observations(config.out_dir)) == 1
                raise primary
            monkeypatch.setattr(publication, 'finish_original_flow_publication', lost_ack)
            with pytest.raises(RuntimeError) as caught:
                flow.retain_original_flow_observation(issued, observation)
            assert caught.value is primary
            assert len(flow.load_original_flow_observations(config.out_dir)) == 1
            _no_ack(issued, observation)
            _settled(bundle, spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('surface', ['flow','member','registry'])
def test_actual_postwrite_hostile_descriptor_refused_before_getter(
        sdk_clients, tmp_path, monkeypatch, surface):
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            original = atomic.write_bytes_atomically
            callbacks, calls = [], []
            def hostile(self):
                callbacks.append('getter')
                raise AssertionError('foreign getter reached publication CAS')
            def actual_write(path, data, **kwargs):
                value = original(path, data, **kwargs)
                calls.append(path)
                if len(calls) == 3:
                    target,name = ((type(issued),'returned') if surface == 'flow' else
                        (type(issued.members[0]),'context') if surface == 'member' else
                        (type(runtime._assessment_owners),'current'))
                    monkeypatch.setattr(target,name,property(hostile),raising=False)
                return value
            monkeypatch.setattr(atomic,'write_bytes_atomically',actual_write)
            with pytest.raises(ValueError):
                flow.retain_original_flow_observation(issued,observation)
            assert callbacks == []
            _no_ack(issued,observation)
            _settled(bundle,spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('which', [1,2,3])
@pytest.mark.parametrize('change', ['bytes','mode','missing'])
def test_actual_retention_readback_is_exact_bounded_original_file(
        sdk_clients, tmp_path, monkeypatch, which, change):
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            original = atomic.write_bytes_atomically
            touched = []
            def actual_write(path, data, **kwargs):
                value = original(path, data, **kwargs)
                touched.append(path)
                if len(touched) == which:
                    if change == 'bytes':
                        path.write_bytes(data + b' ')
                    elif change == 'mode':
                        path.chmod(0o644)
                    else:
                        path.unlink()
                return value
            monkeypatch.setattr(atomic,'write_bytes_atomically',actual_write)
            with pytest.raises(ValueError):
                flow.retain_original_flow_observation(issued,observation)
            _no_ack(issued,observation)
            _settled(bundle,spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('change', ['source','member_ack','file'])
def test_actual_committed_advisory_ACK_rechecks_live_custody(sdk_clients,tmp_path,change):
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            flow.retain_original_flow_observation(issued,observation)
            ack = publication._require_original_flow_advisory_ack(issued,observation)
            assert publication._original_flow_advisory_ack_is_current(ack)
            if change == 'source':
                path = config.target_path / 'unit.py'
                path.write_text(path.read_text()+'# stale live advisory source\n')
            elif change == 'member_ack':
                runtime._assessment_owners.primary_publications.pop(owners[0].occurrence)
            else:
                path = config.out_dir / 'flow-relations' / (observation.work_id.removeprefix('flow:')+'.json')
                path.write_bytes(path.read_bytes()+b' ')
            assert not publication._original_flow_advisory_ack_is_current(ack)
            _no_ack(issued,observation)
            _settled(bundle,spend)
        assert id(issued) not in publication._CAPTURED
        assert id(issued) not in publication._COMMITTED


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('kind', [LLMBudgetExceededError,LLMCallAdmissionRefused,KeyboardInterrupt,SystemExit])
def test_original_protected_stop_wins_over_actual_publication_retirement_fault(
        sdk_clients,tmp_path,monkeypatch,kind):
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        primary = kind('owned original protected retention stop')
        cleanup = RuntimeError('owned publication retirement fault')
        retire = publication.retire_original_flow_publication
        def actual_retire(issued):
            retire(issued)
            raise cleanup
        original = atomic.write_bytes_atomically
        def actual_write(path,data,**kwargs):
            original(path,data,**kwargs)
            raise primary
        with pytest.raises(kind) as caught:
            with flow._original_flow_selection(runtime,config,bundle.client,checklist,trace,assemble) as issued:
                observation=flow.dispatch_original_flow(issued)
                spend=bundle.client._attempt_reservation_store.known_spend_usd
                # Inject only AFTER the genuine Flow dispatch and settlement.
                # Earlier patching also intercepted original checkpoint/WAL IO.
                monkeypatch.setattr(publication,'retire_original_flow_publication',actual_retire)
                monkeypatch.setattr(atomic,'write_bytes_atomically',actual_write)
                flow.retain_original_flow_observation(issued,observation)
        assert caught.value is primary and caught.value is not cleanup
        assert id(issued) not in publication._CAPTURED
        assert id(issued) not in publication._COMMITTED
        _settled(bundle,spend)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize('timing', ['before_finish','after_ACK'])
def test_actual_hardlink_refuses_original_advisory_artifact_custody(
        sdk_clients,tmp_path,monkeypatch,timing):
    import os
    import core.atomic_fs as atomic
    with original_two_member_flow(sdk_clients, tmp_path) as (
            runtime, config, bundle, checklist, trace, assemble, owners, quotes):
        with flow._original_flow_selection(runtime, config, bundle.client, checklist, trace, assemble) as issued:
            observation = flow.dispatch_original_flow(issued)
            spend = bundle.client._attempt_reservation_store.known_spend_usd
            original = atomic.write_bytes_atomically
            created = []
            def actual_write(path,data,**kwargs):
                value = original(path,data,**kwargs)
                created.append(path)
                if len(created) == 3 and timing == 'before_finish':
                    os.link(path, tmp_path/'actual-linked-advisory-artifact')
                    assert path.stat().st_nlink == 2
                return value
            monkeypatch.setattr(atomic,'write_bytes_atomically',actual_write)
            if timing == 'before_finish':
                with pytest.raises(ValueError):
                    flow.retain_original_flow_observation(issued,observation)
                _no_ack(issued,observation)
            else:
                flow.retain_original_flow_observation(issued,observation)
                ack = publication._require_original_flow_advisory_ack(issued,observation)
                assert publication._original_flow_advisory_ack_is_current(ack)
                artifact = created[-1]
                os.link(artifact,tmp_path/'actual-linked-advisory-artifact')
                assert artifact.stat().st_nlink == 2
                assert not publication._original_flow_advisory_ack_is_current(ack)
                _no_ack(issued,observation)
            _settled(bundle,spend)
