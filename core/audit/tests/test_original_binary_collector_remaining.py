"""Remaining ordinary INITIAL binary transaction controls; runtime UNRUN.

Requires the unchanged v1 collector module. No successful authority objects are
constructed. New owner tokens below are issued by the real registry against an
already-issued original origin, and are deliberately negative dispositions.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
import json
from pathlib import Path
from threading import Event
from time import monotonic
from uuid import uuid4

import pytest

from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_primary_publication as publication
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.assessment_publication import _RUN_OWNER_LOCK
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_binary_collector_transactions import (
    actual_phase_hook, paid_once, pending_only,
)
from core.audit.tests.test_original_native_binary_pipeline import (
    _trusted_fixture_jvm_environment, binary_case, caps, invoke,
)
from core.audit.tests.test_original_native_binary_pipeline import owned_executable_bytes as owned_executable_bytes
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA, _reading_response
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal, journal_mac, ordinary_commit
from core.inventory import save_checklist
from core.inventory.binary_builder import build_binary_checklist
from core.json import save_json
from core.llm.budget_errors import LLMBudgetExceededError
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('disposition', ['abort', 'owner-conflict'])
def test_original_binary_pending_abort_or_actual_new_owner(
        sdk_clients, tmp_path, owned_executable_bytes, disposition):
    with binary_case(sdk_clients, tmp_path, owned_executable_bytes) as case:
        runtime, config, bundle, gap, checklist, module, read = case
        observed = []
        stop = KeyboardInterrupt('owned initial pending collector abort')

        def phase(frame, event, value):
            if (frame.f_code is publication._processed_physical.__code__ and event == 'call'
                    and frame.f_locals.get('pending') is not None and not observed):
                pending_only(config.out_dir)
                ticket = frame.f_locals['ticket']
                receipt = ticket.receipt
                assert receipt.owner.primary_input_required is True
                if disposition == 'abort':
                    observed.append(stop)
                    return stop
                newer = receipt.owner.registry.begin(receipt.origin, uuid4().hex, config,
                    primary_input_required=True)
                assert newer is not None and newer is not receipt.owner
                assert newer.generation == receipt.owner.generation + 1
                observed.append(newer)
            return None

        with actual_phase_hook(phase, targets=[(publication._processed_physical.__code__, {'call'})]):
            if disposition == 'abort':
                with pytest.raises(KeyboardInterrupt) as caught:
                    invoke(runtime, config, bundle, gap, checklist)
                assert caught.value is stop
            else:
                outcome, result, receipts = invoke(runtime, config, bundle, gap, checklist)
                assert outcome.status == 'error'
                assert all(item.status == 'error' for item in result.outcomes)
                assert len(receipts) == 1
        assert len(observed) == 1
        if disposition == 'owner-conflict':
            key = (gap['file'], gap['name'], 0)
            assert runtime._assessment_owners.current[key] is observed[0]
            assert config._assessment_publication_owners[key] is observed[0]
        paid_once(runtime, bundle, gap)
        raw, = [json.loads(line) for line in
            (config.out_dir / journal.JOURNAL_FILENAME).read_text().splitlines() if line]
        assert journal_mac.verify_row(raw, raw.get('integrity'))
        assert ordinary_commit.has_descriptor(raw)
        assert not runtime._assessment_owners.primary_publications
        assert not list((config.out_dir / 'ordinary-commits').glob('*.json'))
        pending_only(config.out_dir)
        assert module.current() and read.current()


@pytest.mark.slow
@pytest.mark.parametrize('disposition', ['wrong-run', 'unsigned'])
def test_original_binary_actual_returned_ACK_requires_run_and_signature(
        sdk_clients, tmp_path, owned_executable_bytes, disposition):
    with binary_case(sdk_clients, tmp_path, owned_executable_bytes) as case:
        runtime, config, bundle, gap, checklist, module, read = case
        delivered = []

        def phase(frame, event, value):
            if (frame.f_code is publication._COLLECTOR_CODE and event == 'return'
                    and value is not None and not delivered):
                assert value.integrity is not None
                if disposition == 'wrong-run':
                    value.run_id += '-different-owned-run'
                else:
                    value.integrity = None
                delivered.append((frame.f_locals['outcome'], value))
            return None

        with actual_phase_hook(phase, targets=[(publication._COLLECTOR_CODE, {'return'})]):
            outcome, result, receipts = invoke(runtime, config, bundle, gap, checklist)
        assert len(delivered) == 1 and len(receipts) == 1
        assert outcome.status == 'error' and all(item.status == 'error' for item in result.outcomes)
        original, acknowledgement = delivered[0]
        assert not publication.original_live_acknowledged(original, acknowledgement, gap)
        # Authentic durable history preceded delivery mutation; preserve it.
        row, = journal.load_entries(config.out_dir, fresh=True)
        assert ordinary_commit.row_admitted(row, out_dir=config.out_dir)
        assert row.integrity is not None
        if disposition == 'wrong-run':
            assert row.run_id != acknowledgement.run_id
        else:
            assert acknowledgement.integrity is None
        paid_once(runtime, bundle, gap)
        assert module.current() and read.current()


@pytest.mark.slow
@pytest.mark.parametrize('newer_owner', [False, True], ids=['original-owner', 'preserve-newer-owner'])
def test_original_binary_failed_preparation_releases_only_its_resource_hold(
        sdk_clients, tmp_path, owned_executable_bytes, newer_owner):
    with binary_case(sdk_clients, tmp_path, owned_executable_bytes) as case:
        runtime, config, bundle, gap, checklist, module, read = case
        original_persist_code = bundle.client._persist_attempt_admission.__func__.__code__
        snapshots = []
        refusal = LLMBudgetExceededError('owned initial prepared persistence refusal')

        def phase(frame, event, value):
            if frame.f_code is original_persist_code and event == 'call' and not snapshots:
                receipt = primary._active_primary.get()
                assert receipt is not None and receipt.owner.primary_input_required is True
                active = dict(bundle.client._prepared_resource_reservations)
                assert len(active) == 1
                assert bundle.client._attempt_reservation_store.pending() == []
                current = receipt.owner
                if newer_owner:
                    current = current.registry.begin(receipt.origin, uuid4().hex, config,
                        primary_input_required=True)
                    assert current is not None and current.generation == receipt.owner.generation + 1
                snapshots.append((receipt.owner, current, active))
                return refusal
            return None

        with actual_phase_hook(phase, targets=[(original_persist_code, {'call'})]):
            with pytest.raises(LLMBudgetExceededError) as caught:
                invoke(runtime, config, bundle, gap, checklist)
            assert caught.value is refusal
        assert len(snapshots) == 1
        prior, current, active = snapshots[0]
        key = (gap['file'], gap['name'], 0)
        assert runtime._assessment_owners.current[key] is current
        assert config._assessment_publication_owners[key] is current
        assert (current is not prior) is newer_owner
        assert active and bundle.client._prepared_resource_reservations == {}
        assert bundle.client.pending_usage_reservations == []
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client._attempt_recovery_gap == 'prepared_admission_not_committed'
        assert bundle.state['requests'] == [] and bundle.client.reported_spend_usd == 0
        assert hooks.original_controller(runtime).state.floor(key)['calls'] >= 1
        assert runtime._calls[key] == 1 and key not in runtime._unknown_calls
        assert journal.load_entries(config.out_dir, fresh=True) == []
        assert not runtime._assessment_owners.primary_publications
        assert module.current() and read.current()
        caps(bundle)


@contextmanager
def two_original_binary_units(sdk_clients, tmp_path, owned_executable_bytes):
    """Same genuine original setup as binary_case, with both compiled functions.

    Inventory is fixed BEFORE original runtime initialization. One SDK fixture
    factory/client owns both units, avoiding mutable transport routing swaps.
    """
    from packages.ghidra.binary_pipeline import original_raw_binary_cache

    target = tmp_path / 'owned-audit.bin'
    target.write_bytes(owned_executable_bytes)
    out = tmp_path / 'run'
    # Same owned tiny-ELF JVM profile as binary_case; restore before SDK custody.
    with ExitStack() as cache:
        with pytest.MonkeyPatch.context() as backend_environment:
            from packages.ghidra import headless
            original_jvm_environment = headless._jvm_scoped_env
            def fixture_jvm_environment(work_path):
                return _trusted_fixture_jvm_environment(work_path, original_jvm_environment)
            backend_environment.setattr(headless, '_jvm_scoped_env', fixture_jvm_environment)
            module, read = cache.enter_context(original_raw_binary_cache(target, out,
                backend_path=Path('/usr/local/bin/analyzeHeadless'), timeout=300))
            inventory = build_binary_checklist(read.database, binary_path=target,
                min_size=1, include_auto_named=True)
        selected = [(entry, item) for entry in inventory['files'] for item in entry['items']
            if item['name'] in ('owned_audit_value', 'main')]
        assert len(selected) == 2 and {item['name'] for _, item in selected} == {'owned_audit_value', 'main'}
        # Keep genuine file grouping, original item objects, and the builder's
        # file-entry fields (sha256 above all), and persist checklist.json:
        # journal admission recomputes the binary anchor from the run-dir
        # checklist (record.binary_source_hash) and refuses the publication
        # when the anchor cannot be resolved (see binary_case).
        checklist = {'files': [{**entry, 'items': [item for source, item in selected
            if source is entry]} for entry in inventory['files']
            if any(source is entry for source, _ in selected)]}
        save_checklist(out, checklist)
        bundle = sdk_clients(run_dir=out, max_calls=8, token_cap=30000)
        save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
            'binary_native_backend_path': str(Path('/usr/local/bin/analyzeHeadless').resolve())})
        config = orch.OrchestratorConfig(target_path=target, out_dir=out)
        config.llm_budget_client = bundle.client
        config.inventory = checklist
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        # Match binary_case: one bounded600s budget for genuine native work and both units.
        config.run_deadline_monotonic = monotonic() + 600
        for name in ('prefilter', 'triage', 'clean_check', 'sage_recall', 'sweep_validate_findings',
                'immediate_verify', 'automatic_witnesses', 'dynamic_validation', 'propagate_constraints'):
            setattr(config, name, False)
        config.max_refinements = 0
        config.critique_interval = 0
        config.blind_first_pass = True
        handle = acquire_run_lock(out, 'owned-original-two-binary-units')
        assert handle is not None and handle.held
        runtime = None
        try:
            runtime = normal.initialize_original_normal_runtime(config,
                deadline_monotonic=config.run_deadline_monotonic)
            assert runtime is normal.original_normal_runtime(config)
            gaps = {item['name']: {'file': entry['path'], **item, 'line_start': 0,
                'line_end': None, 'force_review': True} for entry, item in selected}
            yield runtime, config, bundle, gaps, checklist, module, read
        finally:
            try:
                if runtime is not None:
                    runtime.close('owned original unrelated binary control')
            finally:
                handle.release()


@pytest.mark.slow
def test_original_binary_pending_collector_allows_unrelated_unit_ACK(
        sdk_clients, tmp_path, owned_executable_bytes):
    with two_original_binary_units(sdk_clients, tmp_path, owned_executable_bytes) as case:
        runtime, config, bundle, gaps, checklist, module, read = case
        entered, release = Event(), Event()
        receipts = []

        def response(value):
            value = _reading_response(value)
            message = value['choices'][0]['message']
            payload = {'status': 'clean', 'body': 'Owned original binary concurrency control.',
                'reading_list': []}
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            return value

        def wire(request):
            receipt = primary._active_primary.get()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            assert receipt.owner.primary_input_required is True
            assert receipt.origin.source_identity is None and receipt.material[2] == 0
            pending, = bundle.client._attempt_reservation_store.pending()
            assert 0 < pending['reservation_tokens'] <= 30000
            assert 0 <= pending['reservation_usd'] <= .12
            receipts.append(receipt)

        # Install the fixed actual HTTP stub router before either unit starts.
        bundle.state['transform'] = response
        bundle.state['handler'] = wire
        reviewer = make_review_fn(bundle.client, schema=SOURCE_ONLY_REVIEW_SCHEMA,
            system_prompt='Inspect supplied decompiled view; return bounded JSON.', escalate_clean=False)
        result = orch.OrchestratorResult()
        shared = SharedState(checklist=checklist)
        unit = runtime.wrap_unit(orch.review_one_function)
        blocked_gap = gaps['owned_audit_value']
        unrelated_gap = gaps['main']
        observations = []

        def blocked_phase(frame, event, value):
            if (frame.f_code is publication._processed_physical.__code__ and event == 'call'
                    and frame.f_locals.get('pending') is not None and not observations):
                receipt = frame.f_locals['ticket'].receipt
                assert not _RUN_OWNER_LOCK._is_owned()
                assert not runtime._lock._is_owned()
                assert not receipt.owner.registry.lock._is_owned()
                assert receipt.origin.function == blocked_gap['name']
                pending_only(config.out_dir)
                observations.append(receipt)
                entered.set()
                assert release.wait(max(0, config.run_deadline_monotonic - monotonic())), 'unrelated original binary unit did not make progress'
            return None

        def blocked_unit():
            with actual_phase_hook(blocked_phase, targets=[
                    (publication._processed_physical.__code__, {'call'})]):
                return unit(blocked_gap, shared, config, reviewer, result,
                    start_time=monotonic(), knowledge_runtime=runtime)

        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(blocked_unit)
            try:
                assert entered.wait(max(0, config.run_deadline_monotonic - monotonic())), 'actual signed pending collector not reached'
                other = unit(unrelated_gap, shared, config, reviewer, result,
                    start_time=monotonic(), knowledge_runtime=runtime)
                assert not release.is_set() and not future.done()
                assert other.status == 'clean'
                completion = primary._require_completion_or_publication(other)
                assert publication.original_live_acknowledged(other, completion.pending.entry, unrelated_gap)
                loaded = journal.load_entries_checked(config.out_dir, fresh=True)
                assert not loaded.complete and loaded.ordinary_pending == 1
                assert len(loaded.entries) == 1 and loaded.entries[0].function == unrelated_gap['name']
                assert ordinary_commit.row_admitted(loaded.entries[0], out_dir=config.out_dir)
                assert bundle.client._attempt_reservation_store.pending() == []
                assert bundle.client._prepared_resource_reservations == {}
            finally:
                release.set()
            blocked = future.result(timeout=max(0, config.run_deadline_monotonic - monotonic()))
        assert len(observations) == 1 and len(receipts) == len(bundle.state['requests']) == 2
        assert blocked.status == 'clean' and result.reviewed == 2
        assert len(result.outcomes) == 2 and all(item.status == 'clean' for item in result.outcomes)
        loaded = journal.load_entries_checked(config.out_dir, fresh=True)
        assert loaded.complete and len(loaded.entries) == 2
        assert {row.function for row in loaded.entries} == {'main', 'owned_audit_value'}
        assert all(ordinary_commit.row_admitted(row, out_dir=config.out_dir) for row in loaded.entries)
        for gap in gaps.values():
            key = (gap['file'], gap['name'], 0)
            assert runtime._calls[key] == 1
            assert hooks.original_controller(runtime).state.floor(key)['calls'] >= 1
        assert bundle.client.reported_spend_usd > 0
        assert bundle.client._attempt_reservation_store.pending() == []
        assert bundle.client.pending_usage_reservations == []
        assert bundle.client._prepared_resource_reservations == {}
        assert module.current() and read.current()
        caps(bundle)
