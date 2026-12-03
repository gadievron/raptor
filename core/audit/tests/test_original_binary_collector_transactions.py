"""Original binary INITIAL collector controls; genuine backend, bounded Mock SDK.

Runtime UNRUN in this packet. No constructed producer, receipt, ticket or ACK.
Profile hooks observe actual phases or inject named material/I/O faults without
replacing original collector/admission functions or fabricating guard results.
"""
from contextlib import contextmanager
import json
import sys

import pytest

from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import ordinary_primary_publication as publication
from core.audit import primary_review_input as primary
from core.audit.tests.test_original_native_binary_pipeline import binary_case, caps, invoke
from core.audit.tests.test_original_native_binary_pipeline import owned_executable_bytes as owned_executable_bytes
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.coverage import journal, journal_mac, ordinary_commit
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def actual_phase_hook(callback, *, targets=None):
    """Preserve original function/code identity, and surface observer failures."""
    previous = sys.getprofile()
    observer_errors = []

    def observe(frame, event, value):
        if targets is None and previous is not None:
            previous(frame, event, value)
        try:
            fault = callback(frame, event, value)
        except Exception as error:
            observer_errors.append(error)
            raise
        if fault is not None:
            raise fault  # Deliberate named I/O fault, distinct from observer error.

    targeted = None
    if targets is None:
        sys.setprofile(observe)
    else:
        from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
        targeted = TargetedFrameObserver(observe, targets).start()
    try:
        yield
    finally:
        if targeted is None:
            sys.setprofile(previous)
        else:
            targeted.close()
        if observer_errors:
            raise AssertionError('actual-phase observer failed') from observer_errors[0]


def pending_only(out):
    loaded = journal.load_entries_checked(out, fresh=True)
    assert loaded.entries == [] and not loaded.complete
    assert loaded.ordinary_pending == 1 and loaded.ordinary_pending_cost_usd > 0
    assert journal.latest_entries(out) == {} and journal.reviewed_set(out) == set()


def paid_once(runtime, bundle, gap):
    assert len(bundle.state['requests']) == 1
    assert bundle.client.reported_spend_usd > 0
    assert bundle.client._attempt_reservation_store.pending() == []
    assert hooks.original_controller(runtime).state.floor(
        (gap['file'], gap['name'], 0))['calls'] >= 1
    caps(bundle)


@pytest.mark.slow
@pytest.mark.parametrize('disposition', [
    'healthy', 'postappend-material-change', 'artifact-before-write', 'artifact-after-write',
    'wrong-ACK-material',
])
def test_original_binary_collector_transaction(
        sdk_clients, tmp_path, owned_executable_bytes, disposition):
    with binary_case(sdk_clients, tmp_path, owned_executable_bytes) as case:
        runtime, config, bundle, gap, checklist, module, read = case
        observed = []
        injected = []
        physical_code = publication._processed_physical.__code__
        writer_code = ordinary_commit.write_original_commit.__code__

        def phase(frame, event, value):
            if (frame.f_code is physical_code and event == 'call'
                    and frame.f_locals.get('pending') is not None and not observed):
                # Readback has exited. This is an ordinary cold reader, not the
                # private pending-reader invocation that authorizes readback.
                pending_only(config.out_dir)
                observed.append('signed-pending-no-ACK')
                if disposition == 'postappend-material-change':
                    frame.f_locals['ticket'].native.body += ' changed after signed append'
                    injected.append(disposition)
            if (disposition == 'wrong-ACK-material'
                    and frame.f_code is publication._COLLECTOR_CODE and event == 'return'
                    and value is not None and not injected):
                # Alter only the real collector's returned entry, after its
                # actual durable transaction; never construct an ACK.
                value.body += ' changed during collector delivery'
                injected.append(disposition)
            expected_event = 'call' if disposition == 'artifact-before-write' else 'return'
            if (disposition.startswith('artifact-') and frame.f_code is writer_code
                    and event == expected_event and not injected):
                injected.append(disposition)
                return OSError('owned collector artifact disposition: ' + disposition)
            return None

        with actual_phase_hook(phase, targets=[
                (physical_code, {'call'}),
                (publication._COLLECTOR_CODE, {'return'}),
                (writer_code, {'call', 'return'})]):
            outcome, result, receipts = invoke(runtime, config, bundle, gap, checklist)
        assert observed == ['signed-pending-no-ACK']
        assert len(receipts) == 1 and module.current() and read.current()
        paid_once(runtime, bundle, gap)
        path = config.out_dir / journal.JOURNAL_FILENAME
        raw, = [json.loads(line) for line in path.read_text().splitlines() if line]
        assert journal_mac.verify_row(raw, raw.get('integrity'))
        assert ordinary_commit.has_descriptor(raw)
        artifacts = list((config.out_dir / 'ordinary-commits').glob('*.json'))
        if disposition == 'healthy':
            assert not injected and outcome.status == 'clean' and result.outcomes == [outcome]
            row, = journal.load_entries(config.out_dir, fresh=True)
            completion = primary._require_completion_or_publication(outcome)
            assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
            assert ordinary_commit.row_admitted(row, out_dir=config.out_dir)
            assert len(artifacts) == 1
        else:
            assert injected == [disposition] and outcome.status == 'error'
            assert all(item.status == 'error' for item in result.outcomes)
            if disposition != 'wrong-ACK-material':
                assert not runtime._assessment_owners.primary_publications
            if disposition in ('artifact-after-write', 'wrong-ACK-material'):
                # Durable commit succeeded before injected delivery failure;
                # do not misreport this as no-write or erase committed history.
                assert len(artifacts) == 1
                loaded = journal.load_entries_checked(config.out_dir, fresh=True)
                assert loaded.complete and len(loaded.entries) == 1
                assert ordinary_commit.row_admitted(loaded.entries[0], out_dir=config.out_dir)
            else:
                assert artifacts == []
                pending_only(config.out_dir)
                with pytest.raises(journal.JournalIncomplete, match='ordinary_commit_pending'):
                    journal.require_complete_entries(config.out_dir)


@pytest.mark.slow
@pytest.mark.parametrize('mutation', ['unsigned-artifact', 'wrong-run'])
def test_original_binary_commit_data_cannot_supply_foreign_or_unsigned_ACK(
        sdk_clients, tmp_path, owned_executable_bytes, mutation):
    with binary_case(sdk_clients, tmp_path / 'producer', owned_executable_bytes) as case:
        runtime, config, bundle, gap, checklist, module, read = case
        outcome, result, receipts = invoke(runtime, config, bundle, gap, checklist)
        row, = journal.load_entries(config.out_dir, fresh=True)
        completion = primary._require_completion_or_publication(outcome)
        assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
        assert result.outcomes == [outcome] and len(receipts) == 1
        artifact, = (config.out_dir / 'ordinary-commits').glob('*.json')
        if mutation == 'unsigned-artifact':
            value = json.loads(artifact.read_text())
            del value['integrity']
            artifact.write_text(json.dumps(value))
            out = config.out_dir
            assert not publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
        else:
            out = tmp_path / 'foreign-run'
            (out / 'ordinary-commits').mkdir(parents=True)
            (out / journal.JOURNAL_FILENAME).write_bytes(
                (config.out_dir / journal.JOURNAL_FILENAME).read_bytes())
            (out / 'ordinary-commits' / artifact.name).write_bytes(artifact.read_bytes())
            # Only public DATA copied; no owner, registry or producer copied.
        assert not ordinary_commit.row_admitted(row, out_dir=out)
        pending_only(out)
        paid_once(runtime, bundle, gap)
        assert module.current() and read.current()
