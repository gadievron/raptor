"""Final-rejournal acceptance for the late dark fold, outer-run ordered.

Mirrors ``_run_audit_body``'s post-loop order: dark verification → corrective
re-journal (retired custody, window open) → audit-log re-log → findings
export. The durable review journal retains the admitted G verdict by design —
the fold's successor record is retained DATA, never an authoritative
assessment or a correction grant — while the run-local surfaces (audit log,
findings export) carry the applied promotion. Success, stale, persistence
failure and duplicate controls all pass through the final re-journal; the
decline is a designed decision, never a swallowed per-outcome error.
"""
import json
import logging
import threading
from weakref import ref

import pytest

from core.audit import orchestrator as orch, dark_verify
from core.audit import primary_review_input as primary
from core.audit.dark_verify._types import DarkVerifyResult
from core.audit.findings_export import export_findings
from core.audit.journal import load_entries
from core.audit.record import load_audit_log
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import (
    closed_optional_metadata as closed_optional_metadata,
)
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.coverage import journal_mac
from core.coverage.ordinary_commit import committed_snapshot, descriptor
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('scenario', ['valid_fold', 'stale_source',
                                      'successor_persistence'])
def test_final_rejournal_after_late_dark_fold(
        sdk_clients, tmp_path, monkeypatch, caplog, scenario):
    schema = {**fixture.SOURCE_ONLY_REVIEW_SCHEMA, 'properties': {
        **fixture.SOURCE_ONLY_REVIEW_SCHEMA['properties'], 'cwe': {'type': 'string'}}}
    monkeypatch.setattr(fixture, 'SOURCE_ONLY_REVIEW_SCHEMA', schema)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _, bundle):
        def add_cwe(config, shared, gap):
            config.automatic_witnesses = True
            original = bundle.state['transform']

            def transformed(response):
                response = original(response)
                message = response['choices'][0]['message']
                if message.get('tool_calls'):
                    function = message['tool_calls'][0]['function']
                    payload = json.loads(function['arguments'])
                    payload['cwe'] = 'CWE-287'
                    function['arguments'] = json.dumps(payload)
                else:
                    payload = json.loads(message['content'])
                    payload['cwe'] = 'CWE-287'
                    message['content'] = json.dumps(payload)
                return response
            bundle.state['transform'] = transformed
        outcome, result, gap, _ = fixture.invoke_actual_processor(
            runtime, config, bundle, status='suspicious', configure=add_cwe)
        assert outcome.status == 'suspicious'
        row = fixture.actual_row(config)
        before_tally = (result.findings, result.suspicious, result.reviewed)
        finding_key = f'{outcome.file}:{outcome.function}'
        key = ('unit.py', 'caller', 3)

        def actual_auxiliary_wire(request):
            runtime._resume_original_issued_unit(key)
        bundle.state['handler'] = actual_auxiliary_wire

        witness_spec = object()
        monkeypatch.setattr(dark_verify, 'parse_witness_response',
                            lambda llm_response, **kwargs: witness_spec)

        def execute(spec, target_path, **kwargs):
            if scenario == 'stale_source':
                path = config.target_path / 'unit.py'
                path.write_text(path.read_text() + '# late source drift\n')
            elif scenario == 'successor_persistence':
                observation, = (config.out_dir / 'late-observations').glob(
                    '*/observation.json')
                (observation.parent / 'successor.json').mkdir()
            return DarkVerifyResult(
                finding_key=finding_key, verdict='confirmed', language='python',
                match_detail='unit', oracle_reliability='decisive',
                observed_status='exception', violation_observed=True)
        monkeypatch.setattr(dark_verify, 'execute_witness', execute)

        orch._run_dark_verification(result, config, knowledge_runtime=runtime,
            llm_client=None, include_diagnostics=True, max_workers=1)
        promoted = scenario == 'valid_fold'
        assert outcome.status == ('finding' if promoted else 'suspicious')

        def journal_rows():
            return [(e.key, e.line_start, e.verdict)
                    for e in load_entries(config.out_dir)]

        def review_log_statuses():
            return [entry.get('status') for entry in load_audit_log(config.out_dir)
                    if entry.get('action') == 'orchestrator_review']

        admitted = journal_rows()
        assert admitted == [('unit.py:caller', 3, 'suspicious')]

        # End-of-run custody, as the outer run's post-loop reaches the
        # corrective passes: the live owner identity has retired and the
        # orchestrator holds the rejournal custody window on this thread
        # (genuine window issuance is pinned by
        # test_run_orchestrator_opens_window_for_the_pass_and_always_closes).
        runtime._assessment_owners.close()
        token = object()
        primary._REJOURNAL_CUSTODY_WINDOWS[id(config)] = (
            ref(config), token, threading.get_ident())
        caplog.set_level(logging.DEBUG, logger='core.audit.orchestrator')
        try:
            appended = orch._rejournal_final_statuses(result, config)
            relogged = orch._relog_final_statuses(result, config)
            # Duplicate control: a repeated final pass corrects nothing twice.
            appended_again = orch._rejournal_final_statuses(result, config)
            relogged_again = orch._relog_final_statuses(result, config)
        finally:
            del primary._REJOURNAL_CUSTODY_WINDOWS[id(config)]

        # The decline is a designed decision, never a swallowed error: the
        # old path raised ordinary_G_collector_transition_not_current out of
        # the collector's enrichment transition and logged a per-outcome
        # re-journal failure.
        failures = [record for record in caplog.records
                    if 're-journal failed' in record.getMessage()]
        assert failures == []
        assert appended == 0 and appended_again == 0
        # The durable journal retains the admitted G verdict in every
        # scenario — the successor record is retained DATA and grants no
        # correction; an unpromoted outcome simply never drifted.
        assert journal_rows() == admitted

        if promoted:
            declines = [record for record in caplog.records
                        if 'advanced past its original association'
                        in record.getMessage()]
            assert len(declines) == 2
            # The audit-log twin records the run's final status exactly once:
            # the corrective orchestrator_review row is run-local DATA, not
            # durable verdict authority.
            assert relogged == 1 and relogged_again == 0
            assert review_log_statuses()[-1] == 'finding'
            assert review_log_statuses().count('finding') == 1
            # Successor acknowledgement and readback: the fold's record names
            # the durable predecessor commit, and the persisted successor
            # verifies against this run's binding.
            records = json.loads(
                (config.out_dir / 'dark-verify-results.json').read_text())
            record, = [value for value in records
                       if value['function'] == outcome.function]
            assert record['late_fold'] == 'selected'
            snapshot = committed_snapshot(row, out_dir=config.out_dir)
            durable = descriptor(snapshot)
            fold = record['late_successor']
            assert fold['predecessor_commit'] == durable['commit_id']
            payload = json.loads(
                (config.out_dir / fold['successor_record']).read_text())
            run_binding = journal_mac.audit_log_run_binding(config.out_dir)
            assert payload['predecessor_commit'] == durable['commit_id']
            assert payload['run_binding'] == run_binding
            assert payload['occurrence'] == list(key)
            assert payload['authoritative'] is False
            if fold['successor_stamped']:
                stamp = payload.pop('integrity')
                assert journal_mac.verify_audit_log_row(
                    payload, stamp, run_binding)
            # Once-only final accounting across the whole post-loop.
            assert (result.findings, result.suspicious, result.reviewed) == (
                before_tally[0] + 1, before_tally[1] - 1, before_tally[2])
        else:
            # Stale and persistence-failure controls: no promotion applied,
            # so the final passes see no drift and correct nothing.
            assert relogged == 0 and relogged_again == 0
            assert 'finding' not in review_log_statuses()
            assert (result.findings, result.suspicious,
                    result.reviewed) == before_tally
            assert list((config.out_dir / 'late-observations').glob(
                '*/successor.json' if scenario == 'stale_source' else
                '*/successor.json/*')) == []

        # Report correspondence: the export carries the run's final status.
        graded = export_findings(list(result.outcomes), out_dir=config.out_dir,
                                 assessment_target=config.target_path)
        exported, = [value for value in graded['findings']
                     if value.get('function') == outcome.function]
        assert exported['status'] == outcome.status
