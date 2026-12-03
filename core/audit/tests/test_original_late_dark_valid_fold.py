"""Parsed-valid witness folds once into a durable predecessor-linked successor."""
import json

import pytest

from core.audit import orchestrator as orch, dark_verify
from core.audit import ordinary_primary_publication as g
from core.audit.dark_verify._types import DarkVerifyResult
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.record import load_audit_log
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.coverage import journal_mac
from core.coverage.ordinary_commit import committed_snapshot, descriptor
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.mark.slow
@pytest.mark.parametrize('scenario', ['valid_fold', 'stale_source', 'successor_persistence',
                                      'refuted_witness'])
def test_parsed_witness_folds_once_into_durable_successor(
        sdk_clients, tmp_path, monkeypatch, scenario):
    # Same supported schema override as the auxiliary lifecycle test: the
    # original native parser, normalizers, owner, formatter, admission and
    # publication remain intact.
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
        commit = g.require_original_completion_or_publication(outcome)
        row = fixture.actual_row(config)
        before_material = g._material(outcome)
        before_tally = (result.findings, result.suspicious, result.reviewed,
                        result.total_cost_usd)
        before_spend = bundle.client.reported_spend_usd
        key = ('unit.py', 'caller', 3)
        finding_key = f'{outcome.file}:{outcome.function}'

        late_wires = []

        def actual_auxiliary_wire(request):
            pending, = bundle.client._attempt_reservation_store.pending()
            assert pending['work_id'].startswith('dark:')
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None
            late_wires.append(issued)
        bundle.state['handler'] = actual_auxiliary_wire

        # The witness response parses into a valid spec; execution returns a
        # genuine admission-grade verdict. The fold itself runs unmocked.
        witness_spec = object()
        parsed = []

        def parse_spec(llm_response, **kwargs):
            assert llm_response is not None
            parsed.append(kwargs['finding_key'])
            return witness_spec
        monkeypatch.setattr(dark_verify, 'parse_witness_response', parse_spec)

        executions = []

        def execute(spec, target_path, **kwargs):
            assert spec is witness_spec
            executions.append(True)
            if scenario == 'stale_source':
                # The source drifts between witness execution and the fold:
                # the staged confirmation must be rejected as stale.
                path = config.target_path / 'unit.py'
                path.write_text(path.read_text() + '# late source drift\n')
            elif scenario == 'successor_persistence':
                # Occupy the successor destination so retention cannot
                # complete: an uncertain persistence failure.
                observation, = (config.out_dir / 'late-observations').glob(
                    '*/observation.json')
                (observation.parent / 'successor.json').mkdir()
            verdict = 'refuted' if scenario == 'refuted_witness' else 'confirmed'
            return DarkVerifyResult(
                finding_key=finding_key, verdict=verdict, language='python',
                match_detail='unit', oracle_reliability='decisive',
                observed_status='exception',
                violation_observed=(verdict == 'confirmed'))
        monkeypatch.setattr(dark_verify, 'execute_witness', execute)

        orch._run_dark_verification(result, config, knowledge_runtime=runtime,
            llm_client=None, include_diagnostics=True, max_workers=1)

        assert parsed == [finding_key] and executions == [True]
        # The auxiliary witness attempt was reserved, dispatched and paid.
        assert len(late_wires) == 1
        assert len(bundle.state['requests']) == 2
        assert runtime._calls[key] == 2
        assert bundle.client.reported_spend_usd > before_spend
        assert bundle.client._attempt_reservation_store.pending() == []
        records = json.loads((config.out_dir / 'dark-verify-results.json').read_text())
        record, = [value for value in records if value['function'] == outcome.function]
        observations = list((config.out_dir / 'late-observations').glob('*/observation.json'))
        assert len(observations) == 1
        successors = list((config.out_dir / 'late-observations').glob('*/successor.json'))
        actions = [entry['action'] for entry in load_audit_log(config.out_dir)
                   if str(entry.get('action', '')).startswith('late_dark_fold_')]

        if scenario == 'valid_fold':
            # The confirmation applied exactly once, against a durable
            # predecessor-linked successor record.
            assert outcome.status == 'finding'
            assert 'dark_verify:sanitizer-violation' in outcome.evidence_tool
            assert result.findings == before_tally[0] + 1
            assert result.suspicious == before_tally[1] - 1
            assert result.reviewed == before_tally[2]
            assert record['late_fold'] == 'selected'
            assert record['status'] == 'finding'
            assert actions == ['late_dark_fold_selected']
            snapshot = committed_snapshot(row, out_dir=config.out_dir)
            assert snapshot is not None
            durable = descriptor(snapshot)
            fold = record['late_successor']
            assert fold['predecessor_commit'] == durable['commit_id']
            assert len(successors) == 1
            successor_path = config.out_dir / fold['successor_record']
            assert successor_path == successors[0]
            payload = json.loads(successor_path.read_text())
            run_binding = journal_mac.audit_log_run_binding(config.out_dir)
            assert payload['predecessor_commit'] == durable['commit_id']
            assert payload['run_binding'] == run_binding
            assert payload['occurrence'] == list(key)
            assert payload['pass_id'] == durable['pass_id']
            assert payload['material'] == before_material[0]
            assert payload['authoritative'] is False
            assert payload['billing_owner'] == 'original_runtime'
            assert payload['role'] == 'original-late-dark-successor-v1'
            assert payload['attempt_id_role'] == 'primary_owner_association_not_auxiliary_invoice'
            if fold['successor_stamped']:
                token = payload.pop('integrity')
                assert journal_mac.verify_audit_log_row(payload, token, run_binding)
            else:
                assert 'integrity' not in payload
            # The applied promotion legitimately advances the outcome past its
            # original G association; the completion gate now refuses rather
            # than serving the stale completion for the pre-witness material.
            with pytest.raises(SourceFoundationUnavailable):
                g.require_original_completion_or_publication(outcome)
            # Once-only: a repeated pass buys no second response, keeps the
            # successor bytes, and never counts the same work again.
            successor_bytes = successor_path.read_bytes()
            after_tally = (result.findings, result.suspicious, result.reviewed)
            orch._run_dark_verification(result, config, knowledge_runtime=runtime,
                llm_client=None, include_diagnostics=True, max_workers=1)
            assert len(bundle.state['requests']) == 2
            assert runtime._calls[key] == 2
            assert successor_path.read_bytes() == successor_bytes
            assert (result.findings, result.suspicious, result.reviewed) == after_tally
            assert outcome.status == 'finding'
        elif scenario == 'stale_source':
            # The newer source wins: the stale confirmation is demoted, the
            # complete observation stays retained, no successor is minted.
            assert outcome.status == 'suspicious'
            assert (result.findings, result.suspicious, result.reviewed,
                    result.total_cost_usd) == before_tally
            assert record['late_fold'] == 'stale_refused'
            assert record['status'] == 'suspicious'
            assert record['late_fold_error'] in (
                'KnowledgeCallRefused', 'SourceFoundationUnavailable')
            assert 'late_successor' not in record
            assert successors == []
            assert actions == ['late_dark_fold_stale_refused']
        elif scenario == 'successor_persistence':
            # Uncertain persistence failure: no authority applied, and the
            # consumed reservation remains consumed — a repeat buys nothing.
            assert outcome.status == 'suspicious'
            assert (result.findings, result.suspicious, result.reviewed,
                    result.total_cost_usd) == before_tally
            assert record['late_fold'] == 'publication_failed'
            assert record['status'] == 'suspicious'
            assert record['late_fold_error'] in ('IsADirectoryError', 'ValueError')
            assert 'late_successor' not in record
            assert actions == ['late_dark_fold_publication_failed']
            assert g.require_original_completion_or_publication(outcome) is commit
            orch._run_dark_verification(result, config, knowledge_runtime=runtime,
                llm_client=None, include_diagnostics=True, max_workers=1)
            assert len(bundle.state['requests']) == 2
            assert runtime._calls[key] == 2
            assert outcome.status == 'suspicious'
        else:
            # A refuted witness stages nothing, so the fold never runs.
            assert outcome.status == 'suspicious'
            assert (result.findings, result.suspicious, result.reviewed,
                    result.total_cost_usd) == before_tally
            assert record['verdict'] == 'refuted'
            assert 'late_fold' not in record
            assert successors == []
            assert actions == []
            assert g.require_original_completion_or_publication(outcome) is commit
        if scenario in ('successor_persistence', 'refuted_witness'):
            assert g._same_material(outcome, before_material)
        assert committed_snapshot(row, out_dir=config.out_dir) is not None
        assert g._DARK_SCOPE_RECORDS == {}
