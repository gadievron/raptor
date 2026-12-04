"""Post-snapshot fold helpers answer only to registration-time custody.

The window under test: the genuine committed-snapshot dependency has just
RETURNED inside the late-dark fold, and the descriptor / journal-MAC helpers
are about to run. A replacement installed exactly then must either be ignored
(source-module attribute swap: the fold holds def-time captured originals) or
refused callback-zero (dark-namespace alias swap: sealed custody identity).
"""
import json
import pytest
import sys
import threading
from contextlib import contextmanager

from core.audit import orchestrator as orch, dark_verify
from core.audit import dark_review_ownership as dark
from core.audit import ordinary_primary_publication as g
from core.audit.dark_verify._types import DarkVerifyResult
from core.audit.tests import test_ordinary_primary_durable_G as fixture
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.coverage import journal_mac, ordinary_commit
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@contextmanager
def _fold_window(sdk_clients, tmp_path, monkeypatch,
                 on_snapshot_return, exit_code=None, on_exit=None):
    """Drive the valid-fold flow; fire the hook at committed_snapshot RETURN.

    The hook fires once, via a profiler, at the 'return' event of the genuine
    committed-snapshot frame invoked from original_late_fold — i.e. inside the
    exact window between the snapshot authority and the descriptor/journal-MAC
    helper calls. `on_exit` fires once at the first subsequent exit of a frame
    running `exit_code`, so a planted replacement can be withdrawn the moment
    the attacked call refuses, before any rollback or bookkeeping runs.
    Yields the observables while the native case is still live, so completion
    gates and other live-object state can be asserted on.
    """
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
        before_material = g._material(outcome)
        before_tally = (result.findings, result.suspicious, result.reviewed,
                        result.total_cost_usd)
        key = ('unit.py', 'caller', 3)
        finding_key = f'{outcome.file}:{outcome.function}'

        def actual_auxiliary_wire(request):
            issued = runtime._resume_original_issued_unit(key)
            assert issued is not None
        bundle.state['handler'] = actual_auxiliary_wire

        witness_spec = object()
        monkeypatch.setattr(dark_verify, 'parse_witness_response',
                            lambda llm_response, **kwargs: witness_spec)

        def execute(spec, target_path, **kwargs):
            assert spec is witness_spec
            return DarkVerifyResult(
                finding_key=finding_key, verdict='confirmed', language='python',
                match_detail='unit', oracle_reliability='decisive',
                observed_status='exception', violation_observed=True)
        monkeypatch.setattr(dark_verify, 'execute_witness', execute)

        snapshot_code = vars(dark)['committed_snapshot'].__code__
        fold_code = dark.original_late_fold.__code__
        fired = []
        exited = []

        def profiler(frame, event, arg):
            if event != 'return':
                return
            if frame.f_code is snapshot_code and not fired:
                caller = frame.f_back
                while caller is not None and caller.f_code is not fold_code:
                    caller = caller.f_back
                if caller is not None:
                    fired.append(True)
                    on_snapshot_return()
            elif (fired and not exited and on_exit is not None
                    and frame.f_code is exit_code):
                exited.append(True)
                on_exit()

        threading.setprofile(profiler)
        sys.setprofile(profiler)
        try:
            orch._run_dark_verification(result, config, knowledge_runtime=runtime,
                llm_client=None, include_diagnostics=True, max_workers=1)
        finally:
            sys.setprofile(None)
            threading.setprofile(None)
        assert fired == [True]
        if on_exit is not None:
            assert exited == [True]

        records = json.loads((config.out_dir / 'dark-verify-results.json').read_text())
        record, = [value for value in records if value['function'] == outcome.function]
        successors = list((config.out_dir / 'late-observations').glob('*/successor.json'))
        assert g._DARK_SCOPE_RECORDS == {}
        yield {'outcome': outcome, 'result': result, 'config': config,
               'record': record, 'successors': successors, 'key': key,
               'commit': commit, 'before_material': before_material,
               'before_tally': before_tally}


@pytest.mark.slow
def test_source_module_helper_swap_in_fold_window_is_inert(
        sdk_clients, tmp_path, monkeypatch):
    # Replacements planted on the source modules at the genuine snapshot
    # RETURN: the fold must keep its registration-time captured originals, so
    # the forgeries never execute FROM THE FOLD and the successor carries
    # genuine authority. (Unrelated call sites elsewhere in the run resolve
    # module attributes legitimately; the forgeries delegate for those and
    # record only calls arriving from the fold frame — the seam under test.)
    callbacks: list[str] = []
    fold_code = dark.original_late_fold.__code__
    originals = {
        'descriptor': ordinary_commit.descriptor,
        'audit_log_run_binding': journal_mac.audit_log_run_binding,
        'mint_audit_log_row': journal_mac.mint_audit_log_row,
        'verify_audit_log_row': journal_mac.verify_audit_log_row,
    }

    def forged(name):
        def helper(*arguments, **keywords):
            # Only a call issued BY the fold body is the attacked seam;
            # genuine helpers and retention code reached from the fold
            # resolve these module attributes legitimately deeper down.
            if sys._getframe(1).f_code is fold_code:
                callbacks.append(name)
            return originals[name](*arguments, **keywords)
        return helper

    def swap():
        ordinary_commit.descriptor = forged('descriptor')
        journal_mac.audit_log_run_binding = forged('audit_log_run_binding')
        journal_mac.mint_audit_log_row = forged('mint_audit_log_row')
        journal_mac.verify_audit_log_row = forged('verify_audit_log_row')

    try:
        with _fold_window(sdk_clients, tmp_path, monkeypatch, swap) as held:
            assert callbacks == []
            record = held['record']
            assert record['late_fold'] == 'selected'
            assert held['outcome'].status == 'finding'
            assert len(held['successors']) == 1
            payload = json.loads(held['successors'][0].read_text())
            run_binding = originals['audit_log_run_binding'](held['config'].out_dir)
            assert payload['run_binding'] == run_binding
            assert payload['occurrence'] == list(held['key'])
            if record['late_successor']['successor_stamped']:
                token = payload.pop('integrity')
                assert originals['verify_audit_log_row'](payload, token, run_binding)
    finally:
        ordinary_commit.descriptor = originals['descriptor']
        journal_mac.audit_log_run_binding = originals['audit_log_run_binding']
        journal_mac.mint_audit_log_row = originals['mint_audit_log_row']
        journal_mac.verify_audit_log_row = originals['verify_audit_log_row']


@pytest.mark.slow
def test_dark_alias_swap_in_fold_window_refused_without_callbacks(
        sdk_clients, tmp_path, monkeypatch):
    # The same window, attacking the dark module's own helper alias: sealed
    # custody identity refuses the very next dependency invocation, the
    # forgery never runs, and no successor authority is minted.
    callbacks: list[str] = []
    namespace = vars(dark)
    genuine = dict.get(namespace, 'descriptor')

    def forged_descriptor(*arguments, **keywords):
        callbacks.append('descriptor')
        return {}

    def swap():
        dict.__setitem__(namespace, 'descriptor', forged_descriptor)

    def withdraw():
        # Withdrawn the moment the attacked dependency invocation refuses
        # (its frame exits raising): rollback and bookkeeping then run
        # against the genuine namespace, exactly as a real attacker who
        # swaps-and-restores inside the window would leave it.
        if genuine is None:
            if dict.get(namespace, 'descriptor') is forged_descriptor:
                dict.__delitem__(namespace, 'descriptor')
        else:
            dict.__setitem__(namespace, 'descriptor', genuine)

    try:
        with _fold_window(
                sdk_clients, tmp_path, monkeypatch, swap,
                exit_code=g._invoke_original_dark_dependency.__code__,
                on_exit=withdraw) as held:
            assert callbacks == []
            record = held['record']
            assert record['late_fold'] == 'publication_failed'
            assert record['late_fold_error'] == 'ValueError'
            assert 'late_successor' not in record
            assert held['successors'] == []
            outcome, result = held['outcome'], held['result']
            assert outcome.status == 'suspicious'
            assert (result.findings, result.suspicious, result.reviewed,
                    result.total_cost_usd) == held['before_tally']
            # No authority applied: the original completion still serves,
            # with the pre-witness material intact.
            assert g.require_original_completion_or_publication(outcome) is held['commit']
            assert g._same_material(outcome, held['before_material'])
    finally:
        withdraw()
