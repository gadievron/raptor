"""UNRUN: original source G, real SDK transport and actual Python witnesses.

Only the model HTTP transport is the repository SDKMockTransport. No executor,
classifier, owner, G, journal writer or completion predicate is replaced. Faults
observe actual original CALL/RETURN boundaries after original work has run.
"""
from contextlib import contextmanager
from copy import copy
import json
import sys
from time import monotonic

import pytest

from core.audit import orchestrator as orch, ordinary_primary_publication as publication
from core.audit import original_differential_ownership as differential
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.dark_verify import _execute as execution
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata  # noqa: F401
from core.audit.tests.test_original_flow_member_ack import invoke_acknowledged_processor
from core.audit.tests.test_original_ordinary_source_producer import original_native_case
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.coverage.journal import load_entries
from core.coverage.ordinary_commit import row_admitted


@contextmanager
def native_family(sdk_clients, tmp_path, *, peers=3, unit_limit=6, prior_status='clean', long_body=False, relation=False):
    def configure(config):
        config.unit_model_call_limit = unit_limit
        # Four genuine initial reviews and actual sandboxed executions are a
        # stress fixture; this finite deadline does not alter product defaults.
        config.run_deadline_monotonic = monotonic() + 1800
    with original_native_case(sdk_clients, tmp_path, token_cap=30000,
            before_runtime_configure=configure) as (runtime, config, first, bundle):
        path = config.target_path / 'unit.py'
        if relation:
            first = {**first, 'source':'def caller(x):\n    return x\n'}
            path.write_text('class foo_t:\n    pass\n' + first['source'])
        path.write_text(path.read_text() + ''.join(
            (f"def peer{index}(x):\n    return abs(x)\n" if relation else
             f"def peer{index}():\n    raise ValueError('reject')\n") for index in range(peers)))
        quotes = []
        def actual_wire(request):
            from core.audit.knowledge_calls import _current, _Scope
            scope = _current.get()
            assert type(scope) is _Scope and not scope.closed.is_set()
            with bundle.client._stats_lock:
                active = tuple(bundle.client._prepared_resource_reservations)
            rows = [row for row in bundle.client._attempt_reservation_store.pending()
                if row['attempt_id'] in active and row['work_id'] == scope.work_id
                and tuple(row['beneficiaries']) == scope.beneficiaries]
            assert len(rows) == 1
            row, = rows
            assert 0 < row['reservation_tokens'] <= 30000
            assert 0 <= row['reservation_usd'] <= 0.12
            quotes.append((row['attempt_id'], row['work_id'], tuple(row['beneficiaries'])))
        bundle.state['handler'] = actual_wire
        contexts = [first] + [{'file':'unit.py', 'function':f'peer{index}',
            'line_start':5+2*index, 'line_end':6+2*index,
            'source':(f"def peer{index}(x):\n    return abs(x)\n" if relation else
                      f"def peer{index}():\n    raise ValueError('reject')\n"), 'language':'python'}
            for index in range(peers)]
        result = orch.OrchestratorResult()
        originals = []
        for context in contexts:
            outcome, actual, gap, receipts = invoke_acknowledged_processor(runtime, config, bundle,
                occurrence=context, prior_result=result,
                status=prior_status if context is first else 'clean')
            assert actual is result and len(receipts) == 1
            assert sum(item is outcome for item in result.outcomes) == 1
            assert publication.require_original_completion_or_publication(outcome)
            originals.append(outcome)
        config.inventory = {'files':[{'path':'unit.py', 'items':[
            {'kind':'function', 'name':context['function'], 'line_start':context['line_start'],
             'line_end':context['line_end'], 'sloc':2} for context in contexts]}]}
        bundle.state['handler'] = actual_wire
        proposal = {'contract':'accept-reject-equivalence', 'vectors':[{'args':[], 'kwargs':{}}]}
        if long_body:
            proposal['advisory_padding'] = 'bounded full original proposal ' * 1200
        if relation:
            proposal = {'contract':'return-equivalence', 'vectors':[{'args':[0], 'kwargs':{}}]}
        text = json.dumps(proposal)
        relation_text = json.dumps({'relation':'Equal absolute values should agree.',
            'pairs':[{'left':{'args':[-1]},'right':{'args':[1]}}],
            'differ':{'left':{'args':[0]},'right':{'args':[2]}}})
        def actual_proposal_response(response):
            message = response['choices'][0]['message']
            assert not message.get('tool_calls')
            message['content'] = (relation_text if relation and len(bundle.state['requests']) > peers+2 else text)
            return response
        bundle.state['transform'] = actual_proposal_response
        lead = {'dimension':'guard-predicate', 'file':'unit.py', 'function':'caller', 'line':3,
            'description':'The deviant accepts the same empty vector all original peers reject.',
            'family_functions':[{'file':'unit.py', 'function':context['function'], 'line':context['line_start']}
                                for context in contexts[1:]]}
        assert len(bundle.state['requests']) == peers + 1
        yield runtime, config, bundle, result, originals, lead, quotes, text


def run_native(runtime, config, result, leads):
    # A supplied public proposal callable must never be used in native mode;
    # the actual original SDK client/Scope is the sole model route.
    def forbidden_public_proposal(*args, **kwargs):
        pytest.fail('native differential used an unowned public proposal callable')
    return orch._run_differential_verification(result, config, {'leads':leads},
        llm_client=forbidden_public_proposal, knowledge_runtime=runtime)


def run_refused(runtime, config, result, leads):
    try:
        return run_native(runtime, config, result, leads)
    except KnowledgeCallRefused as error:
        assert type(error) is KnowledgeCallRefused
        assert error.reason in ('unit_admission', 'checkpoint_original_admission_unavailable')
        return None


@contextmanager
def original_return_observer(callback, *, targets=None):
    previous = sys.getprofile()
    if targets is not None and previous is None:
        from core.audit.tests._targeted_frame_observer import TargetedFrameObserver
        targeted = TargetedFrameObserver(callback, targets).start()
        try:
            yield
        finally:
            targeted.close()
        return
    # Preserve the original profiler chain/order and broad API when a prior
    # profiler exists or the caller has not explicitly supplied exact targets.
    def observe(frame, event, value):
        if previous is not None:
            previous(frame, event, value)
        callback(frame, event, value)
    sys.setprofile(observe)
    try:
        yield
    finally:
        sys.setprofile(previous)


def native_rows(config):
    rows = load_entries(config.out_dir, fresh=True)
    assert all(row_admitted(row, out_dir=config.out_dir) for row in rows)
    return rows


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('long_body,prior_status', [(False,'clean'), (True,'clean'), (False,'finding')])
def test_actual_differential_directional_successor_and_once_only_billing(sdk_clients, tmp_path, long_body, prior_status):
    with native_family(sdk_clients, tmp_path, long_body=long_body, prior_status=prior_status) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        store = bundle.client._attempt_reservation_store
        controller = hooks.original_controller(runtime)
        before_cost = store.known_spend_usd
        before_result_cost = result.total_cost_usd
        keys = tuple((outcome.file, outcome.function, outcome.line) for outcome in originals)
        before = {key: runtime._calls[key] for key in keys}
        before_rows = native_rows(config)
        assert run_native(runtime, config, result, [lead]) == []
        assert len(bundle.state['requests']) == 5 and len(quotes) == 5
        assert all(runtime._calls[key] == before[key]+1 for key in keys)
        assert all(controller.state.floor(key)['calls'] == before[key]+1 for key in keys)
        paid = [row for row in store.reported() if row['work_id'].startswith('differential:')]
        assert len(paid) == 1 and paid[0]['billing_state'] == 'reported'
        assert store.known_spend_usd == pytest.approx(before_cost + paid[0]['cost_usd'])
        assert result.total_cost_usd == pytest.approx(before_result_cost + paid[0]['cost_usd'])
        assert result.cost_tracker.phases['differential'].calls == 1
        assert result.cost_tracker.phases['differential'].cost_usd == pytest.approx(paid[0]['cost_usd'])
        assert not store.pending() and not runtime._unknown_calls
        outcome = result.outcomes[0]
        assert outcome is not originals[0] and outcome.status == 'finding'
        assert 'differential:confirmed' in outcome.evidence_tool
        assert all(result.outcomes[index] is originals[index] for index in range(1,4))
        assert publication.require_original_completion_or_publication(outcome)
        assert len(native_rows(config)) == len(before_rows)+1
        from core.audit.report import generate_report, write_report, write_markdown_report
        report = generate_report(config.out_dir, target_path=config.target_path)
        saved = json.loads(write_report(report,config.out_dir).read_text())
        assert saved['stats']['finding'] == 1 and saved['stats']['reviewed'] == 4
        assert 'caller' in write_markdown_report(report,config.out_dir).read_text()
        records = json.loads((config.out_dir/'differential-results.json').read_text())
        assert records[0]['promoted'] is True
        assert records[0]['fold']['applied'] == 'published-original-differential'
        artifacts = list((config.out_dir/'differential-proposals').glob('*.json'))
        assert len(artifacts) == 1
        captured = json.loads(artifacts[0].read_text())
        assert captured['response'] == text and captured['authoritative'] is False
        assert captured['source_verified'] is False and len(captured['members']) == 4
        assert len(list((config.out_dir/'differential-witnesses').glob('*/*.json'))) == 4
        assert not differential._ACTIVE_DIFFERENTIAL.get()
        assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None
        assert not runtime._reserving


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault', ['copied-outcome', 'missing-ACK', 'source-drift', 'owner-generation', 'unknown', 'governor'])
def test_original_selection_refuses_before_new_sdk(sdk_clients, tmp_path, fault):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        key = ('unit.py','caller',3)
        owner = runtime._assessment_owners.current[key]
        rows = native_rows(config)
        if fault == 'copied-outcome':
            result.outcomes[0] = copy(originals[0])
        elif fault == 'missing-ACK':
            owner.registry.primary_publications.pop(key)
        elif fault == 'source-drift':
            (config.target_path/'unit.py').write_text((config.target_path/'unit.py').read_text()+'# drift\n')
        elif fault == 'owner-generation':
            object.__setattr__(owner,'generation',owner.generation+1)
        elif fault == 'unknown':
            runtime._unknown_calls.add(key)
        else:
            config.unit_model_call_limit += 1
        run_refused(runtime, config, result, [lead])
        assert len(bundle.state['requests']) == 4 and len(quotes) == 4
        assert all(outcome.status == 'clean' for outcome in result.outcomes)
        assert len(native_rows(config)) == len(rows)
        assert not bundle.client._attempt_reservation_store.pending()
        assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None


@pytest.mark.slow
@pytest.mark.fresh_process
def test_original_configured_call_exhaustion_is_not_refunded_or_raised(sdk_clients, tmp_path):
    with native_family(sdk_clients, tmp_path, unit_limit=1) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        run_refused(runtime, config, result, [lead])
        assert len(bundle.state['requests']) == 4
        assert config.unit_model_call_limit == runtime._policy['max_model_calls'] == 1
        assert all(runtime._calls[(outcome.file,outcome.function,outcome.line)] == 1 for outcome in originals)
        assert not bundle.client._attempt_reservation_store.pending()
        assert not runtime._reserving


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault', ['witness-status', 'witness-body', 'vector', 'source', 'material', 'primary', 'policy', 'proposal-file', 'witness-file'])
def test_actual_return_window_changes_cannot_publish(sdk_clients, tmp_path, fault):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        calls = []
        code = execution.execute_witness.__code__
        def actual_return(frame, event, value):
            if event != 'return' or frame.f_code is not code or calls:
                return
            calls.append(value)
            if fault == 'witness-status':
                value.observed_status = 'exception'
            elif fault == 'witness-body':
                value.actual_return += ' changed'
            elif fault == 'vector':
                frame.f_locals['spec'].args.append('changed-after-real-execution')
            elif fault == 'source':
                path = config.target_path/'unit.py'
                path.write_text(path.read_text()+'# after execution\n')
            elif fault == 'material':
                originals[0].body += ' changed'
            elif fault == 'policy':
                runtime._policy['max_model_calls'] += 1
            elif fault == 'primary':
                runtime._assessment_owners.current[('unit.py','caller',3)].primary_input_required = False
            elif fault == 'proposal-file':
                path, = (config.out_dir/'differential-proposals').glob('*.json')
                path.write_text('{}\n')
            else:
                # The next original retention writes this exact name; reject
                # its real no-clobber write rather than mocking the writer.
                folder, = (config.out_dir/'differential-proposals').glob('*.json')
                destination = config.out_dir/'differential-witnesses'/folder.stem/'0.json'
                destination.parent.mkdir(parents=True)
                destination.write_text('{}\n')
        before_rows = native_rows(config)
        with original_return_observer(actual_return, targets=[(code, {'call', 'return'})]):
            run_refused(runtime, config, result, [lead])
        assert len(calls) == 1, 'the real original Python witness must have returned'
        assert len(bundle.state['requests']) == 5
        assert result.outcomes[0] is originals[0]
        assert all(outcome.status == 'clean' for outcome in result.outcomes)
        assert len(native_rows(config)) == len(before_rows)
        assert not bundle.client._attempt_reservation_store.pending()
        assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None
        assert not runtime._reserving


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault', ['source', 'lost-ACK'])
def test_actual_consumption_WAL_failure_retains_unknown_floor_without_new_sdk(sdk_clients, tmp_path, fault):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        controller = hooks.original_controller(runtime)
        code = type(controller)._append.__code__
        fired = []
        def after_real_append(frame, event, value):
            if (event == 'return' and frame.f_code is code and frame.f_locals.get('kind') == 'consumption_reserved'
                    and frame.f_locals.get('body',{}).get('work_id','').startswith('differential:') and not fired):
                fired.append(value)
                if fault == 'lost-ACK':
                    raise OSError('genuine differential WAL appended; return receipt lost')
                path = config.target_path/'unit.py'
                path.write_text(path.read_text()+'# after durable reservation\n')
        with original_return_observer(after_real_append, targets=[(code, {'call', 'return'})]):
            run_refused(runtime, config, result, [lead])
        keys = {(outcome.file,outcome.function,outcome.line) for outcome in originals}
        assert len(fired) == 1 and len(bundle.state['requests']) == 4
        assert keys <= runtime._unknown_calls
        assert all(controller.state.floor(key)['calls'] >= 2 and runtime._calls[key] >= 2 for key in keys)
        assert all(outcome.status == 'clean' for outcome in result.outcomes)
        assert not bundle.client._attempt_reservation_store.pending()
        assert not runtime._reserving


@pytest.mark.slow
@pytest.mark.fresh_process
def test_public_copied_and_foreign_proofs_never_get_authority_or_callbacks(sdk_clients, tmp_path):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        callbacks = []
        class Foreign:
            def __getattribute__(self, name):
                callbacks.append(name)
                raise AssertionError('foreign getter invoked')
        assert differential.original_differential_promotion_current(Foreign(), None, physical=True) is False
        assert differential.original_differential_promotion_current({'role':'differential'}, None, physical=True) is False
        with pytest.raises(ValueError, match='not_original_frame'):
            differential.capture_original_differential(runtime, result, config, lead, lead['family_functions'])
        assert callbacks == [] and len(bundle.state['requests']) == 4


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_family_validated_relation_gets_distinct_synchronous_G(sdk_clients, tmp_path):
    with native_family(sdk_clients, tmp_path, relation=True) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        store = bundle.client._attempt_reservation_store
        before = store.known_spend_usd
        run_native(runtime, config, result, [lead])
        assert len(bundle.state['requests']) == len(quotes) == 6
        assert all(runtime._calls[(outcome.file,outcome.function,outcome.line)] == 3 for outcome in originals)
        paid = [row for row in store.reported() if row['work_id'].startswith('differential:')]
        assert len(paid) == 2 and store.known_spend_usd == pytest.approx(before+sum(row['cost_usd'] for row in paid))
        assert result.cost_tracker.phases['differential'].calls == 2
        outcome = result.outcomes[0]
        assert outcome is not originals[0] and outcome.status == 'finding'
        assert 'differential:relation-violation' in outcome.evidence_tool
        assert publication.require_original_completion_or_publication(outcome)
        records = json.loads((config.out_dir/'differential-results.json').read_text())
        assert records[0]['promoted'] is False and records[0]['verdict'] == 'family-agrees'
        assert records[1]['promoted'] is True and records[1]['controls_passed'] and records[1]['family_validated']
        assert len(native_rows(config)) == 5
        assert len(list((config.out_dir/'differential-witnesses').glob('*/*.json'))) == 16
        assert not store.pending() and not runtime._unknown_calls and not runtime._reserving


@pytest.mark.slow
@pytest.mark.fresh_process
def test_known_post_ACK_refusal_keeps_signed_history_without_visible_or_current_grant(sdk_clients, tmp_path):
    from core.audit.primary_review_input import SourceFoundationUnavailable
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        owner = runtime._assessment_owners.current[('unit.py','caller',3)]
        code = publication.require_original_completion_or_publication.__code__
        fired = []
        def actual_ack(frame, event, value):
            if (event == 'return' and frame.f_code is code and frame.f_locals.get('outcome') is not originals[0]
                    and getattr(frame.f_locals.get('outcome'), 'evidence_tool', '') == 'differential:confirmed'
                    and not fired):
                fired.append(value)
                object.__setattr__(owner,'generation',owner.generation+1)
        with original_return_observer(actual_ack, targets=[(code, {'call', 'return'})]):
            run_refused(runtime, config, result, [lead])
        assert len(fired) == 1 and len(bundle.state['requests']) == 5
        assert result.outcomes[0] is originals[0] and originals[0].status == 'clean'
        assert len(native_rows(config)) == 5, 'the actual paid acknowledged row remains historical DATA'
        with pytest.raises(SourceFoundationUnavailable):
            publication.require_original_completion_or_publication(originals[0])
        assert not bundle.client._attempt_reservation_store.pending()
        records = json.loads((config.out_dir/'differential-results.json').read_text())
        assert not any(record.get('promoted') for record in records)
        assert records[0]['fold']['applied'] == 'none'


@pytest.mark.slow
@pytest.mark.fresh_process
def test_other_original_occurrence_progresses_after_differential_source_refusal(sdk_clients, tmp_path):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        other = config.target_path/'other.py'
        other.write_text('def independent():\n    return 17\n')
        code = execution.execute_witness.__code__
        fired = []
        def actual_return(frame, event, value):
            if event == 'return' and frame.f_code is code and not fired:
                fired.append(value)
                path = config.target_path/'unit.py'
                path.write_text(path.read_text()+'# genuine post-execution drift\n')
        with original_return_observer(actual_return, targets=[(code, {'call', 'return'})]):
            run_refused(runtime, config, result, [lead])
        assert len(fired) == 1 and len(bundle.state['requests']) == 5
        context = {'file':'other.py','function':'independent','line_start':1,'line_end':2,
                   'source':'def independent():\n    return 17\n','language':'python'}
        # The existing genuine producer supplies the unrelated owner/SDK/G;
        # there is no fabricated completion, restored lease or refilled floor.
        outcome, actual, gap, receipts = invoke_acknowledged_processor(runtime,config,bundle,
            occurrence=context, prior_result=result)
        assert actual is result and len(receipts) == 1 and len(bundle.state['requests']) == 6
        assert publication.require_original_completion_or_publication(outcome)
        assert runtime._calls[('other.py','independent',1)] == 1
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert not bundle.client._attempt_reservation_store.pending()


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_sdk_unknown_usage_keeps_hold_and_durable_floor(sdk_clients, tmp_path):
    import httpx
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        before_cost = bundle.client._attempt_reservation_store.known_spend_usd
        before_result = result.total_cost_usd
        actual_wire = bundle.state['handler']
        def lost_response(request):
            actual_wire(request)
            raise httpx.ReadError('actual native differential response lost', request=request)
        bundle.state['handler'] = lost_response
        run_refused(runtime, config, result, [lead])
        assert len(bundle.state['requests']) == 5
        pending = bundle.client._attempt_reservation_store.pending()
        assert len(pending) == 1 and pending[0]['work_id'].startswith('differential:')
        assert pending[0]['reservation_tokens'] > 0 and pending[0]['reservation_usd'] > 0
        keys = {(outcome.file,outcome.function,outcome.line) for outcome in originals}
        assert keys <= runtime._unknown_calls
        controller = hooks.original_controller(runtime)
        assert all(runtime._calls[key] >= 2 and controller.state.floor(key)['calls'] >= 2 for key in keys)
        assert bundle.client._attempt_reservation_store.known_spend_usd == before_cost
        assert result.total_cost_usd == before_result
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert not any((config.out_dir/'differential-proposals').glob('*.json'))
        assert not runtime._reserving and execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_diagnostic_write_failure_precedes_visible_native_mutation(sdk_clients, tmp_path):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        failure = OSError('original differential diagnostic write refused')
        code = orch.save_json.__code__
        observed = []
        def stop_original_write(frame, event, value):
            if event == 'call' and frame.f_code is code:
                path = frame.f_locals.get('path')
                if path is not None and str(path).endswith('/differential-results.json'):
                    observed.append(frame)
                    raise failure
        with original_return_observer(stop_original_write, targets=[(code, {'call', 'return'})]), pytest.raises(OSError) as caught:
            run_native(runtime, config, result, [lead])
        assert caught.value is failure and len(observed) == 1
        assert len(bundle.state['requests']) == 5
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert len(native_rows(config)) == 4
        assert len(list((config.out_dir/'differential-witnesses').glob('*/*.json'))) == 4
        assert result.cost_tracker.phases['differential'].calls == 1
        assert not bundle.client._attempt_reservation_store.pending()
        assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None


@pytest.mark.slow
@pytest.mark.fresh_process
def test_original_cancellation_after_actual_WAL_is_primary_and_never_refunded(sdk_clients, tmp_path):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        controller = hooks.original_controller(runtime)
        code = type(controller)._append.__code__
        cancellation = KeyboardInterrupt('actual differential WAL return cancellation')
        fired = []
        def cancel_after_append(frame, event, value):
            if (event == 'return' and frame.f_code is code and frame.f_locals.get('kind') == 'consumption_reserved'
                    and frame.f_locals.get('body',{}).get('work_id','').startswith('differential:') and not fired):
                fired.append(value)
                raise cancellation
        with original_return_observer(cancel_after_append, targets=[(code, {'call', 'return'})]), pytest.raises(KeyboardInterrupt) as caught:
            run_native(runtime, config, result, [lead])
        assert caught.value is cancellation and len(fired) == 1
        assert len(bundle.state['requests']) == 4
        keys = {(outcome.file,outcome.function,outcome.line) for outcome in originals}
        assert keys <= runtime._unknown_calls
        assert all(controller.state.floor(key)['calls'] >= 2 and runtime._calls[key] >= 2 for key in keys)
        assert not bundle.client._attempt_reservation_store.pending()
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert not runtime._reserving and differential._ACTIVE_DIFFERENTIAL.get() is None


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize("boundary",["stage","installer"])
def test_original_copy_return_cannot_supply_new_report_material(sdk_clients, tmp_path, boundary):
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        code = publication._copy_outcome.__code__
        from core.audit import ordinary_generation_transition as generations
        parent = (differential.stage_original_differential_promotion.__code__ if boundary == "stage" else
                  generations._install_original_postprocessing.__code__)
        fired = []
        def changed_copy(frame,event,value):
            if event == 'return' and frame.f_code is code and frame.f_back.f_code is parent and not fired:
                fired.append(value)
                value.body += ' forged at the actual clone return'
        with original_return_observer(changed_copy, targets=[(code, {'call', 'return'})]):
            run_refused(runtime,config,result,[lead])
        assert len(fired) == 1 and len(bundle.state['requests']) == 5
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert len(native_rows(config)) == 4
        assert not bundle.client._attempt_reservation_store.pending()
        assert result.cost_tracker.phases['differential'].calls == 1


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_executor_return_joint_callback_profile_substitution_is_never_called(sdk_clients, tmp_path):
    from types import FunctionType
    with native_family(sdk_clients, tmp_path) as case:
        runtime, config, bundle, result, originals, lead, quotes, text = case
        original_callback = differential.capture_original_differential_witness_return
        original_binding = execution._ORIGINAL_DIFFERENTIAL_BINDING
        def foreign_callback(gate, value):
            raise AssertionError('jointly rebound foreign witness callback invoked')
        fake = FunctionType(foreign_callback.__code__,vars(differential))
        code = execution._execute_witness.__code__
        fired, foreign_calls = [], []
        def actual_return(frame,event,value):
            if event == 'call' and frame.f_code is fake.__code__:
                foreign_calls.append(frame)
            if event == 'return' and frame.f_code is code and not fired:
                fired.append(value)
                differential.capture_original_differential_witness_return = fake
                execution._ORIGINAL_DIFFERENTIAL_BINDING = (fake,fake.__code__,vars(differential))
        try:
            with original_return_observer(actual_return, targets=[(fake.__code__, {'call', 'return'}), (code, {'call', 'return'})]):
                run_refused(runtime,config,result,[lead])
            assert len(fired) == 1 and foreign_calls == []
            assert len(bundle.state['requests']) == 5
            assert result.cost_tracker.phases['differential'].calls == 1
            assert all(result.outcomes[index] is originals[index] for index in range(4))
            assert len(native_rows(config)) == 4
            assert not bundle.client._attempt_reservation_store.pending()
            assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None
        finally:
            # Restore the exact original definition pointers after the negative
            # observation, never create a new issuer or rebaseline custody.
            differential.capture_original_differential_witness_return = original_callback
            execution._ORIGINAL_DIFFERENTIAL_BINDING = original_binding


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['kind','files-container','items-container'])
def test_actual_executor_return_rechecks_original_inventory_kind_and_containers(sdk_clients,tmp_path,fault):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        code=execution.execute_witness.__code__
        fired=[]
        def actual_return(frame,event,value):
            if event=='return' and frame.f_code is code and not fired:
                fired.append(value)
                if fault=='kind':config.inventory['files'][0]['items'][0]['kind']='class'
                elif fault=='files-container':config.inventory['files']=list(config.inventory['files'])
                else:config.inventory['files'][0]['items']=list(config.inventory['files'][0]['items'])
        with original_return_observer(actual_return, targets=[(code, {'call', 'return'})]):
            run_refused(runtime,config,result,[lead])
        assert len(fired)==1 and len(bundle.state['requests'])==5
        assert result.cost_tracker.phases['differential'].calls==1
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert len(native_rows(config))==4
        assert not bundle.client._attempt_reservation_store.pending()
        assert not runtime._reserving and execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('alias',['_original_differential_member_ack_matches','_original_differential_member_ack_current','_original_differential_definition_current'])
def test_actual_executor_return_G_reader_replacement_never_invokes_foreign_callback(sdk_clients,tmp_path,alias):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        original=getattr(publication,alias)
        def foreign(*arguments,**keywords):
            raise AssertionError('foreign differential G reader invoked')
        code=execution.execute_witness.__code__
        fired,foreign_calls=[],[]
        def actual_return(frame,event,value):
            if event=='call' and frame.f_code is foreign.__code__:foreign_calls.append(frame)
            if event=='return' and frame.f_code is code and not fired:
                fired.append(value)
                setattr(publication,alias,foreign)
        try:
            with original_return_observer(actual_return, targets=[(foreign.__code__, {'call', 'return'}), (code, {'call', 'return'})]):
                run_refused(runtime,config,result,[lead])
            assert len(fired)==1 and foreign_calls==[]
            assert len(bundle.state['requests'])==5
            assert result.cost_tracker.phases['differential'].calls==1
            assert all(result.outcomes[index] is originals[index] for index in range(4))
            assert len(native_rows(config))==4
            assert not bundle.client._attempt_reservation_store.pending()
            assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None
        finally:
            setattr(publication,alias,original)


@pytest.mark.slow
@pytest.mark.fresh_process
def test_actual_executor_return_missing_custody_foreign_key_is_refused_before_equality(sdk_clients,tmp_path):
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        namespace=vars(publication)
        original=namespace['_DIFFERENTIAL_STATE_CUSTODY']
        comparisons=[]
        class ForeignKey:
            def __hash__(self):return hash('_DIFFERENTIAL_STATE_CUSTODY')
            def __eq__(self,other):
                comparisons.append(other)
                return False
        key=ForeignKey()
        fired=[]
        code=execution.execute_witness.__code__
        def actual_return(frame,event,value):
            if event=='return' and frame.f_code is code and not fired:
                fired.append(value)
                namespace.pop('_DIFFERENTIAL_STATE_CUSTODY')
                namespace[key]=object()
                comparisons.clear()  # Exclude deliberate test insertion.
        try:
            with original_return_observer(actual_return, targets=[(code, {'call', 'return'})]):
                run_refused(runtime,config,result,[lead])
            assert len(fired)==1 and comparisons==[]
            assert len(bundle.state['requests'])==5
            assert result.cost_tracker.phases['differential'].calls==1
            assert all(result.outcomes[index] is originals[index] for index in range(4))
            assert len(native_rows(config))==4
            assert not bundle.client._attempt_reservation_store.pending()
            assert execution._ORIGINAL_DIFFERENTIAL_RETURN.get() is None
        finally:
            namespace.pop(key,None)
            namespace['_DIFFERENTIAL_STATE_CUSTODY']=original


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['snapshot-context','snapshot-source','snapshot-runtime','receipt-context','class-property'])
def test_actual_primary_reader_return_cannot_rebind_differential_member(sdk_clients,tmp_path,fault):
    from core.audit import primary_review_input as primary
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        receipt=publication._g_read(publication._ticket(originals[0]),'receipt')
        assert type(receipt) is primary.PrimaryReviewInput
        assert primary.PrimaryReviewInput not in publication._LAYOUTS
        original_context=receipt.context
        missing=object()
        original_property=vars(primary.PrimaryReviewInput).get('context',missing)
        reader_code=publication._read_g_fields.__code__
        fired,callbacks=[],[]
        class Foreign:
            def __getattribute__(self,name):
                callbacks.append(name)
                raise AssertionError('foreign projected runtime getter')
        def forbidden_context(self):
            callbacks.append('context property')
            raise AssertionError('foreign primary context property')
        def actual_return(frame,event,value):
            if (event=='return' and frame.f_code is reader_code and frame.f_locals.get('value') is receipt
                    and frame.f_locals.get('layout') is differential._PRIMARY_INPUT_READER[0] and not fired):
                fired.append(value)
                if fault=='snapshot-context':value['context']=dict(value['context'])
                elif fault=='snapshot-source':value['source']=copy(value['source'])
                elif fault=='snapshot-runtime':value['runtime']=Foreign()
                elif fault=='receipt-context':object.__setattr__(receipt,'context',dict(original_context))
                else:setattr(primary.PrimaryReviewInput,'context',property(forbidden_context))
        try:
            with original_return_observer(actual_return, targets=[(reader_code, {'call', 'return'})]):
                run_refused(runtime,config,result,[lead])
            assert len(fired)==1 and callbacks==[]
            assert len(bundle.state['requests'])==4
            assert all(result.outcomes[index] is originals[index] for index in range(4))
            assert primary.PrimaryReviewInput not in publication._LAYOUTS
            assert not bundle.client._attempt_reservation_store.pending()
        finally:
            if original_property is missing:
                if 'context' in vars(primary.PrimaryReviewInput):delattr(primary.PrimaryReviewInput,'context')
            else:setattr(primary.PrimaryReviewInput,'context',original_property)
            object.__setattr__(receipt,'context',original_context)


@pytest.mark.slow
@pytest.mark.fresh_process
@pytest.mark.parametrize('fault',['alias','code'])
def test_actual_primary_projection_reader_substitution_is_not_called(sdk_clients,tmp_path,fault):
    from core.audit import primary_review_input as primary
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        receipt=publication._g_read(publication._ticket(originals[0]),'receipt')
        reader=publication._read_g_fields
        original_code=reader.__code__
        fired,foreign_calls=[],[]
        def foreign(value,layout):
            raise AssertionError('foreign primary projection reader invoked')
        def actual_return(frame,event,value):
            if event=='call' and frame.f_code is foreign.__code__:foreign_calls.append(frame)
            if (event=='return' and frame.f_code is original_code and frame.f_locals.get('value') is receipt
                    and frame.f_locals.get('layout') is differential._PRIMARY_INPUT_READER[0] and not fired):
                fired.append(value)
                if fault=='alias':publication._read_g_fields=foreign
                else:reader.__code__=foreign.__code__
        try:
            with original_return_observer(actual_return, targets=[(foreign.__code__, {'call', 'return'}), (original_code, {'call', 'return'})]):
                run_refused(runtime,config,result,[lead])
            assert len(fired)==1 and foreign_calls==[]
        finally:
            reader.__code__=original_code
            publication._read_g_fields=reader
        assert len(bundle.state['requests'])==4
        assert all(result.outcomes[index] is originals[index] for index in range(4))
        assert len(native_rows(config))==4
        assert primary.PrimaryReviewInput not in publication._LAYOUTS
        assert not bundle.client._attempt_reservation_store.pending()


@pytest.mark.slow
@pytest.mark.fresh_process
def test_copied_primary_receipt_is_not_a_differential_member_grant(sdk_clients,tmp_path):
    from core.audit import primary_review_input as primary
    with native_family(sdk_clients,tmp_path) as case:
        runtime,config,bundle,result,originals,lead,quotes,text=case
        ticket=publication._ticket(originals[0])
        receipt=publication._g_read(ticket,'receipt')
        ack_code=publication._capture_original_differential_member_ack.__code__
        fired=[]
        def actual_return(frame,event,value):
            if (event=='return' and frame.f_code is ack_code
                    and frame.f_locals.get('key')==('unit.py','caller',3) and not fired):
                fired.append(value)
                publication._g_write(ticket,'receipt',copy(receipt))
        try:
            with original_return_observer(actual_return, targets=[(ack_code, {'call', 'return'})]):
                run_refused(runtime,config,result,[lead])
            assert len(fired)==1 and len(bundle.state['requests'])==4
            assert all(result.outcomes[index] is originals[index] for index in range(4))
            assert primary.PrimaryReviewInput not in publication._LAYOUTS
            assert not bundle.client._attempt_reservation_store.pending()
        finally:publication._g_write(ticket,'receipt',receipt)
