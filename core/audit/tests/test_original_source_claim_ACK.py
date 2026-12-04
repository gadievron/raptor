"""Original SDK/controller/ACK inputs, with no synthetic owner or verifier."""
from contextlib import ExitStack
from collections import deque
from copy import copy
import sys
import gc
import json
import weakref

import pytest

from core.audit import capabilities, orchestrator as orch
from core.audit import source_claim_ownership as ownership
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.tests.test_ordinary_primary_durable_G import closed_optional_metadata as closed_optional_metadata
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_original_ordinary_source_producer import make_original_source_review
from core.inventory import save_checklist
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients  # noqa: F401 -- genuine SDK fixture
from core.run import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown


@pytest.fixture(autouse=True)
def owned_shutdown():
    with isolated_audit_shutdown(orch):
        yield


def _run(tmp_path, monkeypatch, sdk_fixture, probe, *, after_review=None, last_lifetime=None, reader_return=None, consume_unwind=None, data_return=None, snapshot_return=None, material_return=None,
         material_policy='source-claim-material-v1', allow_material_failure=False,
         pre_lifetime_return=None, pre_reader_return=None, preseal_unwind=None, finding_response=False, prepared_case=None):
    assert not (finding_response and prepared_case is not None), 'fixture modes are distinct'
    if prepared_case is None:
        target = tmp_path / 'target'
        target.mkdir()
        source = target / 'unit.py'
        source.write_text('def f(n):\n    return n + 1\n')
        if finding_response:
            source.write_text(source.read_text() + (
                '\ndef main():\n    return f(1)\n'
                '\nif __name__ == \'__main__\':\n    main()\n'))
        out = tmp_path / 'out'
        out.mkdir()
        checklist = {'target_path': str(target), 'files': [{'path': 'unit.py', 'language': 'python',
            'items': [{'name': 'f', 'kind': 'function', 'line_start': 1, 'line_end': 2, 'sloc': 2}]}]}
        if finding_response:
            from core.inventory import build_inventory
            checklist = build_inventory(str(target), str(out), parallel=False)
            entry, = checklist['files']
            assert entry['path'] == 'unit.py'
            assert any(call.get('caller') == 'main' and 'f' in call.get('chain', [])
                       for call in entry['call_graph']['calls'])
            selected = [item for item in entry['items'] if item['name'] == 'f']
            assert len(selected) == 1 and selected[0]['line_start'] == 1
            # Select one real function while retaining the original whole-file
            # hash, caller graph and actual wrapper source. Never mint an edge.
            entry['items'] = selected
    else:
        target, out = prepared_case.root, prepared_case.out
        source = target / 'unit.c'
        assert source.read_bytes() == prepared_case.anchor.prepared_content
        checklist = {'target_path': str(target), 'files': [{'path': 'unit.c', 'language': 'c',
            'items': [{'name': 'Read', 'kind': 'function', 'line_start': 1, 'line_end': 1, 'sloc': 1}]}]}
    save_checklist(out, checklist)
    save_json(out / 'audit-run-config.json', {'target_path': str(target.resolve()),
                                            'checkpoint_io_timeout_s': 30.0})
    monkeypatch.setattr(orch, '_run_mechanical_detectors', lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, '_proactive_validate', lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(orch, '_resolve_joern_evidence_raw', lambda *a, **k: ({}, None))
    monkeypatch.setattr(capabilities, 'probe_capabilities', lambda *a, **k: capabilities.AuditCapabilities())
    lock = acquire_run_lock(out, 'owned source claim ACK')
    assert lock is not None and lock.held
    with ExitStack() as lifetime:
        lifetime.callback(lock.release)
        lifetime.enter_context(tracked_run(out, 'audit', target=str(target.resolve())))
        bundle = sdk_fixture(run_dir=out, max_calls=4, token_cap=100000,
                             model_name='gpt-4o-mini')
        assert bundle.client.config.primary_model.model_name == 'gpt-4o-mini'
        assert bundle.client.config.max_tokens_per_scan == 100000
        assert bundle.client.config.max_cost_per_scan == 0.12
        assert bundle.client.config.primary_model.max_tokens == 16

        def original_source_response(response):
            # Supply only the scripted model JSON for the actual owned f input;
            # retain the fixture's real SDK id/usage/tool-name envelope.
            payload = {'status': 'clean', 'body': 'Original source fixture completed.',
                       'reading_list': []}
            if prepared_case is not None:
                payload.update(status='suspicious', hypothesis=prepared_case.scope.hypothesis,
                               cwe_class='CWE-190')
            if finding_response:
                payload.update(status='finding', hypothesis='integer overflow in `n + 1`',
                               cwe_class='CWE-190')
            message = response['choices'][0]['message']
            if message.get('tool_calls'):
                message['tool_calls'][0]['function']['arguments'] = json.dumps(payload)
            else:
                message['content'] = json.dumps(payload)
            return response

        bundle.state['original_source_quotes'] = []

        def original_source_wire(request):
            body = json.loads(request.content)
            assert body['model'] == 'gpt-4o-mini'
            assert body['max_tokens'] == 16
            row, = bundle.client._attempt_reservation_store.pending()
            assert 0 < row['reservation_tokens'] <= 100000
            assert 0 <= row['reservation_usd'] <= 0.12
            bundle.state['original_source_quotes'].append({
                'tokens': row['reservation_tokens'], 'usd': row['reservation_usd']})

        bundle.state['transform'] = original_source_response
        bundle.state['handler'] = original_source_wire
        config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=checklist,
            models=['gpt-4o-mini'], multi_model=False, review_passes=1, profile='deployed',
            max_workers=1, resume=False, batch_sloc_threshold=0, prefilter=False,
            prefilter_skip=False, triage=False, vendored_triage=False,
            validate=False, immediate_verify=False, sweep_validate_findings=False,
            max_refinements=0, deepen_suspicious=False, clean_check=False, adversarial=False,
            enable_session_context=False, propagate_constraints=False, on_demand_synthesis=False,
            open_discovery=False, sage_recall=False, iris=False, joern_overrides={'enabled': False},
            no_binary_oracle=True, domain_model_import=False, dynamic_validation=False,
            library_replay=False, cross_run_import=False, annotations_read=False,
            llm_budget_client=bundle.client, max_seconds=600)
        config.source_claim_material_policy = material_policy
        config._knowledge_checkpoint_requirement = 'required'
        config._knowledge_checkpoint_policy = 'bc63-core-v1'
        if prepared_case is not None:
            from copy import deepcopy
            from core.audit.llm_review import make_review_fn
            from .test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
            schema = deepcopy(SOURCE_ONLY_REVIEW_SCHEMA)
            schema['properties']['status']['enum'] = ['suspicious']
            schema['properties']['hypothesis'] = {'type': 'string'}
            schema['properties']['cwe_class'] = {'type': 'string'}
            schema['required'].extend(['hypothesis', 'cwe_class'])
            config.prepared_claim_pipeline = prepared_case.pipeline
            config.integer_abi = 'ilp32'
            config.immediate_verify = True
            review = make_review_fn(bundle.client,
                system_prompt='Return the bounded source-test JSON for the supplied function.',
                schema=schema, escalate_clean=False)
        else:
            if not finding_response:
                review = make_original_source_review(bundle.client)
            else:
                from copy import deepcopy
                from core.audit.llm_review import make_review_fn
                from .test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
                schema = deepcopy(SOURCE_ONLY_REVIEW_SCHEMA)
                schema['properties']['status']['enum'] = ['finding']
                schema['properties']['hypothesis'] = {'type': 'string'}
                schema['properties']['cwe_class'] = {'type': 'string'}
                schema['required'].extend(['hypothesis', 'cwe_class'])
                review = make_review_fn(bundle.client,
                    system_prompt='Return the bounded source-test JSON for the supplied function.',
                    schema=schema, escalate_clean=False)
        code = ownership._capture_original_source_claim_input.__code__
        source_live_code = ownership._BINDING[11][3][1]
        source_live_returns = []
        lifetime_code = ownership._BINDING[6][1]
        consume_code = ownership._consume_original_source_claim_input.__code__
        preseal_code = ownership._BINDING[2][3][1]
        review_code = review.__code__
        ticket_code = ownership._BINDING[2][0][1]
        data_code = ownership._BINDING[18][3].__code__
        snapshot_code = ownership._BINDING[11][7][1]
        field_code = ownership._BINDING[2][1][1]
        material_code = ownership._prepare_original_source_claim_material.__code__
        from openai._base_client import SyncAPIClient
        from core.llm import prepared_admission
        diagnostic_codes = (prepared_admission.admit_prepared_request.__code__,
            prepared_admission._PreparedAttempt._prepare_admission.__code__,
            prepared_admission._PreparedAttempt._admit.__code__,
            prepared_admission._PreparedAttempt._admit_reserved.__code__,
            prepared_admission._PreparedAttempt._after_admit.__code__, SyncAPIClient.request.__code__)
        diagnostic_rows = []
        closed_first_party_codes = ('checkpoint_original_admission_unavailable', 'original_binary_endpoint_checker_changed', 'original_binary_endpoint_definition_changed', 'original_dark_callback_endpoint_changed', 'original_dark_framework_callback_changed', 'original_dark_lookup_changed', 'original_dark_scope_classification_changed', 'original_dark_scope_custody_changed', 'original_dark_scope_custody_missing', 'original_dark_scope_not_issued', 'original_dark_scope_registry_changed', 'original_formatter_already_used', 'original_formatter_event_repeated', 'original_formatter_event_shape', 'original_formatter_event_value', 'original_formatter_input_unavailable', 'original_formatter_sink_not_active', 'original_panel_lookup_binding_changed', 'original_pre_admission_protocol_unavailable', 'original_primary_dispatch_already_used', 'original_primary_input_not_issued_or_current', 'scope_closed', 'scope_preparation_identity_changed', 'scope_preparation_reissued', 'selected_original_source_input_stale', 'simultaneous_original_native_families', 'source_only_foundation_has_no_completion_or_publication', 'unit_admission', 'unit_preparation_validity', 'unit_validity')
        class_name = type.__dict__['__name__']
        class_module = type.__dict__['__module__']
        exception_args = BaseException.__dict__['args']
        exception_cause = BaseException.__dict__['__cause__']
        exception_context = BaseException.__dict__['__context__']
        exception_traceback = BaseException.__dict__['__traceback__']
        closed_admission_reasons = (
            'owned model attempt is closed',
            'another generation requires a new admitted model attempt',
            'owned model attempt closed during admission',
            'owned pre-admission reservation unavailable',
            'owned pre-admission reservation retired',
            'owned reserved admission is unavailable',
            'owned post-admission observation unavailable',
            'owned model attempt closed during observation',
            'prepared model attempt is unavailable or closed')
        codes = (code, lifetime_code, review_code, ticket_code, consume_code, data_code, snapshot_code, material_code, field_code, source_live_code)
        clean_codes = (*codes, *diagnostic_codes, preseal_code)
        monitor = sys.monitoring
        tool = next((i for i in range(6) if monitor.get_tool(i) is None
                     and monitor.get_events(i) == 0
                     and all(monitor.get_local_events(i, c) == 0 for c in clean_codes)), None)
        assert tool is not None, 'clean owned local monitoring slot required'
        name = 'source-claim-ACK-test'
        owned = False
        registered = {}
        armed = []
        global_unwind_armed = False
        direct_lifetime_returns = 0

        def returned(actual_code, _offset, value):
            nonlocal direct_lifetime_returns
            if actual_code is source_live_code and type(value) is bool and len(source_live_returns) < 32:
                actual = sys._getframe(1)
                assert actual.f_code is source_live_code
                diagnostic = {'line': actual.f_lineno, 'returned': value}
                if value is False and actual.f_lineno == 370:
                    try:
                        local = actual.f_locals
                        cls = local.get('cls')
                        retained_mro = local.get('mro')
                        retained_names = local.get('names')
                        retained_cache = local.get('cache')
                        if (type(cls) is type and type(retained_names) is tuple
                                and len(retained_names) <= 1024
                                and all(type(pair) is tuple and len(pair) == 2
                                    and type(pair[0]) is str and pair[0].isascii()
                                    and pair[0].isidentifier() and len(pair[0]) <= 128
                                    for pair in retained_names)):
                            data = type.__dict__['__dict__'].__get__(cls, type)
                            label = class_name.__get__(cls, type)
                            if type(label) is str and label.isascii() and label.isidentifier() and len(label) <= 128:
                                diagnostic['class'] = label
                            diagnostic['mro_matches'] = type.__dict__['__mro__'].__get__(cls, type) is retained_mro
                            diagnostic['old_class_key_count'] = len(retained_names)
                            diagnostic['current_class_key_count'] = len(data)
                            if len(data) <= 1024:
                                pairs = []
                                for pair in data.items():
                                    if len(pairs) >= 1024:
                                        break
                                    pairs.append(pair)
                                # Admit closed native key schema before any lookup.
                                if all(type(key) is str and key.isascii() and key.isidentifier()
                                       and len(key) <= 128 for key, _item in pairs):
                                    original = dict(retained_names)
                                    current = dict(pairs)
                                    added = [key for key in current if key not in original]
                                    changed = [key for key, item in retained_names
                                               if key not in current or current[key] is not item]
                                    diagnostic['added_class_keys'] = added[:64]
                                    diagnostic['changed_or_removed_class_keys'] = changed[:64]
                                    diagnostic['diff_truncated'] = len(added) > 64 or len(changed) > 64
                                    diagnostic['cache_was_present'] = retained_cache is not None
                                    diagnostic['cache_now_present'] = '__slotnames__' in current
                    except BaseException:
                        # Diagnostic metadata never changes the original return.
                        diagnostic['class_diff_unavailable'] = True
                if value is False and actual.f_lineno == 535:
                    try:
                        local = actual.f_locals
                        target = local.get('item')
                        copied = local.get('copied')
                        captured = local.get('envelopes')
                        if type(target) is dict and type(copied) is dict and type(captured) is list:
                            diagnostic['dictionary_length'] = len(copied)
                            key_types = {}
                            sampled = 0
                            for key in dict.keys(copied):
                                if sampled >= 64:
                                    break
                                kind = type(key)
                                label = ('str' if kind is str else 'int' if kind is int
                                    else 'tuple' if kind is tuple else 'bool' if kind is bool
                                    else 'bytes' if kind is bytes else 'other')
                                key_types[label] = key_types.get(label, 0) + 1
                                sampled += 1
                            diagnostic['sampled_key_types'] = key_types
                            diagnostic['key_sample_truncated'] = len(copied) > sampled
                            pending_paths = deque([(captured, ('envelopes',))])
                            visited = set()
                            path = None
                            while pending_paths and len(visited) < 8192:
                                node, trail = pending_paths.popleft()
                                if node is target:
                                    path = list(trail)
                                    break
                                kind = type(node)
                                if ((kind is not tuple and kind is not list and kind is not dict)
                                        or id(node) in visited or len(trail) >= 32):
                                    continue
                                visited.add(id(node))
                                if kind is dict:
                                    for index, (key, child) in enumerate(dict.items(node)):
                                        if index >= 1024 or len(pending_paths) >= 8192:
                                            break
                                        if type(child) is tuple or type(child) is list or type(child) is dict:
                                            label = ('.' + key if type(key) is str and key.isascii()
                                                and key.isidentifier() and len(key) <= 128 else '[value#' + str(index) + ']')
                                            pending_paths.append((child, (*trail, label)))
                                elif (len(node) == 2 and type(node[0]) is str and node[0].isascii()
                                      and node[0].isidentifier() and len(node[0]) <= 128):
                                    if len(pending_paths) < 8192:
                                        pending_paths.append((node[1], (*trail, '.' + node[0])))
                                else:
                                    for index, child in enumerate(node):
                                        if index >= 1024 or len(pending_paths) >= 8192:
                                            break
                                        if type(child) is tuple or type(child) is list or type(child) is dict:
                                            pending_paths.append((child, (*trail, '[' + str(index) + ']')))
                            diagnostic['captured_container_path'] = path
                            diagnostic['captured_path_nodes'] = len(visited)
                            diagnostic['captured_path_bounded_out'] = path is None
                    except BaseException:
                        diagnostic['dictionary_path_unavailable'] = True
                source_live_returns.append(diagnostic)
            if actual_code is lifetime_code and pre_lifetime_return is not None:
                actual = sys._getframe(1)
                caller = actual.f_back
                if actual.f_code is lifetime_code and caller is not None and caller.f_code is material_code:
                    pre_lifetime_return(actual, caller)
            if actual_code is ownership._BINDING[2][1][1] and pre_reader_return is not None:
                actual = sys._getframe(1)
                caller = actual.f_back
                if (actual.f_locals.get('name') == 'receipt' and caller is not None
                        and caller.f_code is ownership._BINDING[2][3][1]
                        and '_sc_original_material' in caller.f_locals):
                    pre_reader_return(actual, caller)
            if actual_code is material_code and material_return is not None:
                material_return(value)
            if actual_code is snapshot_code and snapshot_return is not None:
                actual = sys._getframe(1)
                caller = actual.f_back
                if actual.f_code is snapshot_code and caller is not None and caller.f_code is ownership._BINDING[9]:
                    snapshot_return(actual, caller)
            if actual_code is data_code and data_return is not None:
                actual = sys._getframe(1)
                caller = actual.f_back
                if actual.f_code is data_code and caller is not None and caller.f_code is ownership._BINDING[9]:
                    data_return(actual, caller)
            if actual_code is ticket_code and reader_return is not None:
                actual = sys._getframe(1)
                caller = actual.f_back
                if actual.f_code is ticket_code and caller is not None and caller.f_code is consume_code:
                    reader_return(caller.f_locals['value'])
            if actual_code is code and value is not None:
                probe(value, source)
            elif actual_code is review_code and after_review is not None:
                after_review()
            elif actual_code is lifetime_code and last_lifetime is not None:
                actual = sys._getframe(1)
                assert actual.f_code is lifetime_code
                caller = actual.f_back
                if caller is not None and caller.f_code is consume_code:
                    direct_lifetime_returns += 1
                    if direct_lifetime_returns == 2:
                        assert value is True
                        last_lifetime(caller.f_locals['value'], source)

        def unwound(actual_code, _offset, _error):
            try:
                # Passive fixed-code diagnostic, not an error handler or grant.
                if any(actual_code is original for original in diagnostic_codes) and len(diagnostic_rows) < 16:
                    pending = [('raised', _error)]
                    chain = []
                    seen = set()
                    while pending and len(chain) < 8:
                        relation, error = pending.pop()
                        if id(error) in seen:
                            continue
                        seen.add(id(error))
                        cls = type(error)
                        module = class_module.__get__(cls, type(cls))
                        name = class_name.__get__(cls, type(cls))
                        if type(module) is not str or not module.isascii() or len(module) > 128:
                            module = 'unrecorded'
                        if type(name) is not str or not name.isascii() or len(name) > 128:
                            name = 'unrecorded'
                        row = {'relation': relation, 'module': module, 'class': name}
                        args = exception_args.__get__(error, cls)
                        if (module.startswith('core.') and type(args) is tuple and len(args) == 1
                                and type(args[0]) is str and len(args[0]) <= 160 and args[0].isascii()):
                            reason = args[0]
                            if reason in closed_admission_reasons or reason in closed_first_party_codes:
                                row['closed_first_party_reason'] = reason
                        trace = exception_traceback.__get__(error, cls)
                        sites = []
                        while trace is not None and len(sites) < 12:
                            sites.append({'function': trace.tb_frame.f_code.co_name, 'line': trace.tb_lineno})
                            trace = trace.tb_next
                        row['sites'] = sites
                        chain.append(row)
                        cause = exception_cause.__get__(error, cls)
                        context = exception_context.__get__(error, cls)
                        if context is not None:
                            pending.append(('context', context))
                        if cause is not None:
                            pending.append(('cause', cause))
                    diagnostic_rows.append({'code': actual_code.co_name, 'chain': chain})
            except BaseException:
                # Diagnostics cannot replace the original unwind or suppress
                # the independently requested consume restoration hook.
                pass
            # CPython 3.13 PY_UNWIND is global-only; keep exact original
            # consume fault-hook behavior, filtering all unrelated events.
            if actual_code is consume_code and consume_unwind is not None:
                consume_unwind()
            if actual_code is preseal_code and preseal_unwind is not None:
                preseal_unwind((actual_code, _error))

        result = error = None
        try:
            monitor.use_tool_id(tool, name)
            owned = True
            for event, callback in ((monitor.events.PY_RETURN, returned), (monitor.events.PY_UNWIND, unwound)):
                previous = monitor.register_callback(tool, event, callback)
                if previous is not None:
                    monitor.register_callback(tool, event, previous)
                    raise AssertionError('stale unowned monitoring callback')
                registered[event] = callback
            for observed_code in codes:
                assert monitor.get_events(tool) == 0
                assert monitor.get_local_events(tool, observed_code) == 0
                if observed_code is not consume_code:
                    monitor.set_local_events(tool, observed_code, monitor.events.PY_RETURN)
                    armed.append(observed_code)
            monitor.set_events(tool, monitor.events.PY_UNWIND)
            global_unwind_armed = True
            try:
                result = orch.run_orchestrator(config, review)
            except SourceFoundationUnavailable as caught:
                error = caught
            except (ValueError, KnowledgeCallRefused) as caught:
                if not allow_material_failure:
                    raise
                error = caught
        finally:
            if owned:
                assert monitor.get_tool(tool) == name, 'monitoring ownership changed'
                if global_unwind_armed:
                    monitor.set_events(tool, 0)
                for observed_code in reversed(armed):
                    monitor.set_local_events(tool, observed_code, 0)
                for event, callback in registered.items():
                    assert monitor.register_callback(tool, event, None) is callback
                monitor.free_tool_id(tool)
            try:
                save_json(out / 'source-ACK-prewire-diagnostic.json', {
                    'role': 'passive-original-admission-unwind-diagnostic-not-authority',
                    'rows': diagnostic_rows,
                    'admitted_quotes': list(bundle.state['original_source_quotes']),
                    'source_live_returns': source_live_returns})
            except Exception:
                # A recording/storage failure must not replace an original
                # pending SDK/test failure or weaken its accounting oracle.
                pass
        if last_lifetime is not None:
            assert direct_lifetime_returns == 2, 'last original lifetime RETURN must execute'
        # Surface the same original failure before the unchanged payment oracle.
        if error is not None and not bundle.client._attempt_reservation_store.reported():
            raise error
        assert len(bundle.client._attempt_reservation_store.reported()) == 1
        assert bundle.client._attempt_reservation_store.pending() == []
        return result, error, config, out


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['observe', 'copied-input', 'wrong-ACK', 'source-change', 'dependencies-unavailable'])
def test_actual_source_ACK_custody_and_reduction(tmp_path, monkeypatch, sdk_clients, fault):  # noqa: F811
    inputs = []
    original = []

    def probe(value, source):
        inputs.append(value)
        assert value.unit_lease is not None and not value.unit_lease.closed.is_set()
        assert ownership._original_source_claim_input_current(value, value.pipeline)
        assert ownership._original_source_claim_input_current(value, object()) is False
        if fault == 'copied-input':
            assert ownership._original_source_claim_input_current(copy(value), value.pipeline) is False
        elif fault == 'wrong-ACK':
            saved = value.acknowledgement
            try:
                object.__setattr__(value, 'acknowledgement', object())
                assert ownership._original_source_claim_input_current(value, value.pipeline) is False
            finally:
                object.__setattr__(value, 'acknowledgement', saved)
        elif fault == 'source-change':
            original.append((source, source.read_bytes()))
            source.write_bytes(original[-1][1] + b'# changed after real ACK\n')
            assert ownership._original_source_claim_input_current(value, value.pipeline) is False
        elif fault == 'dependencies-unavailable':
            # Genuine controller/ACK is not a build/dependency or solver receipt.
            snapshot = value.pipeline.source_claim_snapshot()
            assert snapshot.contexts == snapshot.facts == snapshot.states == ()

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients, probe)
        assert len(inputs) == 1, 'actual original ACK producer must execute once'
        if fault != 'source-change':
            assert error is None and result is not None
            assert config.prepared_claim_pipeline._source_claim_publications
            bound, snapshot = config.prepared_claim_pipeline._source_claim_publications[0]
            assert bound is inputs[0] and snapshot.facts == ()
            assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
        else:
            assert not config.prepared_claim_pipeline._source_claim_publications
        assert ownership._original_source_claim_input_current(inputs[0], inputs[0].pipeline) is False
    finally:
        for path, data in original:
            path.write_bytes(data)


def test_foreign_call_cannot_issue_source_ACK_input():
    with pytest.raises(ValueError, match='source_claim_not_original_processing_return'):
        ownership._capture_original_source_claim_input(object(), object(), {}, object())


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['body', 'gap', 'ACK', 'source', 'lease', 'owner', 'issued-key', 'foreign-leaf'])
def test_last_original_lifetime_return_cannot_refresh_source_ACK_input(tmp_path, monkeypatch, sdk_clients, fault):  # noqa: F811
    seen = []
    undo = []
    callbacks = []
    armed = [False]

    class ForeignKey:
        def __hash__(self):
            return hash(id(seen[0]))

        def __eq__(self, other):
            if armed[0]:
                callbacks.append(other)
            return False

    class ForeignMeta(type):
        def __eq__(cls, other):
            callbacks.append(other)
            return False

        __hash__ = type.__hash__

    class ForeignLeaf(metaclass=ForeignMeta):
        pass

    def inject(value, source):
        if fault == 'body':
            saved = value.outcome.body
            undo.append(lambda: setattr(value.outcome, 'body', saved))
            value.outcome.body = saved + ' changed at last original lifetime RETURN'
        elif fault == 'gap':
            saved = dict(value.gap)
            undo.append(lambda: (value.gap.clear(), value.gap.update(saved)))
            value.gap['line_start'] += 1
        elif fault == 'ACK':
            saved = value.acknowledgement.body
            undo.append(lambda: object.__setattr__(value.acknowledgement, 'body', saved))
            object.__setattr__(value.acknowledgement, 'body', saved + ' changed')
        elif fault == 'source':
            saved = source.read_bytes()
            undo.append(lambda: source.write_bytes(saved))
            source.write_bytes(saved + b'# last original lifetime RETURN\n')
        elif fault == 'lease':
            value.unit_lease.closed.set()
        elif fault == 'owner':
            saved = value.owner.generation
            undo.append(lambda: object.__setattr__(value.owner, 'generation', saved))
            object.__setattr__(value.owner, 'generation', saved + 1)
        elif fault == 'foreign-leaf':
            undo.append(lambda: value.gap.pop('foreign_leaf', None))
            value.gap['foreign_leaf'] = ForeignLeaf()
        else:
            saved = ownership._ISSUED
            undo.append(lambda: setattr(ownership, '_ISSUED', saved))
            contaminated = dict(saved)
            contaminated[ForeignKey()] = None
            armed[0] = True
            ownership._ISSUED = contaminated

    try:
        _result, _error, config, _out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: seen.append(value), last_lifetime=inject)
        assert len(seen) == 1
        assert not config.prepared_claim_pipeline._source_claim_publications
        assert callbacks == []
    finally:
        for restore in reversed(undo):
            restore()


@pytest.mark.slow
@pytest.mark.parametrize('endpoint', ['_capture_original_source_claim_input', '_consume_original_source_claim_input'])
def test_original_source_endpoint_replacement_never_calls_foreign_function(tmp_path, monkeypatch, sdk_clients, endpoint):  # noqa: F811
    callbacks = []
    originals = []

    def substitute():
        if not originals:
            originals.append(getattr(ownership, endpoint))
            setattr(ownership, endpoint, lambda *args: callbacks.append(args))

    try:
        _result, _error, config, _out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, after_review=substitute)
        assert originals
        assert callbacks == []
        assert not config.prepared_claim_pipeline._source_claim_publications
    finally:
        if originals:
            setattr(ownership, endpoint, originals[0])


@pytest.mark.slow
def test_original_source_registry_does_not_retain_completed_pipeline(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    references = []
    _result, error, config, _out = _run(tmp_path, monkeypatch, sdk_clients,
        lambda value, source: references.append((id(value), weakref.ref(value))))
    assert error is None and len(references) == 1
    pipeline = config.prepared_claim_pipeline
    assert len(pipeline._source_claim_publications) == 1
    pipeline._source_claim_publications.clear()
    gc.collect()
    key, reference = references[0]
    assert reference() is None
    assert key not in ownership._ISSUED


@pytest.mark.slow
@pytest.mark.parametrize('field', ['target_value', 'out_value'])
def test_original_ticket_reader_return_rejects_foreign_receipt_path_without_callback(tmp_path, monkeypatch, sdk_clients, field):  # noqa: F811
    callbacks = []
    mutations = []
    rejected = []

    class ForeignPath:
        def __eq__(self, other):
            callbacks.append(other)
            return False

        def __fspath__(self):
            callbacks.append('fspath')
            return '/foreign'

    def inject(value):
        binding = ownership._BINDING
        receipt = binding[2][1][0](value.ticket, 'receipt')
        data = binding[4].__get__(receipt, binding[3])
        mutations.append((data, data[field]))
        data[field] = ForeignPath()

    def restore():
        assert len(mutations) == 1
        data, old = mutations[0]
        assert type(data[field]) is ForeignPath
        data[field] = old
        rejected.append(field)

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, reader_return=inject, consume_unwind=restore)
        assert len(mutations) == 1 and rejected == [field]
        assert callbacks == []
        assert not config.prepared_claim_pipeline._source_claim_publications
        assert error is None and result is not None
        assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    finally:
        for data, old in mutations:
            data[field] = old



@pytest.mark.slow
def test_last_original_lifetime_return_rejects_copied_G_registration_row(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    changed = []
    restored = []

    def inject(value, source):
        ticket_map = dict(ownership._BINDING[12])['_TICKETS']
        key = id(value.ticket)
        original = ticket_map[key]
        copied = tuple(list(original))
        assert copied is not original and all(a is b for a, b in zip(copied, original))
        changed.append((ticket_map, key, original, copied))
        ticket_map[key] = copied

    def restore():
        assert len(changed) == 1
        ticket_map, key, original, copied = changed[0]
        assert ticket_map[key] is copied
        ticket_map[key] = original
        restored.append(key)

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, last_lifetime=inject, consume_unwind=restore)
        assert len(changed) == 1 and restored == [changed[0][1]]
        assert not config.prepared_claim_pipeline._source_claim_publications
        assert error is None and result is not None
        assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    finally:
        for ticket_map, key, original, _copied in changed:
            ticket_map[key] = original



@pytest.mark.slow
def test_last_original_lifetime_return_rejects_detached_pipeline_dictionary(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    changed = []
    restored = []

    def inject(value, source):
        pipeline = value.pipeline
        original = pipeline.__dict__
        replacement = dict(original)
        replacement['target_path'] = source.parent / 'wrong-target'
        replacement['out_dir'] = source.parent / 'wrong-out'
        replacement['_source_claim_publications'] = []
        changed.append((pipeline, original, replacement))
        object.__setattr__(pipeline, '__dict__', replacement)
        assert pipeline.__dict__ is replacement

    def restore():
        assert len(changed) == 1
        pipeline, original, replacement = changed[0]
        assert pipeline.__dict__ is replacement
        assert replacement['_source_claim_publications'] == []
        assert original['_source_claim_publications'] == []
        object.__setattr__(pipeline, '__dict__', original)
        restored.append(pipeline)

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, last_lifetime=inject, consume_unwind=restore)
        assert len(changed) == 1 and restored == [config.prepared_claim_pipeline]
        assert not config.prepared_claim_pipeline._source_claim_publications
        assert error is None and result is not None
        assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    finally:
        for pipeline, original, _replacement in changed:
            object.__setattr__(pipeline, '__dict__', original)


@pytest.mark.slow
def test_actual_original_source_ACK_retains_only_its_outcome_transition(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    seen = []
    result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
        lambda value, source: seen.append(value))
    assert error is None and result is not None and len(seen) == 1
    records = config.prepared_claim_pipeline._source_claim_transitions
    assert len(records) == 1
    original_ref, transition = records[0]
    original = original_ref()
    assert original is seen[0]
    assert transition.occurrence == original.owner.occurrence
    assert transition.origin_pass_id == original.origin.pass_id == original.owner.pass_id
    # This real clean-source run supplies no admitted overflow preparation.
    assert not transition.claims or all(row.state.state == 'unresolved' for row in transition.claims)
    assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['last-lifetime', 'checkpoint-return'])
def test_source_transition_data_mutation_cannot_be_committed(tmp_path, monkeypatch, sdk_clients, fault):  # noqa: F811
    changed = []
    restored = []

    def mutate(value, source):
        frame = sys._getframe()
        code = ownership._consume_original_source_claim_input.__code__
        while frame is not None and frame.f_code is not code:
            frame = frame.f_back
        assert frame is not None
        transition = frame.f_locals['transition']
        old = transition.origin_pass_id
        changed.append((transition, 'origin_pass_id', old))
        object.__setattr__(transition, 'origin_pass_id', 'foreign-pass')

    def checkpoint(actual, caller):
        root = actual.f_locals['value']
        if type(root) is ownership._BINDING[18][0][2][0] and not changed:
            snapshot = caller.f_locals['snapshot']
            old = snapshot.unavailable_reason
            changed.append((snapshot, 'unavailable_reason', old))
            object.__setattr__(snapshot, 'unavailable_reason', 'changed-after-original-checkpoint')

    def restore():
        assert len(changed) == 1
        obj, name, old = changed[0]
        object.__setattr__(obj, name, old)
        restored.append(name)

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None,
            last_lifetime=mutate if fault == 'last-lifetime' else None,
            data_return=checkpoint if fault == 'checkpoint-return' else None,
            consume_unwind=restore)
        assert error is None and result is not None
        assert len(changed) == 1 and restored == [changed[0][1]]
        assert config.prepared_claim_pipeline._source_claim_publications == []
        assert config.prepared_claim_pipeline._source_claim_transitions == []
        assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    finally:
        for obj, name, old in changed:
            object.__setattr__(obj, name, old)


@pytest.mark.slow
@pytest.mark.parametrize('name', ['reduce_source_outcome_claims', 'native_source_claim_data_pin'])
def test_source_consumer_endpoint_substitution_is_callback_free(tmp_path, monkeypatch, sdk_clients, name):  # noqa: F811
    from core.audit import source_outcome_claims
    calls = []
    saved = []

    def substitute():
        if not saved:
            saved.append(getattr(source_outcome_claims, name))
            setattr(source_outcome_claims, name, lambda *args, **kwargs: calls.append(args))

    try:
        _result, _error, config, _out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, after_review=substitute)
        assert saved and calls == []
        assert config.prepared_claim_pipeline._source_claim_publications == []
        assert config.prepared_claim_pipeline._source_claim_transitions == []
    finally:
        if saved:
            setattr(source_outcome_claims, name, saved[0])


@pytest.mark.slow
def test_original_refresh_snapshot_return_cannot_rebaseline_transition(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    returns = []
    changed = []
    restored = []

    def refresh_return(actual, caller):
        returns.append(actual.f_locals['pipeline'])
        if len(returns) == 2:
            transition = caller.f_locals['transition']
            changed.append((transition, transition.origin_pass_id))
            object.__setattr__(transition, 'origin_pass_id', 'changed-after-state-comparison')

    def restore():
        assert len(changed) == 1
        transition, old = changed[0]
        object.__setattr__(transition, 'origin_pass_id', old)
        restored.append(old)

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, snapshot_return=refresh_return, consume_unwind=restore)
        assert error is None and result is not None
        assert len(returns) == 2 and len(changed) == len(restored) == 1
        assert config.prepared_claim_pipeline._source_claim_publications == []
        assert config.prepared_claim_pipeline._source_claim_transitions == []
        assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    finally:
        for transition, old in changed:
            object.__setattr__(transition, 'origin_pass_id', old)


@pytest.mark.slow
@pytest.mark.parametrize('policy', ['source-claim-material-v1', 'unresolved-v1'])
def test_actual_initial_source_policy_material_is_what_G_seals(tmp_path, monkeypatch, sdk_clients, policy):  # noqa: F811
    seen = []
    prepared = []

    def observe(value, source):
        seen.append(value)
        from core.audit import ordinary_primary_publication as original_g
        assert original_g.original_live_acknowledged(value.outcome, value.acknowledgement, value.gap)

    result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients, observe,
        material_policy=policy, material_return=prepared.append)
    assert error is None and result is not None and len(seen) == 1
    assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    actual_history = seen[0].outcome.review_result['review_claims']
    from core.audit.tests.test_ordinary_primary_durable_G import actual_row
    served = actual_row(config)
    assert served.body == seen[0].outcome.body
    if policy == 'source-claim-material-v1':
        assert len(prepared) == 1 and prepared[0] is not None
        material = actual_history['source_claim_material']
        assert served.review_claims['source_claim_material'] == material
        assert material['policy_version'] == policy
        assert material['origin_pass_id'] == seen[0].owner.pass_id
        assert material['occurrence'] == list(seen[0].owner.occurrence)
        assert material['claims'] == [] or all(c['state'] == 'unresolved' for c in material['claims'])
    else:
        assert prepared == [None]
        assert 'source_claim_material' not in actual_history
        assert 'source_claim_material' not in served.review_claims
    assert seen[0].outcome.status == 'clean'
    assert len(config.prepared_claim_pipeline._source_claim_transitions) == 1


@pytest.mark.slow
def test_actual_preseal_helper_return_cannot_change_projected_material(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    from core.coverage.journal import load_entries_checked
    from core.coverage.ordinary_commit import descriptor
    changed = []
    failures = []

    def mutate(proposal):
        assert proposal is not None
        projected = proposal[1]
        material = projected['source_claim_material']
        changed.append(material['origin_pass_id'])
        material['origin_pass_id'] = 'foreign-return-pass'

    result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
        lambda value, source: None, material_return=mutate, allow_material_failure=True,
        preseal_unwind=failures.append)
    assert len(changed) == 1
    assert len(failures) == 1 and failures[0][0] is ownership._BINDING[2][3][1]
    original_error = failures[0][1]
    assert type(original_error) is ValueError
    assert BaseException.args.__get__(original_error, type(original_error)) == ('source_claim_material_projection_changed_after_return',)
    assert error is None and result is not None
    assert result.errors == 1 and result.clean == result.suspicious == result.findings == 0
    assert len(result.outcomes) == 1 and result.outcomes[0].status == 'error'
    assert config.prepared_claim_pipeline._source_claim_publications == []
    assert config.prepared_claim_pipeline._source_claim_transitions == []
    loaded = load_entries_checked(out, fresh=True)
    assert loaded.complete is True and len(loaded.entries) == 1
    entry = loaded.entries[0]
    assert entry.verdict == 'error' and not entry.review_claims
    assert 'source_claim_material_projection_changed_after_return' in entry.body
    assert 'foreign-return-pass' not in entry.body and descriptor(entry) is None


@pytest.mark.parametrize('policy', ['source-claim-material-v1', 'unresolved-v1'])
def test_source_policy_opts_reach_actual_orchestrator_configuration(tmp_path, policy):
    from core.audit.pipeline import AuditPipelineOpts, _build_orchestrator_config, ReviewMode
    opts = AuditPipelineOpts(target_path=tmp_path, out_dir=tmp_path / 'out',
        source_claim_material_policy=policy, integer_abi='unknown')
    config = _build_orchestrator_config(opts, None, [], ReviewMode.SECURITY)
    assert config.source_claim_material_policy == policy
    assert config._knowledge_checkpoint_requirement == 'required'
    assert config._knowledge_checkpoint_policy == 'bc63-core-v1'


@pytest.mark.slow
@pytest.mark.parametrize('field', ['body', 'status'])
@pytest.mark.parametrize('policy', ['source-claim-material-v1', 'unresolved-v1'])
def test_preseal_original_material_precedes_every_new_delegate(tmp_path, monkeypatch, sdk_clients, field, policy):  # noqa: F811
    from core.coverage.journal import load_entries_checked
    from core.coverage.ordinary_commit import descriptor
    changed = []
    failures = []

    def inject(actual, caller):
        if not changed:
            outcome = caller.f_locals['outcome']
            old = getattr(outcome, field)
            changed.append((outcome, old))
            setattr(outcome, field, old + ' changed' if field == 'body' else 'suspicious')

    result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
        lambda value, source: None, material_policy=policy,
        pre_lifetime_return=inject if policy == 'source-claim-material-v1' else None,
        pre_reader_return=inject if policy == 'unresolved-v1' else None,
        allow_material_failure=True, preseal_unwind=failures.append)
    assert len(changed) == 1
    assert len(failures) == 1 and failures[0][0] is ownership._BINDING[2][3][1]
    original_error = failures[0][1]
    expected_code = ('source_claim_material_original_outcome_changed'
                     if policy == 'source-claim-material-v1' else 'source_claim_preseal_original_material_changed')
    assert type(original_error) is (ValueError if policy == 'source-claim-material-v1' else KnowledgeCallRefused)
    expected_message = (expected_code if policy == 'source-claim-material-v1'
                        else f'Owned client dispatch refused ({expected_code})')
    assert BaseException.args.__get__(original_error, type(original_error)) == (expected_message,)
    assert error is None and result is not None
    assert len(result.outcomes) == 1
    expected_status = 'error' if policy == 'source-claim-material-v1' else 'deferred'
    assert result.outcomes[0].status == expected_status
    assert result.clean == result.suspicious == result.findings == 0
    assert result.errors == (1 if policy == 'source-claim-material-v1' else 0)
    assert config.prepared_claim_pipeline._source_claim_publications == []
    assert config.prepared_claim_pipeline._source_claim_transitions == []
    journal = out / 'review-journal.jsonl'
    if policy == 'source-claim-material-v1':
        loaded = load_entries_checked(out, fresh=True)
        assert loaded.complete is True and len(loaded.entries) == 1
        entry = loaded.entries[0]
        assert entry.verdict == 'error' and not entry.review_claims
        assert expected_code in entry.body and descriptor(entry) is None
    else:
        assert not journal.exists() or journal.read_text() == ''



@pytest.mark.slow
def test_last_original_lifetime_return_rejects_copied_reasoned_storage_record(tmp_path, monkeypatch, sdk_clients):  # noqa: F811
    from core.audit import ordinary_primary_publication as publication
    changed = []
    restored = []

    def inject(value, source):
        epoch = publication._g_read(value.ticket, 'epoch')
        carrier = publication._g_read(epoch, 'reasoned_storage')
        original = publication._g_read(carrier, 'values')
        replacement = tuple(list(original))
        assert type(original) is tuple and len(original) == 9
        assert replacement is not original and all(a is b for a, b in zip(replacement, original))
        changed.append((carrier, original, replacement))
        publication._g_write(carrier, 'values', replacement)

    def restore():
        assert len(changed) == 1
        carrier, original, replacement = changed[0]
        assert publication._g_read(carrier, 'values') is replacement
        publication._g_write(carrier, 'values', original)
        restored.append(carrier)

    try:
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            lambda value, source: None, last_lifetime=inject, consume_unwind=restore)
        assert len(changed) == 1 and restored == [changed[0][0]]
        assert not config.prepared_claim_pipeline._source_claim_publications
        assert error is None and result is not None
        assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    finally:
        for carrier, original, _replacement in changed:
            publication._g_write(carrier, 'values', original)
