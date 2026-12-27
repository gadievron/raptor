"""Actual SDK accounting remains joined to continuation publication."""

from contextlib import ExitStack
import json

import pytest
from core.audit.tests.test_original_scalar_reference_issuer_ci import _original_direct_guard_observer

from core.audit import capabilities, orchestrator
from core.audit.llm_review import REVIEW_SCHEMA, make_review_fn
from core.audit.journal import load_entries
from core.audit.record import load_verified_audit_log
from core.audit.orchestrator import OrchestratorConfig, run_orchestrator
from core.inventory import save_checklist
from core.json import save_json
from core.audit.run_lock import acquire_run_lock
from core.run.metadata import tracked_run
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients



import dataclasses
import sys
import threading
import weakref


@pytest.mark.slow
@pytest.mark.parametrize('mutation', ['copy-request', 'copy-entry', 'shadow-envelope', 'foreign-render', 'stale-version', 'omitted-call-prompt', 'copied-call-prompt'])
def test_original_reference_issuer_refuses_actual_late_identity_and_call_drift(tmp_path, monkeypatch, sdk_clients, mutation):
    journal_failure = omit_options = source_race = False
    # This boundary is the real ready graph, Runtime and SDK request hook.
    # Optional detector/server/study work is outside this direct-review case.
    monkeypatch.setattr(orchestrator, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(capabilities, "probe_capabilities", lambda *a, **k: capabilities.AuditCapabilities())
    monkeypatch.setattr(orchestrator, "_study_consumer", lambda *a, **k: None)
    monkeypatch.setattr(orchestrator, "_check_layer_disagreement", lambda *a, **k: None)

    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    source = "int f(int x) { return x; }\n"
    path = target / "unit.c"
    path.write_text(source)
    save_checklist(out, {"target_path": str(target), "files": [{"path": "unit.c", "language": "c",
        "items": [{"name": "f", "kind": "function", "line_start": 1, "line_end": 1}]}]})
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve()),
        "checkpoint_io_timeout_s": 30.0})
    handle = acquire_run_lock(out, "owned accounted publication")
    assert handle is not None and handle.held
    with ExitStack() as lifetime:
        lifetime.callback(handle.release)
        lifetime.enter_context(tracked_run(out, "audit", target=str(target.resolve())))
        bundle = sdk_clients(cap=20.0, token_cap=1000000, run_dir=out)
        payloads = [
            {"status": "clean", "body": "Initial conditional assessment", "language_reference_requests": [
                {"topic": "integer shifts", "entry_id": "c.integer-shift", "needed_for": "Interpret shift preconditions", "priority": "normal"}]},
            {"status": "clean", "body": "Reviewed with delivered shift reference", "language_reference_requests": []},
        ]

        if omit_options:
            request = payloads[0]["language_reference_requests"][0]
            del request["entry_id"]
            del request["priority"]

        def response(row):
            payload = payloads[len(bundle.state["requests"]) - 1]
            message = row["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            return row

        admitted_before_wire = []

        def check_prepared_admission(request):
            rows = [r for r in load_verified_audit_log(out) if r.get("stage") == "admitted"]
            assert len(rows) == len(bundle.state["requests"])
            admitted_before_wire.append(rows[-1]["attempt"])
            if source_race and len(bundle.state["requests"]) == 2:
                # Real bytes return to their original digest, but the owned
                # physical source observation must remain invalidated.
                path.write_text(source + "/* changed during request */\n")
                path.write_text(source)

        bundle.state["handler"] = check_prepared_admission
        bundle.state["transform"] = response
        schema = {"type": "object", "properties": {
            key: REVIEW_SCHEMA["properties"][key] for key in ("status", "body", "language_reference_requests")},
            "required": ["status", "body", "language_reference_requests"]}
        review = make_review_fn(bundle.client, schema=schema,
                                system_prompt="Review the owned function.", escalate_clean=False)
        config = OrchestratorConfig(target_path=target, out_dir=out, review_passes=1,
            resume=False, max_workers=1, batch_sloc_threshold=0, prefilter=False,
            prefilter_skip=False, triage=False, vendored_triage=False,
            validate=False, sweep_validate_findings=False, deepen_suspicious=False,
            clean_check=False, adversarial=False, enable_session_context=False,
            propagate_constraints=False, on_demand_synthesis=False, open_discovery=False,
            joern_overrides={"enabled": False}, no_binary_oracle=True,
            iris=False, sage_recall=False, domain_model_import=False,
            dynamic_validation=False, library_replay=False, cross_run_import=False,
            annotations_read=False, llm_budget_client=bundle.client)
        config._knowledge_checkpoint_requirement = "required"
        config._knowledge_checkpoint_policy = "bc63-core-v1"
        if journal_failure:
            from core.audit import collector
            append = collector.append_entry
            writes = []

            def append_initial_only(*args, **kwargs):
                writes.append(1)
                if len(writes) == 2:
                    raise OSError("owned continuation journal unavailable")
                return append(*args, **kwargs)

            monkeypatch.setattr(collector, "append_entry", append_initial_only)
        from core.audit import original_source_continuation as scalar
        from core.language_reference import resolver
        original_lookup = resolver.lookup
        original_render = resolver.ReferenceEntry.render_core
        original_call_code = scalar.begin_original_scalar_reference_call.__code__
        lookup_code = scalar.lookup_original_scalar_reference.__code__
        prepare_code = scalar.prepare_original_scalar.__code__
        format_code = scalar.begin_original_scalar_reference_format.__code__
        sink_codes = tuple(code for code in format_code.co_consts
                           if type(code) is type(format_code) and code.co_name == 'sink')
        assert len(sink_codes) == 1
        assert sys.getprofile() is None and threading.getprofile() is None
        seen = {'injected': False, 'foreign_called': False, 'runtime': None}
        def foreign_lookup(*args, **kwargs):
            seen['foreign_called'] = True
            raise AssertionError('foreign reference resolver must never execute')
        def observe(frame, event, argument):
            if seen['injected']:
                return
            if mutation == 'foreign-render' and event == 'call' and frame.f_code is lookup_code:
                assert frame.f_globals is vars(scalar)
                seen['runtime'] = weakref.ref(frame.f_locals['runtime'])
                resolver.ReferenceEntry.render_core = foreign_lookup
                seen['injected'] = True
            elif mutation in ('copy-request','copy-entry','stale-version') and event == 'return' and frame.f_code is lookup_code:
                assert frame.f_globals is vars(scalar)
                assert type(argument) is tuple and len(argument)==2 and argument[0] is True
                runtime,request,answer = frame.f_locals['runtime'],frame.f_locals['request'],argument[1]
                seen['runtime'] = weakref.ref(runtime)
                if mutation == 'copy-request':
                    copied=dataclasses.replace(request)
                    assert copied is not request and copied == request
                    assert runtime._requests[request.request_id] is request
                    runtime._requests[request.request_id]=copied
                elif mutation == 'copy-entry':
                    copied=tuple(dataclasses.replace(entry) for entry in answer.entries)
                    assert copied == answer.entries
                    assert all(copy is not entry for copy,entry in zip(copied,answer.entries,strict=True))
                    object.__setattr__(answer,'entries',copied)
                else:
                    object.__setattr__(answer,'pack_version',answer.pack_version+'-stale')
                seen['injected'] = True
            elif mutation == 'shadow-envelope' and event == 'call' and frame.f_code is prepare_code:
                assert frame.f_globals is vars(scalar)
                reservation=frame.f_locals['reservation']
                if reservation is not None and reservation.packet.references:
                    answer,=reservation.packet.references
                    assert 'representation' not in vars(answer)
                    object.__setattr__(answer,'representation','language-reference')
                    assert vars(answer)['representation']=='language-reference'
                    seen['runtime']=weakref.ref(frame.f_locals['runtime'])
                    seen['injected']=True
            elif mutation in ('omitted-call-prompt','copied-call-prompt') and event == 'call' and frame.f_code is original_call_code:
                assert frame.f_globals is vars(scalar)
                if scalar._REFERENCE_ACTIVE.get() is not None:
                    parent=frame.f_back
                    assert parent.f_code is scalar._REFERENCE_SEAL['single_code']
                    assert parent.f_globals is scalar._REFERENCE_SEAL['review_namespace']
                    prompt=frame.f_locals['prompt']
                    assert type(prompt) is str and 'Language reference' in prompt
                    changed=(prompt.replace('Language reference','omitted reference',1) if mutation=='omitted-call-prompt'
                             else (' '+prompt)[1:])
                    assert changed is not prompt
                    assert (changed != prompt) is (mutation=='omitted-call-prompt')
                    # A genuine call argument is changed at the ORIGINAL
                    # per-call boundary; no receipt/registry/event row is minted.
                    parent.f_locals['prompt']=changed
                    frame.f_locals['prompt']=changed
                    assert parent.f_locals['prompt'] is changed
                    seen['runtime']=weakref.ref(frame.f_locals['receipt'].runtime)
                    seen['injected']=True
            elif mutation == 'foreign-resolver' and event == 'call' and frame.f_code is lookup_code:
                assert frame.f_globals is vars(scalar)
                seen['runtime'] = weakref.ref(frame.f_locals['runtime'])
                resolver.lookup = foreign_lookup
                seen['injected'] = True
            elif mutation in ('copy-answer', 'wrong-cycle') and event == 'return' and frame.f_code is lookup_code:
                assert frame.f_globals is vars(scalar)
                assert type(argument) is tuple and len(argument) == 2 and argument[0] is True
                runtime, cycle = frame.f_locals['runtime'], frame.f_locals['cycle']
                answer = argument[1]
                seen['runtime'] = weakref.ref(runtime)
                if mutation == 'copy-answer':
                    copied = dataclasses.replace(answer)
                    assert copied is not answer and copied == answer
                    cycle.reference(copied)
                else:
                    key = runtime._key(frame.f_locals['origin'])
                    assert runtime._cycles[key] is cycle
                    # Remove an actual current cycle; never fabricate a witness
                    # row, owner, lease or native receipt.
                    del runtime._cycles[key]
                seen['injected'] = True
            elif mutation == 'late-packet' and event == 'call' and frame.f_code is prepare_code:
                assert frame.f_globals is vars(scalar)
                reservation = frame.f_locals['reservation']
                if reservation is not None and reservation.packet.references:
                    answer, = reservation.packet.references
                    object.__setattr__(answer, 'pack_version', answer.pack_version + '-late')
                    seen['runtime'] = weakref.ref(frame.f_locals['runtime'])
                    seen['injected'] = True
            elif mutation == 'partial-delivery' and event == 'call' and frame.f_code is sink_codes[0]:
                assert frame.f_globals is vars(scalar)
                if frame.f_locals['phase'] == 'complete':
                    seen['runtime'] = weakref.ref(frame.f_locals['data']['runtime'])
                    sections = frame.f_locals['sections']
                    original = tuple(sections)
                    assert any(section.label.startswith('language_reference_') for section in original)
                    sections[:] = [section for section in original
                                   if not section.label.startswith('language_reference_')]
                    seen['injected'] = True
        failure = None
        early_guard = mutation == 'foreign-render'
        guard_function = scalar.lookup_original_scalar_reference
        guard_offset = 23
        guard_reason = 'original_scalar_reference_source_lookup_changed'
        assert sys.gettrace() is None and threading.gettrace() is None
        guard_trace = _original_direct_guard_observer(guard_function, guard_offset, guard_reason, seen)
        try:
            if early_guard:
                threading.settrace(guard_trace)
                sys.settrace(guard_trace)
            threading.setprofile(observe)
            sys.setprofile(observe)
            try:
                result = run_orchestrator(config, review)
            except ValueError as error:
                # Only the exact original issuer's explicit refusal is allowed;
                # unrelated startup, shape or callback errors do not pass.
                assert type(error) is ValueError
                assert error.args in (
                    ('original_scalar_reference_source_lookup_changed',),
                    ('original_scalar_reference_packet_not_source_issued',),
                    ('original_scalar_reference_resolution_changed',),
                    ('original_scalar_reference_answer_shadow',),
                )
                failure = error
        finally:
            sys.setprofile(None)
            threading.setprofile(None)
            if early_guard:
                sys.settrace(None)
                threading.settrace(None)
            resolver.lookup = original_lookup
            resolver.ReferenceEntry.render_core = original_render
        assert seen['injected'] is True
        assert seen['foreign_called'] is False
        assert sys.getprofile() is None and threading.getprofile() is None
        assert len(bundle.state['requests']) == 1
        signed = load_verified_audit_log(out)
        assert len([row for row in signed if row.get('stage') == 'admitted']) == 1
        assert len([row for row in signed if row.get('stage') == 'reported']) == 1
        assert bundle.client._governed_calls == 1
        assert bundle.client.pending_usage_reservations == []
        assert len(load_entries(out)) == (0 if early_guard else 1)
        if early_guard:
            assert seen.get('original_direct_guard') is True
            assert sys.gettrace() is None and threading.gettrace() is None
            assert result.errors == 0 and len(result.outcomes) == 1
            assert result.outcomes[0].status == 'deferred'
            assert result.outcomes[0].body == 'Original review completion unavailable; review deferred'
            assert result.reviewed == 0 and result.clean == 0
            assert result.outcomes[0].body in result.processing_limitations
            from core.audit import ordinary_primary_publication as original_g
            assert original_g._ticket(result.outcomes[0]) is None
        history = json.loads((out / 'knowledge-results.json').read_text())
        assert not [row for row in history['events'] if row['event'] == 'continuation_completed']
        if failure is None and mutation not in ('foreign-resolver','foreign-render'):
            assert result.outcomes[0].body == payloads[0]['body']
        observed_runtime = seen['runtime']() if seen['runtime'] is not None else None
        if observed_runtime is not None:
            assert observed_runtime._closed is True
            assert observed_runtime._scalar_reference_resolutions == {}
