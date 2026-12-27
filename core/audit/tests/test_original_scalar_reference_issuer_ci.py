"""Actual SDK accounting remains joined to continuation publication."""

from contextlib import ExitStack
import json

import pytest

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
from time import monotonic
import weakref


@pytest.mark.slow
@pytest.mark.parametrize('mutation', ['copy-answer', 'wrong-cycle', 'foreign-resolver', 'partial-delivery', 'late-packet'])
def test_original_reference_issuer_refuses_real_producer_drift(tmp_path, monkeypatch, sdk_clients, mutation):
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
            if mutation == 'foreign-resolver' and event == 'call' and frame.f_code is lookup_code:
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
                    assert cycle.reference(copied, now=monotonic()) is True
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
        early_guard = mutation == 'foreign-resolver'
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
                )
                failure = error
        finally:
            sys.setprofile(None)
            threading.setprofile(None)
            if early_guard:
                sys.settrace(None)
                threading.settrace(None)
            resolver.lookup = original_lookup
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
        if failure is None and mutation != 'foreign-resolver':
            assert result.outcomes[0].body == payloads[0]['body']
        observed_runtime = seen['runtime']() if seen['runtime'] is not None else None
        if observed_runtime is not None:
            assert observed_runtime._closed is True
            assert observed_runtime._scalar_reference_resolutions == {}



@pytest.mark.slow
@pytest.mark.parametrize('case', ['unavailable-initial', 'catalogue-module', 'transient-foreign-entry'])
def test_original_reference_unavailable_and_live_catalogue_custody(tmp_path, monkeypatch, sdk_clients, case):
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
        from types import ModuleType
        from core.audit import original_source_continuation as scalar
        from core.audit.knowledge_runtime import AuditKnowledgeRuntime
        from core.language_reference import resolver
        import core.language_reference as package
        name='core.language_reference.c_integer'
        module=sys.modules[name]
        assert package.c_integer is module
        endpoint_code=scalar.lookup_original_scalar_reference.__code__
        resolver_code=resolver.lookup.__code__
        close_code=AuditKnowledgeRuntime.close.__code__
        seen={'injected':False,'foreign_entry':False,'runtime':None,
              'close_seen':False,'closed':False,'cleared':False,'unavailable_without_row':False}
        replacement=ModuleType(name)
        vars(replacement).update(vars(module))
        original_entry,=tuple(entry for entry in module.ENTRIES if entry.entry_id=='c.integer-shift')
        foreign_entry=dataclasses.replace(original_entry,rule=original_entry.rule+' Foreign catalogue rule.')
        assert foreign_entry is not original_entry
        replacement.ENTRIES=tuple(foreign_entry if entry is original_entry else entry for entry in module.ENTRIES)
        if case=='unavailable-initial':
            # This is a new legitimate unavailable control, not a change to
            # any of the four original positive request/oracle bodies.
            payloads[0]['language_reference_requests'][0]['entry_id']='c.no-such-original-reviewed-entry'
        assert sys.getprofile() is None and threading.getprofile() is None
        def restore_imports():
            sys.modules[name]=module
            package.c_integer=module
        def observe(frame,event,argument):
            if event=='return' and frame.f_code is close_code:
                current=seen['runtime']() if seen['runtime'] is not None else None
                if current is not None and frame.f_locals.get('self') is current:
                    seen['close_seen']=True
                    seen['closed']=current._closed is True
                    seen['cleared']=type(current._scalar_reference_resolutions) is dict and not current._scalar_reference_resolutions
            if event=='call' and frame.f_code is endpoint_code:
                assert frame.f_globals is vars(scalar)
                seen['runtime']=weakref.ref(frame.f_locals['runtime'])
                if case=='catalogue-module' and not seen['injected']:
                    sys.modules[name]=replacement
                    package.c_integer=replacement
                    seen['injected']=True
            if (case=='transient-foreign-entry' and frame.f_code is resolver_code
                    and frame.f_back is not None and frame.f_back.f_code is endpoint_code
                    and frame.f_back.f_globals is vars(scalar)):
                if event=='call' and not seen['injected']:
                    sys.modules[name]=replacement
                    package.c_integer=replacement
                    seen['injected']=True
                elif event=='return' and seen['injected']:
                    # Restore both live aliases BEFORE issuer postchecks.
                    # Pure original-catalogue membership/order must still
                    # reject the genuine-class foreign returned entry.
                    seen['foreign_entry']=(type(argument) is resolver.ReferenceAnswer
                        and any(entry is foreign_entry for entry in argument.entries))
                    restore_imports()
            if case=='unavailable-initial' and event=='return' and frame.f_code is endpoint_code:
                if type(argument) is tuple and len(argument)==2 and argument[0] is True:
                    answer=argument[1]
                    assert type(answer) is resolver.ReferenceAnswer
                    assert answer.status=='unsupported' and answer.entries==()
                    runtime=frame.f_locals['runtime']
                    seen['unavailable_without_row']=id(answer) not in runtime._scalar_reference_resolutions
                    seen['injected']=True
        failure=None
        early_guard = case != 'unavailable-initial'
        guard_offset = 30 if case == 'transient-foreign-entry' else 23
        guard_reason = ('original_scalar_reference_resolution_not_original_catalogue'
            if case == 'transient-foreign-entry' else 'original_scalar_reference_source_lookup_changed')
        guard_function = scalar.lookup_original_scalar_reference
        assert sys.gettrace() is None and threading.gettrace() is None
        guard_trace = _original_direct_guard_observer(guard_function, guard_offset, guard_reason, seen)
        try:
            if early_guard:
                threading.settrace(guard_trace)
                sys.settrace(guard_trace)
            threading.setprofile(observe)
            sys.setprofile(observe)
            try:
                result=run_orchestrator(config,review)
            except ValueError as error:
                assert case!='unavailable-initial'
                assert type(error) is ValueError
                assert error.args in (
                    ('original_scalar_reference_source_lookup_changed',),
                    ('original_scalar_reference_resolution_not_original_catalogue',),
                )
                failure=error
        finally:
            sys.setprofile(None)
            threading.setprofile(None)
            if early_guard:
                sys.settrace(None)
                threading.settrace(None)
            restore_imports()
        assert seen['injected'] is True
        assert sys.getprofile() is None and threading.getprofile() is None
        assert sys.modules[name] is module and package.c_integer is module
        assert len(bundle.state['requests'])==1
        signed=load_verified_audit_log(out)
        assert len([row for row in signed if row.get('stage')=='admitted'])==1
        assert len([row for row in signed if row.get('stage')=='reported'])==1
        assert bundle.client._governed_calls==1
        assert bundle.client.pending_usage_reservations==[]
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
        history=json.loads((out/'knowledge-results.json').read_text())
        assert not [row for row in history['events'] if row['event']=='continuation_completed']
        assert seen['close_seen'] and seen['closed'] and seen['cleared']
        if case=='unavailable-initial':
            assert failure is None and seen['unavailable_without_row'] is True
            assert result.outcomes[0].body==payloads[0]['body']
            answers=[row['answer'] for row in history['events'] if row['event']=='reference_answer']
            assert any(row['status']=='unsupported' and row['entries']==[] for row in answers)
        if case=='transient-foreign-entry':
            assert seen['foreign_entry'] is True



@pytest.mark.slow
@pytest.mark.parametrize('slot', ['lookup', 'active_context'])
def test_original_reference_operational_slot_drift_refuses_before_wire(tmp_path, monkeypatch, sdk_clients, slot):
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
        from contextvars import ContextVar
        from core.audit import original_source_continuation as scalar
        from core.audit.knowledge_runtime import AuditKnowledgeRuntime
        from core.language_reference import resolver
        original_seal=scalar._REFERENCE_SEAL
        original_slot=original_seal[slot]
        original_lookup=resolver.lookup
        original_context=scalar._REFERENCE_ACTIVE
        lookup_code=scalar.lookup_original_scalar_reference.__code__
        call_code=scalar.begin_original_scalar_reference_call.__code__
        close_code=AuditKnowledgeRuntime.close.__code__
        assert sys.getprofile() is None and threading.getprofile() is None
        seen={'injected':False,'foreign_called':False,'runtime':None,
              'close_seen':False,'closed':False,'cleared':False}
        def foreign_lookup(request_id,topic,context,*,entry_id=None):
            seen['foreign_called']=True
            # A genuine-class original-catalogue answer would pass a mere
            # catalogue comparison; provenance must refuse BEFORE this call.
            return original_lookup(request_id,topic,context,entry_id=entry_id)
        def observe(frame,event,argument):
            if event=='return' and frame.f_code is close_code:
                current=seen['runtime']() if seen['runtime'] is not None else None
                if current is not None and frame.f_locals.get('self') is current:
                    seen['close_seen']=True
                    seen['closed']=current._closed is True
                    seen['cleared']=type(current._scalar_reference_resolutions) is dict and not current._scalar_reference_resolutions
            if seen['injected'] or event!='call':
                return
            if slot=='lookup' and frame.f_code is lookup_code:
                assert frame.f_globals is vars(scalar)
                seen['runtime']=weakref.ref(frame.f_locals['runtime'])
                assert resolver.lookup is original_lookup
                assert scalar._REFERENCE_SEAL is original_seal
                original_seal['lookup']=foreign_lookup
                seen['injected']=True
            elif slot=='active_context' and frame.f_code is call_code:
                assert frame.f_globals is vars(scalar)
                active=original_context.get()
                if active is not None:
                    assert scalar._REFERENCE_ACTIVE is original_context
                    assert scalar._REFERENCE_SEAL is original_seal
                    receipt=frame.f_locals['receipt']
                    assert receipt.runtime is active[0]['runtime']
                    seen['runtime']=weakref.ref(receipt.runtime)
                    replacement=ContextVar('owned_empty_operational_reference_context',default=None)
                    assert replacement.get() is None
                    original_seal['active_context']=replacement
                    assert scalar._REFERENCE_ACTIVE is original_context and original_context.get() is active
                    seen['injected']=True
        early_guard = slot == 'lookup'
        from core.audit import ordinary_primary_publication as original_g
        guard_function = original_g._original_scalar_reference_endpoint
        guard_offset = 20
        guard_reason = 'ordinary_G_scalar_reference_operational_slot_changed'
        assert sys.gettrace() is None and threading.gettrace() is None
        guard_trace = _original_direct_guard_observer(guard_function, guard_offset, guard_reason, seen)
        try:
            if early_guard:
                threading.settrace(guard_trace)
                sys.settrace(guard_trace)
            threading.setprofile(observe)
            sys.setprofile(observe)
            try:
                result = run_orchestrator(config,review)
            except ValueError as error:
                assert type(error) is ValueError
                assert error.args==('ordinary_G_scalar_reference_operational_slot_changed',)
        finally:
            sys.setprofile(None)
            threading.setprofile(None)
            if early_guard:
                sys.settrace(None)
                threading.settrace(None)
            original_seal[slot]=original_slot
        assert seen['injected'] is True and seen['foreign_called'] is False
        assert resolver.lookup is original_lookup
        assert scalar._REFERENCE_SEAL is original_seal and original_seal[slot] is original_slot
        assert scalar._REFERENCE_ACTIVE is original_context
        assert sys.getprofile() is None and threading.getprofile() is None
        assert len(bundle.state['requests'])==1
        signed=load_verified_audit_log(out)
        assert len([row for row in signed if row.get('stage')=='admitted'])==1
        assert len([row for row in signed if row.get('stage')=='reported'])==1
        assert bundle.client._governed_calls==1
        assert bundle.client.pending_usage_reservations==[]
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
        history=json.loads((out/'knowledge-results.json').read_text())
        assert not [row for row in history['events'] if row['event']=='continuation_completed']
        assert seen['close_seen'] and seen['closed'] and seen['cleared']



@pytest.mark.slow
@pytest.mark.parametrize('kind', ['budget','raw'])
def test_original_reference_primary_survives_operational_drift(tmp_path, monkeypatch, sdk_clients, kind):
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
        from core.audit import ordinary_primary_publication as publication
        from core.llm.budget_errors import LLMBudgetExceededError
        class OwnedRawStop(BaseException):
            pass
        stop=LLMBudgetExceededError('owned original budget stop') if kind=='budget' else OwnedRawStop('owned original raw stop')
        call_code=scalar.begin_original_scalar_reference_call.__code__
        getter_code=publication._original_scalar_reference_endpoint.__code__
        seal=scalar._REFERENCE_SEAL
        old_lookup=seal['lookup']
        seen={'injected':False,'foreign_called':False,'reader_after_stop':0,'original_primary_seen':False}
        def foreign(*args,**kwargs):
            seen['foreign_called']=True
            raise AssertionError('foreign operational lookup must never execute')
        assert sys.getprofile() is None and threading.getprofile() is None
        def observe(frame,event,argument):
            if event!='call':return
            if seen['injected'] and frame.f_code is getter_code and frame.f_locals.get('name')=='read_original_scalar_source_change':
                seen['reader_after_stop']+=1
            if not seen['injected'] and frame.f_code is call_code and scalar._REFERENCE_ACTIVE.get() is not None:
                assert frame.f_globals is vars(scalar)
                seal['lookup']=foreign
                seen['injected']=True
                raise stop
        controller_code=scalar._CODES[0]
        producer_codes=(controller_code,*(child for child in controller_code.co_consts
            if type(child) is type(controller_code) and child.co_name=='_do_review'))
        def trace(frame,event,arg):
            if any(frame.f_code is code for code in producer_codes) and frame.f_globals is scalar._FUNCTIONS[0].__globals__:
                if event=='exception' and type(arg)is tuple and len(arg)==3 and arg[1] is stop:
                    seen['original_primary_seen']=True
                return trace
            return None
        assert sys.gettrace() is None and threading.gettrace() is None
        caught=None
        returned=None
        try:
            threading.settrace(trace);sys.settrace(trace)
            threading.setprofile(observe);sys.setprofile(observe)
            try:
                returned=run_orchestrator(config,review)
            except BaseException as error:
                caught=error
        finally:
            sys.setprofile(None);threading.setprofile(None)
            sys.settrace(None);threading.settrace(None)
            seal['lookup']=old_lookup
        assert seen['injected'] is True and seen['foreign_called'] is False
        assert seen['reader_after_stop']==0
        assert seen['original_primary_seen'] is True
        if kind=='budget':
            # Public run API turns an unchanged actual budget stop into its
            # graceful run result; producer identity above remains exact.
            assert caught is None and returned is not None
        else:
            assert caught is stop
        assert sys.gettrace() is None and threading.gettrace() is None
        assert sys.getprofile() is None and threading.getprofile() is None
        assert scalar._REFERENCE_SEAL is seal and seal['lookup'] is old_lookup
        assert len(bundle.state['requests'])==1
        signed=load_verified_audit_log(out)
        assert len([row for row in signed if row.get('stage')=='admitted'])==1
        assert len([row for row in signed if row.get('stage')=='reported'])==1
        assert bundle.client._governed_calls==1
        assert bundle.client.pending_usage_reservations==[]


def _original_direct_guard_observer(function, offset, reason, seen):
    # Observe the actual ORIGINAL direct raise, not a propagated callback
    # exception, copied traceback, log string, or decoded authority marker.
    code, namespace = function.__code__, function.__globals__
    def trace(frame, event, argument):
        if frame.f_code is code and frame.f_globals is namespace:
            if event == 'exception' and type(argument) is tuple and len(argument) == 3:
                error, tb = argument[1], argument[2]
                if (type(error) is ValueError and type(error.args) is tuple
                        and error.args == (reason,) and tb is not None
                        and tb.tb_frame is frame and tb.tb_next is None
                        and tb.tb_lineno == code.co_firstlineno + offset):
                    seen['original_direct_guard'] = True
            return trace
        return None
    return trace

