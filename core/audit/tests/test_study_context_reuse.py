"""One owned normal-loop control of durable studied-source dependencies."""
import json
import re
import sys
import threading

import pytest
from core.audit import capabilities, orchestrator as orch
from core.audit.llm_review import make_review_fn
from core.audit.journal import load_entries
from core.audit.run_lock import acquire_run_lock
from core.audit.resume import save_run_config
from core.coverage import journal
from core.coverage.ordinary_commit import committed_snapshot
from core.inventory import build_inventory, save_checklist
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.run.metadata import tracked_run
from core.testing.audit_shutdown import isolated_audit_shutdown
from core.testing.wallclock import wall_deadline


@pytest.mark.slow
@pytest.mark.parametrize("initial_status", ["clean", "suspicious"])
@pytest.mark.parametrize("separate_root", [False, True], ids=["target", "study-root"])
@pytest.mark.parametrize("reuse", [False, True], ids=["coverage", "reuse"])
def test_changed_studied_type_cannot_reuse_unchanged_function(tmp_path, monkeypatch, sdk_clients, initial_status, separate_root, reuse):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir(); out.mkdir()
    study_root = tmp_path / "full-source" if separate_root else target
    if separate_root:
        study_root.mkdir()
    (study_root / "types.h").write_text("typedef unsigned foo_t;\n")
    source = '#include "types.h"\nfoo_t f(foo_t value) { return value; }\n'
    (target / "unit.c").write_text(source)
    if separate_root:
        (study_root / "unit.c").write_text(source)
    inventory = build_inventory(str(target), str(out), parallel=False)
    source_entry, = [entry for entry in inventory["files"] if entry["path"] == "unit.c"]
    source_item, = [item for item in source_entry["items"] if item["name"] == "f"]
    assert (source_item["line_start"], source_item["line_end"]) == (2, 2)
    selected_inventory = {**inventory, "files": [{**source_entry, "items": [source_item]}]}
    save_checklist(out, selected_inventory)
    save_run_config(out, {"target_path": str(target.resolve()), "checkpoint_io_timeout_s": 30.0})
    monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(capabilities, "probe_capabilities", lambda *a, **k: capabilities.AuditCapabilities())
    calls = []

    bundle = sdk_clients(run_dir=out, cap=2.0, max_calls=3, token_cap=100000,
                         model_name="gpt-4o", max_output_tokens=1024)
    client = bundle.client
    selected_payload = []

    def observe_wire(request):
        body = json.loads(request.content)
        properties = body["tools"][0]["function"]["parameters"]["properties"]
        task = "study" if "subject_answers" in properties else "audit"
        prompt = "\n".join(str(message.get("content", "")) for message in body["messages"])
        pending, = client._attempt_reservation_store.pending()
        assert pending["call_class"] == ("study" if task == "study" else "review")
        assert 0 < pending["reservation_tokens"] <= client.config.max_tokens_per_scan == 100000
        assert 0 <= pending["reservation_usd"] <= client.config.max_cost_per_scan == 2.0
        calls.append(task)
        if task == "study":
            assert "typedef unsigned foo_t" in prompt
            request_id = re.search(r'"request_id"\s*:\s*"([^"\n]+)"', prompt).group(1)
            material_ids = list(dict.fromkeys(re.findall(r'"material_id"\s*:\s*"([^"\n]+)"', prompt)))
            assert material_ids
            payload = {"subject_answers": [{"request_id": request_id, "status": "answered",
                "explanation": "The supplied target type is unsigned.", "reason": "",
                "material_ids": material_ids}]}
        else:
            assert task == "audit"
            payload = {"status": "clean", "body": "Scripted assessment", "reading_list": [],
                       "language_reference_requests": [], "hypothesis": "", "hypotheses": [],
                       "cwe": "", "counter_hypothesis": "", "counter_direction": "refutes_vuln",
                       "verdict_rationale": "Controlled source assessment; no target safety proof is claimed."}
            if calls.count("audit") == 1:
                payload["status"] = initial_status
                if initial_status == "suspicious":
                    payload["hypothesis"] = "type-dependent concern remains unresolved"
                    payload["confidence"] = "medium"
                    payload["counter_hypothesis"] = "The supplied function returns its argument unchanged."
                    payload["verdict_rationale"] = "The original scripted concern remains unverified, not mechanically refuted."
                    payload["hypotheses"] = [{"mechanism": payload["hypothesis"], "confidence": "medium"}]
                payload["reading_list"] = [{"subject": "foo_t", "resolution": "identifier", "context": "target type role"}]
            else:
                assert "The supplied target type is unsigned" in prompt
        selected_payload[:] = [payload]

    def respond(response):
        payload, = selected_payload
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
        else:
            message["content"] = json.dumps(payload)
        return response

    bundle.state["handler"] = observe_wire
    bundle.state["transform"] = respond
    config = orch.OrchestratorConfig(target_path=target, out_dir=out, inventory=selected_inventory, models=["gpt-4o"], max_workers=1,
            _knowledge_checkpoint_requirement="required", _knowledge_checkpoint_policy="bc63-core-v1",
        resume=False, prefilter=False, validate=False, immediate_verify=False,
        sweep_validate_findings=False, max_refinements=0, deepen_suspicious=False,
        open_discovery=False, sage_recall=False, iris=False,
        joern_overrides={"enabled": False}, llm_budget_client=client,
        study_root=study_root if separate_root else None)
    lock = acquire_run_lock(out, "studied source native SDK seed")
    assert lock is not None and lock.held
    native_diagnostic = {"calls": [], "quotes": [], "exceptions": []}
    watched = {
        type(client).generate_structured.__code__: "generate_structured",
        type(client)._acquire_prepared_budget.__code__: "acquire_prepared_budget",
    }
    previous_trace, previous_thread_trace = sys.gettrace(), threading.gettrace()
    previous_profile, previous_thread_profile = sys.getprofile(), threading.getprofile()
    tracing_thread = threading.get_ident()

    def exception_chain(error):
        pending, seen, chain = [error], set(), []
        while pending and len(chain) < 12:
            current_error = pending.pop(0)
            if id(current_error) in seen:
                continue
            seen.add(id(current_error))
            trace = current_error.__traceback__
            for _ in range(64):
                if trace is None or trace.tb_next is None:
                    break
                trace = trace.tb_next
            chain.append({"type": type(current_error).__module__ + "." + type(current_error).__qualname__,
                "frame": None if trace is None else {
                    "file": trace.tb_frame.f_code.co_filename.rsplit("/", 1)[-1],
                    "function": trace.tb_frame.f_code.co_name, "line": trace.tb_lineno}})
            pending.extend(part for part in (current_error.__cause__, current_error.__context__)
                           if isinstance(part, BaseException))
        return chain

    def observe_native(frame, event, value):
        previous = previous_trace if threading.get_ident() == tracing_thread else previous_thread_trace
        previous_local = previous(frame, event, value) if previous is not None else None
        role = watched.get(frame.f_code)
        supplied = frame.f_locals.get("self") is client if role is not None else False
        if role is not None and event == "call":
            if len(native_diagnostic["calls"]) < 8:
                native_diagnostic["calls"].append({"method": role, "self_is_supplied_client": supplied})
            if role == "acquire_prepared_budget" and supplied and len(native_diagnostic["quotes"]) < 4:
                quote = frame.f_locals["quote"]
                native_diagnostic["quotes"].append({"reservation_usd": quote.reservation_usd,
                    "reservation_tokens": quote.reservation_tokens,
                    "configured_cap_usd": client.config.max_cost_per_scan,
                    "budget_reserve_usd": client._budget_reserve})
        if role is None and previous_local is None:
            return None
        # Preserve any existing debugger/tracer's line policy. Our observer
        # needs only call/exception/return events on these TWO original codes.
        if previous_local is None:
            frame.f_trace_lines = False
            frame.f_trace_opcodes = False
        def observe_frame(current, current_event, argument):
            nonlocal previous_local
            if previous_local is not None:
                previous_local = previous_local(current, current_event, argument)
            if role is not None and current_event == "exception" and len(native_diagnostic["exceptions"]) < 8:
                native_diagnostic["exceptions"].append({"method": role,
                    "self_is_supplied_client": supplied, "chain": exception_chain(argument[1])})
            return observe_frame
        return observe_frame

    sys.settrace(observe_native)
    threading.settrace(observe_native)
    try:
        with tracked_run(out, "audit", target=str(target.resolve())):
            with isolated_audit_shutdown(orch), wall_deadline(30, code_bound_s=float("inf"), what="study durable input control"):
                result = orch.run_orchestrator(config, make_review_fn(client, escalate_clean=False))
    finally:
        sys.settrace(previous_trace)
        threading.settrace(previous_thread_trace)
        assert sys.gettrace() is previous_trace and threading.gettrace() is previous_thread_trace
        assert sys.getprofile() is previous_profile and threading.getprofile() is previous_thread_profile
        lock.release()
        # Instructor/SDK wrappers may hide an original pre-transport refusal
        # behind ConnectionError. Keep bounded primitive observations without
        # altering transport, admission, source custody, or exception handling.
        original_error = sys.exception()
        diagnostic = {
            "native_observer": native_diagnostic,
            "transport_entries": bundle.state["transport_entries"],
            "transport_errors": list(bundle.state["transport_errors"]),
            "requests": len(bundle.state["requests"]),
            "reported": len(client._attempt_reservation_store.reported()),
            "pending": len(client._attempt_reservation_store.pending()),
            "configured_cap_usd": client.config.max_cost_per_scan,
            "budget_reserve_usd": client._budget_reserve,
            "configured_token_cap": client.config.max_tokens_per_scan,
            "governed_tokens": client._governed_tokens,
            "configured_call_cap": client.config.max_calls_per_scan,
        }
        try:
            (out / "study-sdk-diagnostic.json").write_text(json.dumps(diagnostic, indent=2) + "\n")
        except OSError as error:
            if original_error is None:
                raise
            original_error.add_note("Owned SDK diagnostic write failed: " + type(error).__name__)
    assert len(bundle.state["requests"]) == len(client._attempt_reservation_store.reported()) == 3, diagnostic
    assert client._attempt_reservation_store.pending() == []
    assert 0 < client._attempt_reservation_store.known_spend_usd <= 2.0
    assert calls == ["audit", "study", "audit"] and result.outcomes[0].status == initial_status
    from core.audit.source_anchor import context_source_anchor_version
    from core.audit.collector import append_journal_for_outcome
    from core.audit.findings_export import build_graded_finding
    from core.audit.orchestrator import _outcome_to_panel_result
    from core.audit.verdict_reuse import outcome_from_entry
    from dataclasses import asdict

    entries = load_entries(out, fresh=True)
    # Initial C reference delivery is already context-bound. Select the
    # corrective row that actually acknowledges the studied header, rather
    # than assuming every context anchor denotes source-study enrichment.
    bound = [row for row in entries
             if context_source_anchor_version(row.source_hash) is not None
             and isinstance(row.review_claims, dict)
             and any(dependency.get("file") == "types.h"
                     for dependency in row.review_claims.get("source_inputs", {}).get("sources", []))]
    assert len(bound) == 1, "unchanged and retained assessments need acknowledged history corrections"
    latest = bound[0]
    assert context_source_anchor_version(latest.source_hash) == 3
    assert latest.verdict == initial_status
    roots = {"study": study_root} if separate_root else {}
    manifest = latest.review_claims["source_inputs"]
    assert {row["root"] for row in manifest["sources"]} == ({"target", "study"} if separate_root else {"target"})
    canonical = result.outcomes[0]
    assert canonical.review_input_scope is not None and canonical.review_input_scope.current(target)
    trace = json.loads((out / "knowledge-results.json").read_text())
    assert any(row["event"] == "runtime_closed" for row in trace["events"])
    # Scope data stays live after the coordinator's drain closes, and remains
    # absent from journal, finding and panel JSON projections.
    assert "review_input_scope" not in asdict(latest)
    assert "review_input_scope" not in build_graded_finding(canonical)
    assert "review_input_scope" not in _outcome_to_panel_result(canonical, "scripted")
    assert str(study_root) not in json.dumps(asdict(latest))
    assert outcome_from_entry(latest).review_input_scope is None
    # The actual original writer, not a direct DATA call to that writer,
    # issued the seed's signed current publication and history correction.
    assert committed_snapshot(latest, out_dir=out) is not None
    fold_number = 0

    def fold(mapping):
        nonlocal fold_number
        fold_number += 1
        project = tmp_path / f"fold-{fold_number}"
        project.mkdir()
        replay = project / "run"
        replay.mkdir()
        # Preserve the actual origin journal and its signed G artifacts. The
        # maintained index writer carries their DATA to a distinct real run.
        assert journal.merge_into_index(project, out) >= 1
        save_checklist(replay, selected_inventory)
        save_run_config(replay, {"target_path": str(target.resolve()), "checkpoint_io_timeout_s": 30.0})
        current = sdk_clients(run_dir=replay, cap=2.0, max_calls=3, token_cap=100000,
                              model_name="gpt-4o", max_output_tokens=1024)
        # The SDK fixture supplies ordinary pin-less run metadata, matching
        # the maintained G-import fixture. No standalone tracked-run pin may
        # hide this real project index from the original prep reader.
        assert orch._pinned_or_parent_project_dir(replay) == project
        fresh = orch.OrchestratorConfig(target_path=target, out_dir=replay,
            _knowledge_checkpoint_requirement="required", _knowledge_checkpoint_policy="bc63-core-v1",
            inventory=selected_inventory, models=["gpt-4o"], max_workers=1,
            resume=False, cross_run_import=True, verdict_reuse=reuse,
            prefilter=False, triage=False, pre_scan=False, validate=False,
            immediate_verify=False, sweep_validate_findings=False, max_refinements=0,
            deepen_suspicious=False, open_discovery=False, sage_recall=False, iris=False,
            library_replay=False, enable_session_context=False, propagate_constraints=False,
            rank_gaps=False, no_binary_oracle=True, joern_overrides={"enabled": False},
            llm_budget_client=current.client, study_root=mapping.get("study"))
        observed = {}
        class StopBeforeWorkqueue(BaseException):
            pass
        stop = StopBeforeWorkqueue()
        write = orch.write_gaps
        def actual_write(gaps, out_dir):
            write(gaps, out_dir)
            frame = sys._getframe(1)
            assert frame.f_code is orch._run_audit_body.__code__
            observed["result"] = frame.f_locals["result"]
            observed["gaps"] = {(gap["file"], gap["name"], gap.get("line_start", 0)) for gap in gaps}
            raise stop
        handle = acquire_run_lock(replay, "studied source actual maintained fold")
        assert handle is not None and handle.held
        try:
            with monkeypatch.context() as scoped:
                scoped.setattr(orch, "write_gaps", actual_write)
                with isolated_audit_shutdown(orch), pytest.raises(StopBeforeWorkqueue) as caught:
                    orch.run_orchestrator(fresh, make_review_fn(current.client, escalate_clean=False))
                assert caught.value is stop
        finally:
            handle.release()
        assert current.state["requests"] == []
        assert current.client.reported_spend_usd == 0
        assert current.client._attempt_reservation_store.pending() == []
        resumed = observed["result"]
        if ("unit.c", "f", 2) in observed["gaps"]:
            assert resumed.reused_from_prior == 0 and not resumed.outcomes
            assert not journal.load_entries(replay, fresh=True)
            return set(), {}
        assert observed["gaps"] == set()
        if reuse:
            assert resumed.reused_from_prior == 1 and len(resumed.outcomes) == 1
            retained, = resumed.outcomes
            assert retained.reused and retained.status == initial_status
            written = journal.load_entries(replay, fresh=True)
            assert written and all(committed_snapshot(row, out_dir=replay) is not None for row in written)
        else:
            assert resumed.reused_from_prior == 0 and not resumed.outcomes
        return {"unit.c:f"}, {"unit.c:f": resumed.outcomes} if reuse else None

    assert fold(roots)[0] == {"unit.c:f"}
    if separate_root:
        assert not fold({})[0], "cold reuse cannot invent a missing study-root configuration"
    (study_root / "types.h").write_text("typedef signed foo_t;\n")
    assert (target / "unit.c").read_text() == source
    covered, sink = fold(roots)
    assert not covered and not sink, "changed studied target type was lost from durable review dependencies"
    assert append_journal_for_outcome(out_dir=tmp_path / "late", target_path=target,
        run_id="late", outcome=canonical, gap={"line_start": 2, "line_end": 2}, source_roots=roots) is None
