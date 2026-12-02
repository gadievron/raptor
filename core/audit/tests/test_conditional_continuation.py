"""Executed conditional result -> existing bounded review owner, no live model."""
from copy import deepcopy
from time import monotonic
from types import SimpleNamespace
import json

import pytest

from core.audit import orchestrator as orch
from core.audit.orchestrator import _aggregate_ihv_verdicts as normal_aggregate
from core.audit.conditional_review_context import ConditionalResultContext
from core.audit.continuation_context import context_spec
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.pipeline import ReviewMode
from core.audit.ready_review_context import collect_ready_review_frames
from core.audit.tests.test_conditional_claim_pipeline import declaration, live as live  # noqa: F401 -- fixture
from core.audit.tests.test_llm_review import FakeStructuredResponse
from core.llm.config import ModelConfig
from core.llm.providers import _dict_schema_to_pydantic


@pytest.fixture
def run(live, monkeypatch, request):  # noqa: F811 -- imported maintained fixture
    return create_run(live, monkeypatch, request)


def create_run(live, monkeypatch, request, *, trace=None):  # noqa: F811 -- shared fixture factory
    from core.sage import hooks
    from core.audit import context as context_module
    monkeypatch.setattr(context_module, "_get_tool_catalog", lambda: "")
    monkeypatch.setattr(hooks, "_get_client", lambda: None)
    live.config.prefilter = False
    live.config.max_refinements = 0
    live.config.clean_check = False
    live.config.sage_recall = False
    live.config.propagate_constraints = False
    live.config.sweep_validate_findings = False
    monkeypatch.setattr(orch, "_correlated_mech_detector_tool", lambda *a: None)
    monkeypatch.setattr(orch, "_gather_library_candidates", lambda *a: [])
    monkeypatch.setattr(orch, "_get_llm_client", lambda *a: None)
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **kw: outcome)
    if getattr(request, "param", None) == "pending-refinement":
        live.config.max_refinements = 2
        monkeypatch.setattr(orch, "_aggregate_ihv_verdicts", normal_aggregate)
        monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *a, **kw: [{"type": "semgrep"}])
        monkeypatch.setattr(orch, "_run_tool_chain", lambda *a, **kw: [])
        monkeypatch.setattr(orch, "_try_bound_ihv_synthesis", lambda *a, **kw: None)
    prompts, states = [], []
    if trace is not None:
        # Expose only actual scripted call observations before retention can
        # cancel initial review; this is no source/owner/ACK capability.
        trace.update(prompts=prompts, states=states)
    after = [lambda: None]
    class ScriptedNative:
        _attempt_admission_protocol = 1
        config = SimpleNamespace(config_for_model=lambda name: ModelConfig(provider="anthropic", model_name=name))
        def supports_prompt_caching_for(self):
            return True
        def generate_structured(self, prompt, schema, **kwargs):
            assert kwargs.pop("accounting_attempt_admission")() is True
            prompts.append(prompt)
            continuation = "Executed conditional source-model result" in prompt
            states.append(continuation)
            if continuation:
                from core.audit.conditional_member_policy import conclusion_signature
                for condition in conclusion_signature().conditions:
                    assert condition in prompt
                assert "### Source" in prompt or "parse_header" in prompt
                after[0]()
            payload = {"status": "suspicious", "body": ("Re-evaluated narrowing with the conditional result; object validity, library bindings and allocation success remain assumptions."
                       if continuation else "Initial concern remains unresolved."),
                       "hypothesis": "", "hypotheses": [], "cwe": "", "counter_hypothesis": "",
                       "counter_direction": "refutes_vuln", "verdict_rationale": "No mechanical security verdict."}
            payload["conditional_verification_requests"] = [] if continuation else [declaration()]
            if not continuation and getattr(request, "param", None) == "with-reference":
                payload["language_reference_requests"] = [{"topic": "conversion from uint32_t to uint16_t",
                    "source_anchor": {"file": "protocol/parser.c", "line": 38},
                    "needed_for": "Understand member narrowing", "priority": "high"}]
            if getattr(request, "param", None) == "pending-refinement":
                payload["cwe"] = "CWE-190"
                payload["hypothesis"] = ("Original allocation versus copy size concern" if len(prompts) == 1
                                         else "Replacement material remains an unresolved copy concern")
                if len(prompts) > 1:
                    payload["conditional_verification_requests"] = None
            parsed = _dict_schema_to_pydantic(schema).model_validate(payload).model_dump()
            return FakeStructuredResponse(result=parsed, cost=0)
    reviewer = make_review_fn(ScriptedNative(), task_type="audit", model_name="scripted-local",
                             mode=ReviewMode.SECURITY, out_dir=live.out, escalate_clean=False)
    item = {"kind": "function", "name": "parse_header", "line_start": 25, "line_end": 50, "sloc": 26}
    checklist = {"files": [{"path": "protocol/parser.c", "items": [item]}]}
    live.config.inventory = checklist
    result = orch.OrchestratorResult()
    from core.audit.shared_state import SharedState
    shared = SharedState(checklist=checklist)
    initial_review = (live.runtime.wrap_unit(orch.review_one_function)
                      if getattr(request, "param", None) == "pending-refinement" else orch.review_one_function)
    prior = initial_review({"file": "protocol/parser.c", **item, "pinned": True},
        shared, live.config, reviewer, result, knowledge_runtime=live.runtime)
    if not any(value is prior for value in result.outcomes):
        result.outcomes.append(prior)
    live.last = prior
    assert prompts
    if getattr(request, "param", None) != "pending-refinement":
        assert len(prompts) == 1
    return SimpleNamespace(c=live, result=result, prior=prior, reviewer=reviewer, checklist=checklist,
                           prompts=prompts, states=states, cache={}, after=after)


def prepare(run):
    c = run.c
    def assemble(gap):
        # The normal context builder and formatter retain implementation source.
        return orch._build_context(c.config, gap, run.checklist, {}, {})
    frames = collect_ready_review_frames(c.runtime, run.result, c.config, run.checklist, {}, {},
        ready_joern_gaps=(), call_edges=(), classifications=None, disagreements=(), cache=run.cache,
        assemble=assemble)
    frame = frames[("protocol/parser.c", "parse_header", 25)]
    reservation, = c.runtime.ready_continuations(admission=lambda: True)
    return frame, reservation


def continue_review(run, frame, reservation):
    c = run.c
    return orch._re_review_study_enriched(run.result, c.config, run.reviewer, run.checklist,
        {}, {}, None, set(), {("protocol/parser.c", "parse_header", 25)}, monotonic(), None,
        knowledge_runtime=c.runtime, knowledge_reservation=reservation, ready_review_frame=frame)


def test_real_checker_result_reaches_fitted_continuation_and_export_without_proof_transfer(run):
    from core.audit.conditional_member_policy import conclusion_signature
    from core.audit.findings_export import export_findings, write_graded_findings
    frame, reservation = prepare(run)
    payload = frame.context()["conditional_result_context"]
    assert type(payload) is ConditionalResultContext
    initial_claim = payload.delivery_metadata()["claim_reference"]
    assert deepcopy(payload) is payload
    continue_review(run, frame, reservation)
    assert run.states == [False, True]
    events = run.c.runtime.events()
    completed, = [event for event in events if event["event"] == "continuation_completed"]
    assert completed["delivered_request_ids"] == ["context:conditional_source_model:" + payload.version]
    assessment, = [event for event in events if event["event"] == "review_assessment"
                    and event["pass_id"] == reservation.packet.pass_id]
    assert "remain assumptions" in assessment["body"]
    final, = run.result.outcomes
    manifest = final.review_result["review_claims"]["source_inputs"]
    assert {item["file"] for item in manifest["sources"]} == {
        "protocol/parser.c", "protocol/message.c", "protocol/message.h"}
    assert manifest["complete"] is True
    assert payload.current(run.c.root), "prior grant withdrawal must not erase advisory history"
    assert run.c.config.prepared_claim_pipeline.conditional_review_contexts() == ()
    export = export_findings([final])
    write_graded_findings(export, run.c.out, prepared_claim_pipeline=run.c.config.prepared_claim_pipeline)
    shadow = json.loads((run.c.out / "claim-adjudication-shadow.json").read_text())
    assert not any(row["supported_obligations"] for row in shadow["claims"])
    assert final.status == "suspicious" and not final.claim_refutations
    assert export["findings"][0]["discovery"]["confirmed_by"] == []
    assert initial_claim["claim_id"] not in run.prompts[-1]
    assert all(condition in run.prompts[-1] for condition in conclusion_signature().conditions)


@pytest.mark.parametrize("change", ["callee", "header", "retained"])
def test_changed_dependency_or_retention_refuses_before_second_call(run, change):
    frame, reservation = prepare(run)
    payload = frame.context()["conditional_result_context"]
    if change == "retained":
        path = run.c.out / payload.delivery_metadata()["retained_result"]
    else:
        path = run.c.root / ("protocol/message.c" if change == "callee" else "protocol/message.h")
    path.write_bytes(path.read_bytes() + b"\n")
    continue_review(run, frame, reservation)
    assert len(run.prompts) == 1 and run.result.outcomes == [run.prior]
    assert not run.c.runtime.can_publish(reservation)


def test_budget_does_not_send_truncated_assumptions_or_replace_prior(run, monkeypatch):
    from core.audit import llm_review
    frame, reservation = prepare(run)
    monkeypatch.setattr(llm_review, "_prompt_budget", lambda *a, **k: 32)
    continue_review(run, frame, reservation)
    assert len(run.prompts) == 1
    assert run.result.outcomes == [run.prior]
    assert not any(event["event"] == "continuation_completed" for event in run.c.runtime.events())


def test_same_semantic_result_does_not_buy_another_pass_or_cross_runs(run):
    frame, reservation = prepare(run)
    payload = frame.context()["conditional_result_context"]
    continue_review(run, frame, reservation)
    context = frame.context()
    assert not run.c.runtime.offer_context_delta(context, kind="conditional_source_model", version=payload.version)
    assert not run.c.runtime.ready_continuations(admission=lambda: True)
    other = AuditKnowledgeRuntime(run.c.root, orch.StudyQueue(), deadline=float("inf"))
    try:
        assert not payload.bind_runtime(other)
        assert not other.offer_context_delta(context, kind="conditional_source_model", version=payload.version)
    finally:
        other.close("owned_control_complete")
    assert len(run.prompts) == 2


def test_plain_record_and_wrong_occurrence_cannot_restore_context(run):
    frame, reservation = prepare(run)
    ctx = frame.context()
    payload = ctx["conditional_result_context"]
    spec = context_spec(ctx, kind="conditional_source_model", version=payload.version)
    assert spec["claim_reference"] == payload.delivery_metadata()["claim_reference"]
    assert context_spec({**ctx, "conditional_result_context": payload.delivery_metadata()},
                        kind="conditional_source_model", version=payload.version) is None
    assert context_spec({**ctx, "function": "other"}, kind="conditional_source_model", version=payload.version) is None
    run.c.runtime.fail(reservation, "owned_negative_control")



def test_advisory_preparation_preserves_one_use_fact_publication(run):
    from core.audit.tests.test_conditional_claim_pipeline import publish, supported
    _, reservation = prepare(run)
    run.c.runtime.fail(reservation, "owned_no_continuation_control")
    assert len(supported(publish(run.c))) == 1
    assert not supported(publish(run.c))
    assert len(run.prompts) == 1


@pytest.mark.parametrize("change", ["callee", "header", "retained"])
def test_change_during_second_transport_withholds_publication(run, change):
    frame, reservation = prepare(run)
    payload = frame.context()["conditional_result_context"]
    def mutate():
        path = (run.c.out / payload.delivery_metadata()["retained_result"] if change == "retained" else
                run.c.root / ("protocol/message.c" if change == "callee" else "protocol/message.h"))
        path.write_bytes(path.read_bytes() + b"\n")
    run.after[0] = mutate
    continue_review(run, frame, reservation)
    assert len(run.prompts) == 2
    assert run.result.outcomes == [run.prior]
    assert not any(event["event"] == "continuation_completed" for event in run.c.runtime.events())
    assert not payload.current(run.c.root)


def test_unselected_cached_payload_is_not_rendered_or_restored(run):
    from core.audit.context import format_context_for_prompt
    frame, reservation = prepare(run)
    context = frame.context()
    run.c.runtime.fail(reservation, "owned_unselected_control")
    context.pop("continuation_context_inputs", None)
    text = format_context_for_prompt(context, budget_limit=64)
    assert "Executed conditional source-model result" not in text
    assert "malloc-one-byte-succeeds" not in text


@pytest.mark.parametrize("change", ["header", "retained"])
def test_later_coalesced_admission_rechecks_original_conditional_payload(run, monkeypatch, change):
    from dataclasses import replace
    from core.audit.refutation_source import capture_source_identity
    frame, reservation = prepare(run)
    payload = frame.context()["conditional_result_context"]
    material = SimpleNamespace(file="protocol/parser.c",
        source_identity=capture_source_identity(run.c.root, "protocol/parser.c"))
    answer = SimpleNamespace(material=material, request_id="owned-caller-callback-control")
    merged = replace(reservation, packet=replace(reservation.packet, caller_contexts=(answer,)))
    # This control isolates the existing admission callback seam, not a new
    # caller-context authority: its output is held admitted to test the final barrier.
    run.c.runtime._active[reservation.packet.pass_id] = merged
    run.c.runtime._active_units[payload.occurrence] = merged
    reached = []
    def admit(candidate):
        assert candidate is answer
        path = (run.c.out / payload.delivery_metadata()["retained_result"] if change == "retained" else
                run.c.root / "protocol/message.h")
        path.write_bytes(path.read_bytes() + b"\n")
        reached.append(True)
        return True, ""
    monkeypatch.setattr(run.c.runtime, "_admit_caller_context", admit)
    assert not run.c.runtime.can_publish(merged)
    assert reached == [True]
    rejected = [event for event in run.c.runtime.events() if event["event"] == "continuation_publication_refused"]
    assert rejected[-1]["reason"] == "conditional_context_changed_after_admission"
    run.c.runtime.fail(merged, "owned_mutation_control")
    assert len(run.prompts) == 1



@pytest.mark.parametrize("run", ["with-reference"], indirect=True)
def test_already_delivered_reference_does_not_buy_extra_continuation(run):
    frame, reservation = prepare(run)
    assert not reservation.packet.references
    already = [event for event in run.c.runtime.events() if event["event"] == "reference_already_delivered"]
    assert len(already) == 1 and "c.integer-conversion" in already[0]["entries"]
    continue_review(run, frame, reservation)
    assert run.states == [False, True]
    completed, = [event for event in run.c.runtime.events() if event["event"] == "continuation_completed"]
    assert len(completed["delivered_request_ids"]) == 1
    assert completed["delivered_request_ids"][0].startswith("context:conditional_source_model:")
    assert not run.c.runtime.ready_continuations(admission=lambda: True)


@pytest.mark.parametrize("cancel", [False, True])
def test_advisory_retention_fault_does_not_dispatch_or_leave_fact_grant(live, monkeypatch, request, cancel):
    from core.audit import conditional_member_copy
    from core.audit.tests.test_conditional_claim_pipeline import publish, supported
    reached, trace = [], {}
    stopped = KeyboardInterrupt("owned cancellation")
    def fail(path, *a, **kw):
        assert path.parent.name == "conditional-review-results"
        reached.append(True)
        if cancel:
            raise stopped
        raise OSError("owned retention failure")
    # Install BEFORE actual initial review/ACK prepares its first advisory
    # retention. A cached, already-retained context is not a write fault seam.
    monkeypatch.setattr(conditional_member_copy, "write_bytes_atomically", fail)
    if cancel:
        with pytest.raises(KeyboardInterrupt) as caught:
            create_run(live, monkeypatch, request, trace=trace)
        assert caught.value is stopped
    else:
        run = create_run(live, monkeypatch, request, trace=trace)
        with pytest.raises(KeyError):
            prepare(run)  # no conditional frame was offered
    assert reached == [True]
    assert not supported(publish(live))
    assert len(trace["prompts"]) == 1
    assert trace["states"] == [False]
    assert not any(event.get("event") == "context_delta_offered" for event in live.runtime.events())



def test_advisory_readback_fault_withholds_context_and_pending_fact(live, monkeypatch, request):
    import io
    from core.audit import conditional_member_copy
    from core.audit.tests.test_conditional_claim_pipeline import publish, supported
    original = conditional_member_copy.open_regular_beneath
    reached, trace = [], {}
    def readback(root, relative, mode):
        if str(relative).startswith("conditional-review-results/"):
            reached.append(True)
            return io.BytesIO(b"owned changed retained content")
        return original(root, relative, mode)
    # Corrupt the FIRST original retention readback before its advisory context
    # or independent fact has committed; do not retroactively erase a fact.
    monkeypatch.setattr(conditional_member_copy, "open_regular_beneath", readback)
    run = create_run(live, monkeypatch, request, trace=trace)
    with pytest.raises(KeyError):
        prepare(run)
    assert reached == [True]
    assert not supported(publish(live))
    assert len(trace["prompts"]) == 1
    assert trace["states"] == [False]
    assert not any(event.get("event") == "context_delta_offered" for event in live.runtime.events())



def test_copied_enriched_context_cannot_dispatch_without_its_reservation(run):
    from core.audit.knowledge_calls import KnowledgeCallRefused
    frame, reservation = prepare(run)
    context = frame.context()
    assert run.c.runtime.enrich_context(context, reservation)
    run.c.runtime.fail(reservation, "owned_direct_context_control")
    with pytest.raises(KnowledgeCallRefused, match="conditional_context_not_selected"):
        run.c.runtime.wrap_review(run.reviewer)(dict(context), run.c.config)
    other = AuditKnowledgeRuntime(run.c.root, orch.StudyQueue(), deadline=float("inf"))
    try:
        with pytest.raises(KnowledgeCallRefused, match="conditional_context_not_selected"):
            other.wrap_review(run.reviewer)(dict(context), run.c.config)
    finally:
        other.close("owned_direct_context_control")
    assert len(run.prompts) == 1



def test_shared_budget_overwrite_cannot_admit_oversize_conditional_prompt(run, monkeypatch):
    from core.audit import llm_review
    from core.audit.knowledge_calls import KnowledgeCallRefused
    frame, reservation = prepare(run)
    shared = frame.context()
    assert run.c.runtime.enrich_context(shared, reservation)
    original = llm_review.format_context_for_prompt
    reached = []
    def overwrite(rendering, *args, **kwargs):
        prompt = original(rendering, *args, **kwargs)
        assert rendering["prompt_budget_event"]["overshoot_tokens"] > 0
        # Simulate another formatter clearing the borrowed compatibility field
        # after this invocation has produced its actual prompt and receipt.
        shared.pop("prompt_budget_event", None)
        reached.append(True)
        return prompt
    monkeypatch.setattr(llm_review, "format_context_for_prompt", overwrite)
    monkeypatch.setattr(llm_review, "_prompt_budget", lambda *a, **k: 32)
    with pytest.raises(KnowledgeCallRefused, match="conditional_context_not_fitted"):
        run.c.runtime.wrap_review(run.reviewer)(shared, run.c.config)
    run.c.runtime.fail(reservation, "owned_budget_race_control")
    assert reached == [True] and len(run.prompts) == 1
