"""Actual review packets share ownership across study, references and late context."""

from contextlib import contextmanager
from time import monotonic
from types import SimpleNamespace

import pytest

from core.audit import llm_review, orchestrator as orch
from core.audit.continuation_context import context_version
from core.audit.knowledge_calls import KnowledgeCallRefused, observed_client
from core.audit.knowledge_runtime import AuditKnowledgeRuntime
from core.audit.llm_review import make_review_fn
from core.audit.tests.test_knowledge_runtime import _consume_source_case
from core.llm.providers import StructuredResponse
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


class ScriptedClient:
    _attempt_admission_protocol = 1
    _call_cost_history = None

    def __init__(self, initial_status="suspicious"):
        self.initial_status = initial_status
        self.initial_outcome = None
        self.calls = []
        self.request_ids = []
        self.after_review = lambda prompt: None
        self.forged_id = "model-cannot-claim-delivery"

    def is_budget_exhausted(self):
        return False

    def generate_structured(self, prompt, schema, **kwargs):
        admit = kwargs.pop("accounting_attempt_admission", None)
        if admit is not None:
            assert admit() is True
        task = kwargs["task_type"]
        self.calls.append((task, prompt))
        if task == "study":
            assert schema["required"] == ["subject_answers"]
            assert "typedef struct" in prompt and "return item.length" in prompt
            return {
                "subject_answers": [
                    {
                        "request_id": self.request_ids[0],
                        "status": "partial",
                        "explanation": "The target type carries length; ownership is not established.",
                        "reason": "Other users are not supplied",
                        "material_ids": ["material-0"],
                    }
                ]
            }
        assert task == "audit"
        self.after_review(prompt)
        initial = sum(kind == "audit" for kind, _ in self.calls) == 1
        return StructuredResponse(
            result={
                "status": self.initial_status if initial else "suspicious",
                "body": "Scripted provisional assessment",
                "reading_list": [
                    {
                        "subject": "foo_t",
                        "resolution": "identifier",
                        "context": "role of the target type",
                    }
                ]
                if initial
                else [],
                "language_reference_requests": [
                    {
                        "topic": "integer arithmetic definedness",
                        "entry_id": "c.integer-definedness",
                    }
                ]
                if initial
                else [],
                "external_context_delivery": [
                    {"context_id": self.forged_id, "delivered": True}
                ],
            },
            raw="",
            cost=0,
            model="scripted",
        )


@contextmanager
def mixed_case(tmp_path, monkeypatch, *, initial_status="suspicious"):
    (tmp_path / "types.h").write_text("typedef struct { unsigned length; } foo_t;\n")
    source = '#include "types.h"\nunsigned f(foo_t item) { return item.length; }\n'
    (tmp_path / "owned.c").write_text(source)
    out = tmp_path / "out"
    out.mkdir()
    config = orch.OrchestratorConfig(
        target_path=tmp_path, out_dir=out, enable_session_context=False
    )
    queue = orch.StudyQueue()
    runtime = AuditKnowledgeRuntime(tmp_path, queue, deadline=float("inf"), window=0)
    client = ScriptedClient(initial_status)
    config.llm_budget_client = client
    monkeypatch.setattr(llm_review, "_prompt_budget", lambda *args: 0)
    review = runtime.wrap_review(make_review_fn(client, escalate_clean=False))
    ctx = {
        "file": "owned.c",
        "function": "f",
        "line_start": 2,
        "line_end": 2,
        "source": source.splitlines()[1],
        "language": "c",
    }
    try:
        client.initial_outcome = review(dict(ctx), config)
        requests = queue.dequeue_batch(timeout=0)
        assert len(requests) == 1
        client.request_ids.extend(request.request_id for request in requests)
        _consume_source_case(
            (orch, config, queue, runtime, review, requests, client.calls, client)
        )
        assert [kind for kind, _ in client.calls] == ["audit", "study"]
        yield runtime, client, review, config, ctx
    finally:
        runtime.close("owned_integration_finished")


def offer(runtime, ctx, evidence):
    ctx = {**ctx, "mechanical_evidence": evidence}
    version = context_version(evidence)
    assert runtime.offer_context_delta(ctx, kind="late_joern", version=version)
    return ctx, "context:late_joern:" + version


def reserve(runtime, ctx, context_id):
    return runtime.reserve_context_continuation(
        ctx,
        admission=lambda: True,
        required_context_id=context_id,
    )


def assert_prompt_receipt(runtime, packet, outcome, evidence, prompt):
    assert evidence in prompt
    rows = outcome.review_result["external_context_delivery"]
    assert len(rows) == 1 and rows[0]["delivered"] is True
    assert rows[0]["context_id"] in packet.packet.external_context_ids
    assert runtime.context_was_delivered(packet)
    assert rows[0]["reason"] == "complete_prompt_section"


def test_mixed_information_coalesces_and_inflight_arrival_waits(tmp_path, monkeypatch):
    with mixed_case(tmp_path, monkeypatch) as (runtime, client, review, config, base):
        first_ctx, first_id = offer(runtime, base, "Owned late evidence version one")
        first = reserve(runtime, first_ctx, first_id)
        assert first is not None
        assert first.packet.references and first.packet.explanations
        assert first.packet.external_context_ids == (first_id,)
        assert runtime.enrich_context(first_ctx, first)
        late = []

        def arrival(prompt):
            assert "The target type carries length" in prompt
            assert "ownership is not established" in prompt
            assert "c.integer-definedness v1:" in prompt
            next_ctx, next_id = offer(runtime, base, "Owned late evidence version two")
            late.append((next_ctx, next_id))
            assert reserve(runtime, next_ctx, next_id) is None
            assert runtime.ready_continuations(admission=lambda: True) == ()

        client.after_review = arrival
        first_outcome = review(first_ctx, config)
        first_prompt = client.calls[-1][1]
        assert_prompt_receipt(
            runtime,
            first,
            first_outcome,
            first_ctx["mechanical_evidence"],
            first_prompt,
        )
        assert "Owned late evidence version two" not in first_prompt
        assert runtime.complete(first, first_ctx)
        completed = [
            e for e in runtime.events() if e["event"] == "continuation_completed"
        ][-1]
        expected = {
            a.request_id for a in (*first.packet.references, *first.packet.explanations)
        } | {first_id}
        assert set(completed["delivered_request_ids"]) == expected
        assert late[0][1] not in completed["delivered_request_ids"]

        client.after_review = lambda prompt: None
        second_ctx, second_id = late[0]
        second = reserve(runtime, second_ctx, second_id)
        assert second is not None and second.packet.external_context_ids == (second_id,)
        assert runtime.enrich_context(second_ctx, second)
        second_outcome = review(second_ctx, config)
        assert_prompt_receipt(
            runtime,
            second,
            second_outcome,
            second_ctx["mechanical_evidence"],
            client.calls[-1][1],
        )
        assert runtime.complete(second, second_ctx)
        assert not runtime.offer_context_delta(
            second_ctx,
            kind="late_joern",
            version=context_version(second_ctx["mechanical_evidence"]),
        )
        third_ctx, third_id = offer(runtime, base, "Owned late evidence version three")
        assert reserve(runtime, third_ctx, third_id) is None
        assert runtime.ready_continuations(admission=lambda: True) == ()
        assert [kind for kind, _ in client.calls] == [
            "audit",
            "study",
            "audit",
            "audit",
        ]
        assert (
            len([e for e in runtime.events() if e["event"] == "continuation_reserved"])
            == 2
        )


def test_mixed_unit_six_call_cap_counts_actual_auxiliary_dispatches(
    tmp_path, monkeypatch
):
    with mixed_case(tmp_path, monkeypatch) as (runtime, client, review, config, base):
        ctx, context_id = offer(runtime, base, "Owned mixed call-cap evidence")
        packet = reserve(runtime, ctx, context_id)
        assert (
            packet is not None
            and packet.packet.explanations
            and packet.packet.references
        )
        assert runtime.enrich_context(ctx, packet)
        auxiliary = []

        class Auxiliary:
            def generate(self, prompt):
                auxiliary.append(prompt)
                return "owned auxiliary response"

        def consume_allowance(prompt):
            observed = observed_client(Auxiliary(), purpose="owned-auxiliary")
            for index in range(3):
                assert observed.generate(str(index)) == "owned auxiliary response"
            with pytest.raises(KnowledgeCallRefused):
                observed.generate("over-cap")

        client.after_review = consume_allowance
        outcome = review(ctx, config)
        assert_prompt_receipt(
            runtime, packet, outcome, ctx["mechanical_evidence"], client.calls[-1][1]
        )
        assert auxiliary == ["0", "1", "2"]
        assert runtime.complete(packet, ctx)
        next_ctx, next_id = offer(
            runtime, base, "Owned changed evidence after exhausted calls"
        )
        assert reserve(runtime, next_ctx, next_id) is None
        calls = [e for e in runtime.events() if e["event"] == "client_call_attempt"]
        assert (
            len(calls) == 5
        )  # Two reviewer calls plus three auxiliary calls; study is charged separately.
        assert [kind for kind, _ in client.calls] == ["audit", "study", "audit"]


@pytest.mark.parametrize("terminal", ["source-changed", "closed"])
def test_mixed_delivery_cannot_reopen_stale_or_closed_unit(
    tmp_path, monkeypatch, terminal
):
    with mixed_case(tmp_path, monkeypatch) as (runtime, client, review, config, base):
        ctx, context_id = offer(runtime, base, "Owned mixed terminal evidence")
        packet = reserve(runtime, ctx, context_id)
        assert packet is not None and runtime.enrich_context(ctx, packet)
        if terminal == "source-changed":
            client.after_review = lambda prompt: (tmp_path / "owned.c").write_text(
                "int changed(void) { return 0; }\n"
            )
        outcome = review(ctx, config)
        if terminal == "source-changed":
            assert not runtime.can_publish(packet)
            assert runtime.fail(packet, "source_changed", ctx)
        else:
            assert_prompt_receipt(
                runtime,
                packet,
                outcome,
                ctx["mechanical_evidence"],
                client.calls[-1][1],
            )
            assert runtime.complete(packet, ctx)
            runtime.close("owned_terminal")
            assert not runtime.offer_context_delta(
                ctx,
                kind="late_joern",
                version=context_version(ctx["mechanical_evidence"]),
            )
        assert reserve(runtime, ctx, context_id) is None
        assert runtime.ready_continuations(admission=lambda: True) == ()
        assert [kind for kind, _ in client.calls] == ["audit", "study", "audit"]
        assert any(e["event"] == "review_attempt" for e in runtime.events())


def test_mixed_postfit_omission_cannot_use_model_or_shared_context_receipts(
    tmp_path, monkeypatch
):
    with mixed_case(tmp_path, monkeypatch) as (runtime, client, review, config, base):
        ctx, context_id = offer(
            runtime, base, "Owned omitted evidence " * 10000 + "OWNED_UNDELIVERED_TAIL"
        )
        packet = reserve(runtime, ctx, context_id)
        assert (
            packet is not None
            and packet.packet.explanations
            and packet.packet.references
        )
        assert runtime.enrich_context(ctx, packet)
        client.forged_id = context_id
        ctx["external_context_delivery"] = [
            {"context_id": context_id, "delivered": True}
        ]
        monkeypatch.setattr(llm_review, "_prompt_budget", lambda *args: 100)
        outcome = review(ctx, config)
        assert "Owned omitted evidence" in client.calls[-1][1]
        assert "OWNED_UNDELIVERED_TAIL" not in client.calls[-1][1]
        assert ctx["mechanical_evidence"] not in client.calls[-1][1]
        assert not any(
            row["delivered"]
            for row in outcome.review_result["external_context_delivery"]
        )
        assert not runtime.context_was_delivered(packet)
        assert runtime.fail(packet, "context_not_delivered", ctx)
        prompt_event = [
            e for e in runtime.events() if e["event"] == "review_prompt_context"
        ][-1]
        external = [
            r
            for r in prompt_event["records"]
            if r["field"] == "external_context_delivery"
        ]
        assert external and all(not row["delivered"] for row in external)


@pytest.mark.parametrize("mode", ["admitted", "source-changed", "partial-fit"])
def test_mixed_late_orchestrator_publishes_only_delivered_current_packet(
    tmp_path, monkeypatch, mode
):
    with mixed_case(tmp_path, monkeypatch, initial_status="clean") as (
        runtime,
        client,
        _,
        config,
        base,
    ):
        prior = client.initial_outcome
        assert prior.status == "clean" and not prior.evidence_tool
        prior.line = 2
        config.sweep_validate_findings = False
        evidence = "Owned publisher evidence"
        if mode == "partial-fit":
            evidence = (evidence + " ") * 10000 + "OWNED_PUBLISHER_TAIL"
            monkeypatch.setattr(llm_review, "_prompt_budget", lambda *args: 100)
        ctx = {**base, "mechanical_evidence": evidence}
        context_id = "context:late_joern:" + context_version(evidence)
        client.forged_id = context_id
        ctx["external_context_delivery"] = [
            {"context_id": context_id, "delivered": True}
        ]

        def during_review(prompt):
            if mode != "partial-fit":
                assert "The target type carries length" in prompt
                assert "ownership is not established" in prompt
                assert "c.integer-definedness v1:" in prompt
                assert evidence in prompt
            if mode == "source-changed":
                (tmp_path / "owned.c").write_text("int changed(void) { return 0; }\n")

        client.after_review = during_review
        monkeypatch.setattr(orch, "_build_context", lambda *a, **kw: dict(ctx))
        committed = []
        monkeypatch.setattr(
            orch, "_record_acknowledged_outcome", lambda cfg, outcome, gap: committed.append(outcome)
        )
        result = orch.OrchestratorResult(outcomes=[prior], clean=1, reviewed=1)
        record = SimpleNamespace(all_joern_flows=lambda: ["owned saved context"])
        gap = {"file": "owned.c", "name": "f", "line_start": 2, "line_end": 2}
        returned = orch._re_review_joern_enriched(
            result,
            config,
            make_review_fn(client, escalate_clean=False),
            checklist={"files": [{"path": "owned.c"}]},
            context_map=None,
            fuzz_coverage=None,
            evidence_index={"owned.c:f": record},
            sarif_cache=None,
            entry_points=set(),
            gaps_before_joern=[gap],
            start_time=monotonic(),
            on_progress=None,
            max_workers=1,
            knowledge_runtime=runtime,
        )
        assert returned is result
        assert [kind for kind, _ in client.calls] == ["audit", "study", "audit"]
        reservations = [
            e for e in runtime.events() if e["event"] == "continuation_reserved"
        ]
        assert len(reservations) == 1
        request_ids = {request.request_id for request in runtime.requests()}
        assert len(request_ids) == 2
        assert set(reservations[0]["delta_ids"]) == request_ids | {context_id}
        completed = [
            e for e in runtime.events() if e["event"] == "continuation_completed"
        ]
        failed = [e for e in runtime.events() if e["event"] == "continuation_failed"]
        if mode == "admitted":
            assert (
                result.outcomes[0] is not prior
                and result.outcomes[0].status == "suspicious"
            )
            assert committed == result.outcomes
            assert result.clean == 0 and result.suspicious == 1
            assert len(completed) == 1 and not failed
            assert set(completed[0]["delivered_request_ids"]) == request_ids | {
                context_id
            }
            assert completed[0]["published_status"] == "suspicious"
        else:
            assert result.outcomes == [prior] and result.outcomes[0] is prior
            assert result.clean == 1 and result.suspicious == 0 and not committed
            assert len(failed) == 1 and not completed
            if mode == "partial-fit":
                assert "Owned publisher evidence" in client.calls[-1][1]
                assert "OWNED_PUBLISHER_TAIL" not in client.calls[-1][1]
                prompt_event = [
                    e for e in runtime.events() if e["event"] == "review_prompt_context"
                ][-1]
                external = [
                    r
                    for r in prompt_event["records"]
                    if r["field"] == "external_context_delivery"
                ]
                assert external and all(not row["delivered"] for row in external)
        calls = [
            e
            for e in runtime.events()
            if e["event"] in ("client_call_attempt", "study_attempt")
        ]
        assert len(calls) == 3


def test_failed_mixed_pass_keeps_late_delta_and_consumes_its_round(
    tmp_path, monkeypatch
):
    with mixed_case(tmp_path, monkeypatch, initial_status="clean") as (
        runtime,
        client,
        _,
        config,
        base,
    ):
        prior = client.initial_outcome
        assert prior.status == "clean" and not prior.evidence_tool
        prior.line = 2
        config.sweep_validate_findings = False
        result = orch.OrchestratorResult(outcomes=[prior], clean=1, reviewed=1)
        committed = []
        monkeypatch.setattr(
            orch, "_record_acknowledged_outcome", lambda cfg, outcome, gap: committed.append(outcome)
        )
        record = SimpleNamespace(all_joern_flows=lambda: ["owned saved context"])
        gap = {"file": "owned.c", "name": "f", "line_start": 2, "line_end": 2}

        def dispatch(ctx):
            monkeypatch.setattr(orch, "_build_context", lambda *a, **kw: dict(ctx))
            return orch._re_review_joern_enriched(
                result,
                config,
                make_review_fn(client, escalate_clean=False),
                checklist={"files": [{"path": "owned.c"}]},
                context_map=None,
                fuzz_coverage=None,
                evidence_index={"owned.c:f": record},
                sarif_cache=None,
                entry_points=set(),
                gaps_before_joern=[gap],
                start_time=monotonic(),
                on_progress=None,
                max_workers=1,
                knowledge_runtime=runtime,
            )

        first = {**base, "mechanical_evidence": "Owned failed-pass version one"}
        first_id = "context:late_joern:" + context_version(first["mechanical_evidence"])
        late = []
        failure = RuntimeError("owned mixed transport failed after dispatch")

        def fail_with_late_arrival(prompt):
            assert first["mechanical_evidence"] in prompt
            assert "The target type carries length" in prompt
            assert "c.integer-definedness v1:" in prompt
            next_ctx, next_id = offer(runtime, base, "Owned failed-pass version two")
            late.append((next_ctx, next_id))
            assert reserve(runtime, next_ctx, next_id) is None
            assert runtime.ready_continuations(admission=lambda: True) == ()
            raise failure

        client.after_review = fail_with_late_arrival
        assert dispatch(first) is result
        assert result.outcomes == [prior] and result.outcomes[0] is prior
        assert result.clean == 1 and result.suspicious == 0 and not committed
        failed = [e for e in runtime.events() if e["event"] == "continuation_failed"]
        assert len(failed) == 1 and failed[0]["published_status"] == ""
        assert not any(e["event"] == "continuation_completed" for e in runtime.events())
        failed_pass = failed[0]["pass_id"]
        assert any(
            e["event"] == "review_failed" and e["pass_id"] == failed_pass
            for e in runtime.events()
        )
        # The original version cannot consume the independently pending V2.
        assert reserve(runtime, first, first_id) is None
        before_retry = len(client.calls)
        assert dispatch(first) is result
        assert len(client.calls) == before_retry
        assert (
            len([e for e in runtime.events() if e["event"] == "continuation_reserved"])
            == 1
        )

        client.after_review = lambda prompt: None
        original_transport = client.generate_structured

        def clean_transport(prompt, schema, **kwargs):
            response = original_transport(prompt, schema, **kwargs)
            assert kwargs["task_type"] == "audit"
            response.result["status"] = "clean"
            return response

        monkeypatch.setattr(client, "generate_structured", clean_transport)
        second, second_id = late[0]
        assert dispatch(second) is result
        assert second["mechanical_evidence"] in client.calls[-1][1]
        assert result.outcomes == [prior] and result.outcomes[0] is prior
        assert result.clean == 1 and result.suspicious == 0 and not committed
        reservations = [
            e for e in runtime.events() if e["event"] == "continuation_reserved"
        ]
        completed = [
            e for e in runtime.events() if e["event"] == "continuation_completed"
        ]
        assert len(reservations) == 2 and len(completed) == 1
        assert set(reservations[1]["delta_ids"]) == {second_id}
        assert completed[0]["pass_id"] != failed_pass
        assert completed[0]["published_status"] == "clean"
        assert second_id in completed[0]["delivered_request_ids"]
        assert first_id not in completed[0]["delivered_request_ids"]

        third = {**base, "mechanical_evidence": "Owned failed-pass version three"}
        before_third = len(client.calls)
        assert dispatch(third) is result
        assert len(client.calls) == before_third
        assert (
            len([e for e in runtime.events() if e["event"] == "continuation_reserved"])
            == 2
        )
        assert [kind for kind, _ in client.calls] == [
            "audit",
            "study",
            "audit",
            "audit",
        ]
        assert (
            len([e for e in runtime.events() if e["event"] == "client_call_attempt"])
            == 3
        )
        assert len([e for e in runtime.events() if e["event"] == "study_attempt"]) == 1


def test_failed_study_stays_unavailable_when_other_information_is_published(
    tmp_path, monkeypatch
):
    from core.json import load_json

    original_transport = ScriptedClient.generate_structured
    failure = RuntimeError("owned unavailable source-study transport")

    def failed_study(self, prompt, schema, **kwargs):
        if kwargs["task_type"] == "study":
            admit = kwargs.pop("accounting_attempt_admission", None)
            if admit is not None:
                assert admit() is True
            self.calls.append(("study", prompt))
            assert self.request_ids[0] in prompt
            assert "typedef struct" in prompt
            raise failure
        return original_transport(self, prompt, schema, **kwargs)

    monkeypatch.setattr(ScriptedClient, "generate_structured", failed_study)
    with mixed_case(tmp_path, monkeypatch, initial_status="clean") as (
        runtime,
        client,
        _,
        config,
        base,
    ):
        prior = client.initial_outcome
        prior.line = 2
        assert prior.status == "clean" and not prior.evidence_tool
        config.sweep_validate_findings = False
        requests = runtime.requests()
        study = next(request for request in requests if request.kind == "target_study")
        reference = next(
            request for request in requests if request.kind == "language_reference"
        )
        answers = [
            e["answer"] for e in runtime.events() if e["event"] == "source_answer"
        ]
        assert len(answers) == 1 and answers[0]["request_id"] == study.request_id
        assert answers[0]["status"] == "unavailable"
        assert answers[0]["reason"] == "source_study_failed"
        assert not answers[0]["materials"] and not answers[0]["explanation"]
        evidence = "Owned useful context despite unavailable study"
        ctx = {**base, "mechanical_evidence": evidence}
        context_id = "context:late_joern:" + context_version(evidence)

        def actual_prompt(prompt):
            assert evidence in prompt and "c.integer-definedness v1:" in prompt
            assert "The target type carries length" not in prompt
            assert "Source-study explanation (untrusted context)" not in prompt

        client.after_review = actual_prompt
        monkeypatch.setattr(orch, "_build_context", lambda *a, **kw: dict(ctx))
        committed = []
        monkeypatch.setattr(
            orch, "_record_acknowledged_outcome", lambda cfg, outcome, gap: committed.append(outcome)
        )
        result = orch.OrchestratorResult(outcomes=[prior], clean=1, reviewed=1)
        record = SimpleNamespace(all_joern_flows=lambda: ["owned saved context"])
        gap = {"file": "owned.c", "name": "f", "line_start": 2, "line_end": 2}
        assert (
            orch._re_review_joern_enriched(
                result,
                config,
                make_review_fn(client, escalate_clean=False),
                checklist={"files": [{"path": "owned.c"}]},
                context_map=None,
                fuzz_coverage=None,
                evidence_index={"owned.c:f": record},
                sarif_cache=None,
                entry_points=set(),
                gaps_before_joern=[gap],
                start_time=monotonic(),
                on_progress=None,
                max_workers=1,
                knowledge_runtime=runtime,
            )
            is result
        )
        assert committed == result.outcomes and len(committed) == 1
        outcome = result.outcomes[0]
        assert outcome is not prior and outcome.status == "suspicious"
        assert not outcome.evidence_tool and not outcome.review_result.get(
            "immediate_verified"
        )
        receipts = outcome.review_result["source_study_delivery"]
        assert len(receipts) == 1 and receipts[0]["request_id"] == study.request_id
        assert (
            receipts[0]["delivered"] is False
            and receipts[0]["reason"] == "answer_unavailable"
        )
        assert not receipts[0]["answer_statuses"] and not receipts[0]["binding_ids"]
        completed = [
            e for e in runtime.events() if e["event"] == "continuation_completed"
        ]
        assert len(completed) == 1
        assert set(completed[0]["delivered_request_ids"]) == {
            reference.request_id,
            context_id,
        }
        assert study.request_id not in completed[0]["delivered_request_ids"]
        reservation = next(
            e for e in runtime.events() if e["event"] == "continuation_reserved"
        )
        assert set(reservation["delta_ids"]) == {reference.request_id, context_id}
        assert [kind for kind, _ in client.calls] == ["audit", "study", "audit"]
        assert len([e for e in runtime.events() if e["event"] == "study_attempt"]) == 1
        assert (
            len([e for e in runtime.events() if e["event"] == "client_call_attempt"])
            == 2
        )
        runtime.write_artifacts(config.out_dir)
        recorded = load_json(config.out_dir / "knowledge-results.json")
        failed_request = next(
            row for row in recorded["requests"] if row["request_id"] == study.request_id
        )
        assert failed_request["processing"] == {
            "state": "unavailable",
            "answer_status": "unavailable",
            "reason": "source_study_failed",
        }
        assert recorded["role"] == "context_provenance_not_verification_evidence"
        assert recorded["units"][0]["all_model_calls"] == 3


# Genuine SDK/factory/study/G lifecycle measured15.1-15.9s under n4.
# Retain in the explicit slow tier; the default10s guard stays unchanged.
@pytest.mark.slow
@pytest.mark.fresh_process  # Its study thread leaves key records that nothing can retire.
@pytest.mark.parametrize("block_admitted_study", [False, True])
def test_actual_runtime_stays_open_through_deepen_and_closes_afterward(
    tmp_path, monkeypatch, sdk_clients, block_admitted_study
):
    _exercise_original_runtime_lifecycle(tmp_path,monkeypatch,sdk_clients,block_admitted_study,include_reference=False)


@pytest.mark.slow
@pytest.mark.fresh_process  # Its study thread leaves key records that nothing can retire.
@pytest.mark.parametrize("block_admitted_study", [False, True])
def test_actual_runtime_mixed_reference_refuses_before_successor_and_retains_prior(
    tmp_path, monkeypatch, sdk_clients, block_admitted_study
):
    _exercise_original_runtime_lifecycle(tmp_path,monkeypatch,sdk_clients,block_admitted_study,include_reference=True)


def _exercise_original_runtime_lifecycle(
    tmp_path, monkeypatch, sdk_clients, block_admitted_study, *, include_reference
):
    import json
    import re
    import sys

    from core.audit import capabilities, pipeline, knowledge_resume_normal as normal
    from core.audit import original_source_continuation as scalar
    from core.audit.continuation_context import context_spec
    from core.audit.resume import save_run_config
    from core.audit.run_lock import acquire_run_lock
    from core.llm import transcript
    from core.run.metadata import tracked_run, load_run_metadata
    from core.testing.audit_shutdown import isolated_audit_shutdown
    from core.testing.wallclock import wall_deadline

    target = tmp_path / "target"
    target.mkdir()
    (target / "types.h").write_text("typedef struct { unsigned length; } foo_t;\n")
    source = '#include "types.h"\nunsigned f(foo_t item) { return item.length; }\n'
    (target / "owned.c").write_text(source)
    out = tmp_path / "out"
    out.mkdir()
    (out / "checklist.json").write_text(
        json.dumps(
            {
                "files": [
                    {
                        "path": "owned.c",
                        "items": [{"name": "f", "line_start": 2, "line_end": 2}],
                    }
                ]
            }
        )
    )
    monkeypatch.setattr(orch, "_run_mechanical_detectors", lambda *a, **k: ({}, set()))
    monkeypatch.setattr(orch, "_proactive_validate", lambda outcome, *a, **k: outcome)
    monkeypatch.setattr(
        capabilities,
        "probe_capabilities",
        lambda *a, **k: capabilities.AuditCapabilities(),
    )
    instances = []
    timeline = []
    actual_initialize = normal.initialize_original_normal_runtime
    close_code = [None]

    def initialize(config, *, deadline_monotonic):
        runtime = actual_initialize(config, deadline_monotonic=deadline_monotonic)
        assert runtime is normal.original_normal_runtime(config)
        assert runtime is not None and runtime._closed is False
        # On a loaded machine the study could miss the 10 s batching window.
        # The reference would then be sent alone, and the call order differs.
        runtime._policy["window"] = 90.0
        if not any(item is runtime for item in instances):
            instances.append(runtime)
        assert len(instances) == 1
        close_code[0] = runtime.close.__func__.__code__
        return runtime

    # Observe the genuine registered object from the unchanged original factory;
    # no replacement Runtime type, close method, unit issuer or owner is supplied.
    monkeypatch.setattr(normal, "initialize_original_normal_runtime", initialize)
    prior_profile = sys.getprofile()
    scalar_attempts=[]
    scalar_code=scalar.prepare_original_scalar.__code__

    def profile(frame, event, arg):
        if event=='call' and frame.f_code is scalar_code:
            local=frame.f_locals
            runtime=local['runtime'];prior=local['prior'];reservation=local['reservation']
            key=runtime._key(reservation.origin)
            scalar_attempts.append({'prior':prior,'prior_material':(prior.body,prior.hypothesis),
                'key':key,'owner':runtime._assessment_owners.current.get(key),
                'reference_ids':tuple(r.request_id for r in reservation.packet.references)})
        if (event == "call" and frame.f_code is close_code[0]
                and len(instances) == 1 and frame.f_locals.get("self") is instances[0]):
            timeline.append(("close", frame.f_locals.get("reason", "audit_finished")))
            if include_reference:
                assert len(scalar_attempts)==1
                row=scalar_attempts[0]
                row['owner_unchanged_before_close']=(instances[0]._assessment_owners.current.get(row['key']) is row['owner'])
        if prior_profile is not None:
            prior_profile(frame, event, arg)

    seen = []

    def deepen(result, *args, **kwargs):
        assert len(instances) == 1
        runtime = instances[0]
        assert normal.original_normal_runtime(config) is runtime
        assert runtime._closed is False
        ctx = {
            "file": "owned.c",
            "function": "f",
            "line_start": 2,
            "line_end": 2,
            "source": source.splitlines()[1],
            "language": "c",
            "mechanical_evidence": "Owned context at deepen entry",
        }
        version = context_version(ctx["mechanical_evidence"])
        assert context_spec(ctx, kind="late_joern", version=version) is not None
        admitted = runtime.offer_context_delta(ctx, kind="late_joern", version=version)
        timeline.append(("deepen", admitted))
        seen.append(admitted)
        return result

    monkeypatch.setattr(orch, "_deepen_suspicious", deepen)

    # Real SDK/factory/lifecycle ownership. Only HTTPX MockTransport is scripted;
    # the normal runtime, source producer, unit lease and study path stay real.
    # This newly native control chooses a bounded envelope at construction;
    # defaults of the shared SDK fixture and the production governors are intact.
    # Enriched re-review needs more than the observed initial 27k reservation.
    # Select this fixed envelope before construction; keep .12 USD and 8 calls.
    token_cap = 40000
    bundle = sdk_clients(run_dir=None, prepared=False, token_cap=token_cap, max_calls=8)
    client = bundle.client
    from threading import Event
    study_entered, release_study = Event(), Event()
    drain_polls, budget_poll_trace = [], []
    original_poll = orch._check_budget
    def observed_poll(config,start_time,result,kwargs):
        before = result.terminated_by
        pending_unknown = len(client.pending_usage_reservations)
        with client._stats_lock:
            active = len(client._prepared_resource_reservations)
        exhausted = original_poll(config,start_time,result,**kwargs)
        if len(budget_poll_trace) < 128:
            budget_poll_trace.append({"already_admitted":kwargs.get("already_admitted_drain") is True,
                "before":before,"after":result.terminated_by,"exhausted":bool(exhausted),
                "unknown_completed_count":pending_unknown,"active_prepared_count":active})
        return exhausted
    def budget_poll(config, start_time, result, **kwargs):
        if (block_admitted_study and kwargs.get("already_admitted_drain") is True
                and not drain_polls and study_entered.is_set()):
            try:
                # Earlier idle polls must let the producer reach real study
                # admission. Intercept only its already-entered Mock request.
                assert study_entered.is_set()
                assert client._attempt_reservation_store.pending()
                assert client.pending_usage_reservations == []
                # A request in flight takes headroom from the next one. It does
                # not end the run: its quote can still settle lower.
                assert client.is_budget_exhausted(estimated_cost=0.1) is True
                assert client.is_budget_exhausted() is False
                assert client.is_budget_exhausted(estimated_cost=0.0) is False
                exhausted = observed_poll(config,start_time,result,kwargs)
                drain_polls.append(exhausted)
                assert not exhausted and result.terminated_by != "llm_budget_exceeded", json.dumps(budget_poll_trace)
                return exhausted
            finally:
                release_study.set()
        return observed_poll(config,start_time,result,kwargs)
    monkeypatch.setattr(orch,"_check_budget",budget_poll)
    monkeypatch.setattr(transcript, "build_llm_client", lambda **kwargs: client)
    monkeypatch.setenv("RAPTOR_STUDY_MAX_OUTPUT_TOKENS", "1024")
    calls = []
    pending_payload = []

    def observe_mock_wire(request):
        body = json.loads(request.content)
        user = "\n".join(message["content"] for message in body["messages"]
                         if message["role"] == "user" and type(message["content"]) is str)
        tool, = body["tools"]
        parameters = tool["function"]["parameters"]
        is_study = "subject_answers" in parameters["properties"]
        calls.append(("study" if is_study else "audit", user))
        row, = client._attempt_reservation_store.pending()
        assert 0 < row["reservation_tokens"] <= token_cap
        assert 0 <= row["reservation_usd"] <= 0.12
        if is_study:
            if block_admitted_study:
                study_entered.set()
                assert release_study.wait(60)
            assert "typedef struct" in user and "return item.length" in user
            ids = set(re.findall(r'"request_id"\s*:\s*"([^\"]+)"', user))
            material_ids = list(dict.fromkeys(re.findall(r'"material_id"\s*:\s*"([^\"]+)"', user)))
            assert len(ids) == 1 and material_ids
            payload = {"subject_answers": [{
                "request_id": next(iter(ids)), "status": "partial",
                "explanation": "The supplied target type carries length.",
                "reason": "Other users and ownership are not established.",
                "material_ids": material_ids,
            }]}
        else:
            initial = sum(kind == "audit" for kind, _ in calls) == 1
            payload = {
                "status": "suspicious", "body": "Scripted provisional assessment",
                "reading_list": [{"subject": "foo_t", "resolution": "identifier",
                                  "context": "role of the target type"}] if initial else [],
                "language_reference_requests": [{"topic": "integer arithmetic definedness",
                    "entry_id": "c.integer-definedness",
                    "needed_for": "Interpret the supplied C integer operations conditionally."}] if initial and include_reference else [],
            }
        pending_payload.append(payload)

    def mock_response(response):
        payload = pending_payload.pop(0)
        response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
        return response

    bundle.state["handler"] = observe_mock_wire
    bundle.state["transform"] = mock_response
    opts = pipeline.AuditPipelineOpts(
        target_path=target, out_dir=out, models=["gpt-4o"],
        max_cost_usd=0.12, max_tokens=token_cap, max_calls=8, max_seconds=120,
        max_workers=1, force=True, triage=False, prefilter_skip=False,
        validate=False, immediate_verify=False, open_discovery=False,
        sage_recall=False, iris=False, automatic_witnesses=False,
        joern_overrides={"enabled": False},
    )
    schema = {
        "type": "object", "properties": {
            "status": {"type": "string", "enum": ["suspicious"]},
            "body": {"type": "string"},
            "reading_list": llm_review.REVIEW_SCHEMA["properties"]["reading_list"],
            "language_reference_requests": llm_review.REVIEW_SCHEMA["properties"]["language_reference_requests"],
        },
        "required": ["status", "body", "reading_list", "language_reference_requests"],
        "additionalProperties": False,
    }
    handle = acquire_run_lock(out, "owned-runtime-delivery-control")
    assert handle is not None and handle.held
    try:
        sys.setprofile(profile)
        with (
            tracked_run(out, "audit", target=str(target.resolve())),
            isolated_audit_shutdown(orch),
            wall_deadline(120, code_bound_s=float("inf"), what="Runtime lifetime observation"),
        ):
            save_run_config(out, {
                "target_path": str(target.resolve()), "models": opts.models,
                "max_cost_usd": opts.max_cost_usd, "max_tokens": opts.max_tokens,
                "max_calls": opts.max_calls, "max_seconds": opts.max_seconds,
                "max_workers": opts.max_workers, "triage": opts.triage,
                "prefilter_skip": opts.prefilter_skip, "validate": opts.validate,
                "automatic_witnesses": opts.automatic_witnesses,
            })
            actual_client, models, _ = pipeline._make_llm_client(opts)
            assert actual_client is client
            config = pipeline._build_orchestrator_config(opts, client, models, opts.mode)
            assert config._knowledge_checkpoint_requirement == "required"
            assert config._knowledge_checkpoint_policy == "bc63-core-v1"
            config.resume = False
            config.prefilter = False
            config.sweep_validate_findings = False
            config.max_refinements = 0
            config.deepen_suspicious = True
            # Isolate Runtime lifetime, not end-of-run budget partition policy.
            # Keeping the original 20% hold leaves .096 < the real SDK's .10
            # conservative polling estimate, so no review would be admitted.
            # Supported public fractions select no hold; every actual SDK
            # admission/quote and the original .12 cap remain enforced.
            config.deepen_reserve_fraction = 0.0
            config.study_reserve_fraction = 0.0
            assert config.deepen_suspicious is True
            assert config.deepen_reserve_fraction == config.study_reserve_fraction == 0.0
            assert client.config.max_cost_per_scan == 0.12
            config.enable_session_context = False
            result = orch.run_orchestrator(config, make_review_fn(client,
                system_prompt="Inspect only the supplied source and answer in the selected JSON schema.",
                schema=schema, escalate_clean=False))
    finally:
        release_study.set()
        try:
            sys.setprofile(prior_profile)
        finally:
            handle.release()
    assert load_run_metadata(out)["status"] == "completed"
    if block_admitted_study:
        assert study_entered.is_set() and drain_polls == [False]
    assert client._attempt_reservation_store.pending() == []
    assert client.pending_usage_reservations == []
    assert len(result.outcomes) == 1
    expected_calls=["audit","study"] if include_reference else ["audit","study","audit"]
    assert [kind for kind, _ in calls]==expected_calls,json.dumps(budget_poll_trace,sort_keys=True,indent=2)
    store=client._attempt_reservation_store
    assert store.gap is None and len(store.reported())==len(expected_calls)
    assert len({row['attempt_id'] for row in store.reported()})==len(expected_calls)
    assert client.reported_spend_usd==pytest.approx(sum(row['cost_usd'] for row in store.reported()))
    assert len(scalar_attempts)==1
    attempt=scalar_attempts[0]
    runtime=instances[0]
    assert runtime._calls[attempt['key']]==len(expected_calls)
    if include_reference:
        failed=[event for event in runtime.events() if event.get('event')=='continuation_failed']
        assert len(failed)==1 and failed[0]['reason']=='reference_continuation_unavailable'
        assert attempt['reference_ids'] and attempt['owner_unchanged_before_close'] is True
        assert result.outcomes[0] is attempt['prior']
        assert (attempt['prior'].body,attempt['prior'].hypothesis)==attempt['prior_material']
        assert not any(event.get('event')=='continuation_completed' for event in runtime.events())
    else:
        assert attempt['reference_ids']==()
        completed=[event for event in runtime.events() if event.get('event')=='continuation_completed']
        assert len(completed)==1
        assert result.outcomes[0] is not attempt['prior']
    assert seen == [True]
    close_index = next(i for i, row in enumerate(timeline) if row[0] == "close")
    deepen_index = next(i for i, row in enumerate(timeline) if row[0] == "deepen")
    assert close_index > deepen_index
    assert instances[0]._closed is True
    final_ctx = {
        "file": "owned.c",
        "function": "f",
        "line_start": 2,
        "line_end": 2,
        "source": source.splitlines()[1],
        "language": "c",
        "mechanical_evidence": "Owned context after pipeline close",
    }
    assert not instances[0].offer_context_delta(
        final_ctx,
        kind="late_joern",
        version=context_version(final_ctx["mechanical_evidence"]),
    )
