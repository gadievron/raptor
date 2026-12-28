"""Normal initial IHV and direct refinement must not outrun ready checker context."""
import pytest
from core.audit import orchestrator as orch

from core.audit.tests.test_conditional_continuation import run, prepare, continue_review  # noqa: F401
from core.audit.tests.test_conditional_claim_pipeline import live as live  # noqa: F401


def _actual_initial_ack(c, outcome):
    from core.coverage import journal_mac
    gap = {"file": outcome.file, "name": outcome.function,
           "line_start": outcome.line, "line_end": 50}
    row = orch._commit_outcome(c.config, outcome, gap)
    assert row is not None
    assert journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
    assert orch._initial_publication_acknowledged(row, outcome, gap,
        target_path=c.config.target_path, source_scope=outcome.review_input_scope)
    return {"acknowledgement": row, "gap": gap,
            "source_scope": outcome.review_input_scope}


@pytest.mark.parametrize("run", ["pending-refinement"], indirect=True)
def test_current_checker_context_is_ready_before_null_refinement_replaces_material(run):  # noqa: F811 -- shared fixture
    assert len(run.prompts) == 1, {
        "raw_review_calls": len(run.prompts),
        "raw_refinement_prompts": sum("## Refinement round" in prompt for prompt in run.prompts),
        "refinement_rounds": run.result.refinement_rounds,
        "conditional_delivery_states": run.states,
    }
    assert run.result.refinement_rounds == 0
    frame, reservation = prepare(run)
    assert reservation.packet.external_context_ids
    continue_review(run, frame, reservation)
    assert run.states == [False, True]
    events = run.c.runtime.events()
    completed = [x for x in events if x.get("event") == "continuation_completed"]
    assert len(completed) == 1 and any(x.startswith("context:conditional_source_model:")
                                     for x in completed[0]["delivered_request_ids"])
    # The replacement really has no declaration; no old fact grant is carried.
    assert run.c.config.prepared_claim_pipeline.conditional_review_contexts() == ()


@pytest.mark.parametrize("run", ["pending-refinement"], indirect=True)
@pytest.mark.parametrize("refusal", ["admission", "deadline", "call_limit", "round_limit"])
def test_deferred_context_uses_existing_reservation_rails(run, refusal):  # noqa: F811 -- shared fixture
    from time import monotonic
    from core.audit.ready_review_context import collect_ready_review_frames
    c = run.c
    frames = collect_ready_review_frames(c.runtime, run.result, c.config, run.checklist, {}, {}, ready_joern_gaps=(), call_edges=[],
        classifications=None, disagreements=(), cache={}, assemble=lambda gap: orch._build_context(c.config, gap, run.checklist, {}, {}))
    assert frames
    if refusal == "deadline":
        c.runtime.deadline = monotonic() - 1
        for cycle in c.runtime._cycles.values():
            cycle.deadline = monotonic() - 1
    elif refusal == "call_limit":
        for cycle in c.runtime._cycles.values():
            cycle.max_model_calls = 1
    elif refusal == "round_limit":
        for cycle in c.runtime._cycles.values():
            cycle.max_continuations = 0
    assert not c.runtime.ready_continuations(admission=lambda: refusal != "admission", now=monotonic() + 30)
    assert len(run.prompts) == 1


@pytest.mark.parametrize("fault", ["journal", "cancel", "source", "class", "new_review"])
def test_unpublished_or_changed_original_context_is_not_offered(live, monkeypatch, fault):  # noqa: F811 -- shared fixture
    from core.audit import conditional_review_deferral as deferral
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()])
    intake(live)
    outcome = live.last
    ctx = dict(live.ctx)
    helper = deferral.ConditionalReviewDeferral(live.config, live.runtime)
    assert helper.prepare(ctx, outcome)
    acknowledgement = (_actual_initial_ack(live, outcome)
                       if fault not in {"journal", "cancel"} else {})
    if fault in {"journal", "cancel"}:
        helper.close()  # no initial journal ACK, including exception/cancellation unwind
        assert not live.config.prepared_claim_pipeline.conditional_review_contexts()
    elif fault == "source":
        path = live.root / "protocol/message.h"
        path.write_text(path.read_text() + "\n/*changed*/\n")
        helper.acknowledge(ctx, outcome, **acknowledgement)
    elif fault == "class":
        outcome.review_result["conditional_verification_requests"][0]["declared_cwe"] = "CWE-190"
        helper.acknowledge(ctx, outcome, **acknowledgement)
    else:
        review(live, [], include_field=False)
        helper.acknowledge(ctx, outcome, **acknowledgement)
    assert not any(e.get("event") == "context_delta_offered" for e in live.runtime.events())
    helper.close()


@pytest.mark.parametrize("run", ["pending-refinement"], indirect=True)
def test_original_declaration_withdrawal_still_refuses_reuse(run):  # noqa: F811 -- shared fixture
    from core.audit.tests.test_conditional_claim_pipeline import review, publish, supported
    review(run.c, [], include_field=False)
    assert not run.c.config.prepared_claim_pipeline.conditional_review_contexts()
    assert not supported(publish(run.c))


@pytest.fixture(autouse=True)
def _actual_ack_faults(request, monkeypatch):
    if not request.node.name.startswith("test_actual_initial_journal_boundary"):
        return
    fault = request.node.callspec.params["fault"]
    from core.audit.conditional_review_deferral import ConditionalReviewDeferral
    original = orch._commit_outcome
    if fault == "journal":
        monkeypatch.setattr(orch, "_commit_outcome", lambda *a, **k: None)
    elif fault == "cancel_before_ack":
        def cancel(*args, **kwargs):
            raise RuntimeError("controlled publication cancellation")
        monkeypatch.setattr(orch, "_commit_outcome", cancel)
    else:
        prepare_original = ConditionalReviewDeferral.prepare
        def prepare(self, ctx, outcome):
            ok = prepare_original(self, ctx, outcome)
            if ok:
                def fault_lookup(value):
                    raise OSError("controlled post-ACK lookup failure")
                monkeypatch.setattr(self.pipeline, "conditional_review_context_for_outcome", fault_lookup)
            return ok
        monkeypatch.setattr(ConditionalReviewDeferral, "prepare", prepare)
    assert original is not None


@pytest.mark.parametrize("run", ["pending-refinement"], indirect=True)
@pytest.mark.parametrize("fault", ["journal", "cancel_before_ack", "lookup_after_ack"])
def test_actual_initial_journal_boundary_does_not_schedule_unpublished_context(run, fault):  # noqa: F811 -- shared fixture
    assert len(run.prompts) == 1
    assert not any(e.get("event") == "context_delta_offered" for e in run.c.runtime.events())
    if fault in {"journal", "cancel_before_ack"}:
        assert not run.c.config.prepared_claim_pipeline.conditional_review_contexts()
    else:
        assert run.result.outcomes and run.result.outcomes[0] is run.prior


@pytest.mark.parametrize("run", ["pending-refinement"], indirect=True)
def test_null_review_after_offer_cannot_dispatch_cached_old_context(run):  # noqa: F811 -- shared fixture
    from time import monotonic
    c = run.c
    contexts = c.config.prepared_claim_pipeline.conditional_review_contexts()
    context, = contexts
    replacement = orch._build_context(c.config, {"file": "protocol/parser.c", "name": "parse_header", "line_start": 25, "line_end": 50}, run.checklist, {}, {})
    c.runtime.wrap_review(run.reviewer)(replacement, c.config)
    assert context.current(c.root) and not context.pending_current(c.root)
    reservation, = c.runtime.ready_continuations(admission=lambda: True, now=monotonic() + 30)
    ctx = orch._build_context(c.config, {"file": "protocol/parser.c", "name": "parse_header", "line_start": 25, "line_end": 50}, run.checklist, {}, {})
    assert c.runtime.enrich_context(ctx, reservation)
    with pytest.raises(ValueError, match="owned conditional context unavailable"):
        c.runtime.wrap_review(run.reviewer)(ctx, c.config)
    assert len(run.prompts) == 2
    c.runtime.fail(reservation, "changed_revision_refused", ctx=ctx)


def test_class_mutation_during_post_ack_currentness_does_not_offer(live, monkeypatch):  # noqa: F811 -- shared fixture
    from core.audit.conditional_review_deferral import ConditionalReviewDeferral
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()]); intake(live)
    original = live.last
    helper = ConditionalReviewDeferral(live.config, live.runtime)
    assert helper.prepare(live.ctx, original)
    acknowledgement = _actual_initial_ack(live, original)
    owner = helper.context._owner
    current = owner._review_context_current
    def mutate(value, ctx):
        valid = current(value, ctx)
        original.review_result["conditional_verification_requests"][0]["declared_cwe"] = "CWE-190"
        return valid
    monkeypatch.setattr(owner, "_review_context_current", mutate)
    helper.acknowledge(live.ctx, original, **acknowledgement)
    assert not any(e.get("event") == "context_delta_offered" for e in live.runtime.events())
    helper.close()


def test_stale_abort_cannot_withdraw_newer_revision(live):  # noqa: F811 -- shared fixture
    from core.audit.conditional_review_deferral import ConditionalReviewDeferral
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()]); intake(live)
    helper = ConditionalReviewDeferral(live.config, live.runtime)
    assert helper.prepare(live.ctx, live.last)
    review(live, [declaration("CWE-190")]); intake(live)
    newer, = live.config.prepared_claim_pipeline.conditional_review_contexts()
    helper.close()
    assert live.config.prepared_claim_pipeline.conditional_review_contexts() == (newer,)


@pytest.mark.parametrize("stage", ["before_ack", "after_ack"])
def test_actual_cancellation_unwinds_busy_owner_and_preserves_acknowledged_state(live, monkeypatch, stage):  # noqa: F811 -- shared fixture
    from types import SimpleNamespace
    from core.audit.tests.test_conditional_continuation import create_run
    from core.audit.conditional_review_deferral import ConditionalReviewDeferral
    class Cancelled(BaseException):
        pass
    prepared, published = [], []
    original_prepare = ConditionalReviewDeferral.prepare
    original_tally = orch._tally_outcome
    def tally(result, outcome, *args, **kwargs):
        value = original_tally(result, outcome, *args, **kwargs)
        published.append((result, outcome))
        return value
    monkeypatch.setattr(orch, "_tally_outcome", tally)
    def prepare(self, ctx, outcome):
        value = original_prepare(self, ctx, outcome)
        if value:
            prepared.append(self)
            if stage == "after_ack":
                def cancel_lookup(outcome):
                    raise Cancelled()
                monkeypatch.setattr(self.pipeline, "conditional_review_context_for_outcome", cancel_lookup)
        return value
    monkeypatch.setattr(ConditionalReviewDeferral, "prepare", prepare)
    if stage == "before_ack":
        def cancel_commit(*args, **kwargs):
            raise Cancelled()
        monkeypatch.setattr(orch, "_commit_outcome", cancel_commit)
    with pytest.raises(Cancelled):
        create_run(live, monkeypatch, SimpleNamespace(param="pending-refinement"))
    assert prepared and prepared[0].context is None
    assert not live.runtime._busy
    assert not any(e.get("event") == "context_delta_offered" for e in live.runtime.events())
    if stage == "before_ack":
        assert not live.config.prepared_claim_pipeline.conditional_review_contexts()
        assert not published
    else:
        result, outcome = published[-1]
        assert any(value is outcome for value in result.outcomes)
        assert prepared[0].acknowledged is True
    live.runtime.close("controlled_cancelled")


def test_ready_offer_follows_ack_and_cannot_reserve_inside_busy_unit(live, monkeypatch):  # noqa: F811 -- shared fixture
    from types import SimpleNamespace
    from core.audit.tests.test_conditional_continuation import create_run
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.coverage.journal import load_entries
    from core.coverage import journal_mac
    observed = []
    original = AuditKnowledgeRuntime.offer_context_delta
    def offer(self, ctx, *, kind, version):
        if kind == "conditional_source_model":
            entries = load_entries(live.out, fresh=True)
            assert entries and journal_mac.entry_provenance(entries[-1]) == journal_mac.ROW_VERIFIED
            assert ("protocol/parser.c", "parse_header", 25) in self._busy
            observed.append(kind)
        value = original(self, ctx, kind=kind, version=version)
        if kind == "conditional_source_model":
            assert self.reserve_context_continuation(ctx, admission=lambda: True,
                required_context_id="context:conditional_source_model:" + version) is None
        return value
    monkeypatch.setattr(AuditKnowledgeRuntime, "offer_context_delta", offer)
    created = create_run(live, monkeypatch, SimpleNamespace(param="pending-refinement"))
    assert observed == ["conditional_source_model"]
    assert not live.runtime._busy and len(created.prompts) == 1


def test_null_or_copied_cleanup_cannot_withdraw_unprepared_or_current_entry(live):  # noqa: F811 -- shared fixture
    from dataclasses import replace
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()]); intake(live)
    pipeline = live.config.prepared_claim_pipeline
    pipeline.discard_conditional_review_context(None)
    current, = pipeline.conditional_review_contexts()
    pipeline.discard_conditional_review_context(replace(current))
    pipeline.discard_conditional_review_context({"occurrence": current.occurrence})
    assert pipeline.conditional_review_contexts() == (current,)


@pytest.mark.parametrize("run", ["pending-refinement"], indirect=True)
def test_concurrent_same_owned_panel_does_not_reject_second_member_after_epoch_withdrawal(run, monkeypatch):  # noqa: F811 -- shared fixture
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event, current_thread
    from time import monotonic
    from core.audit.conditional_review_context import ConditionalResultContext
    c = run.c
    context, = c.config.prepared_claim_pipeline.conditional_review_contexts()
    reservation, = c.runtime.ready_continuations(admission=lambda: True, now=monotonic() + 30, required_calls=2)
    ctx = orch._build_context(c.config, {"file": "protocol/parser.c", "name": "parse_header", "line_start": 25, "line_end": 50}, run.checklist, {}, {})
    assert c.runtime.enrich_context(ctx, reservation)
    waiting, first_done = Event(), Event()
    pending = ConditionalResultContext.pending_current
    def delayed(self, value):
        if current_thread().name.startswith("slow-member"):
            waiting.set()
            assert first_done.wait(5)
        return pending(self, value)
    monkeypatch.setattr(ConditionalResultContext, "pending_current", delayed)
    wrapped = c.runtime.wrap_review(run.reviewer)
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="slow-member") as pool:
        slow = pool.submit(wrapped, dict(ctx), c.config)
        assert waiting.wait(5)
        try:
            first = wrapped(dict(ctx), c.config)
        finally:
            first_done.set()
        second = slow.result(timeout=5)
    assert first is not None and second is not None
    assert run.states == [False, True, True]
    assert context.current(c.root) and not context.pending_current(c.root)
    c.runtime.fail(reservation, "controlled_panel_retired", ctx=ctx)


@pytest.mark.parametrize("mutation", ["record", "nested_result", "copy", "unsigned_ack"])
def test_conditional_advisory_owner_refuses_replaced_material_and_unsigned_ack(live, mutation):
    from dataclasses import replace
    from core.audit.conditional_review_deferral import ConditionalReviewDeferral
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()]); intake(live)
    outcome = live.last
    helper = ConditionalReviewDeferral(live.config, live.runtime)
    assert helper.prepare(live.ctx, outcome)
    value = helper.context
    acknowledgement = _actual_initial_ack(live, outcome)
    if mutation == "record":
        object.__setattr__(value, "_record", replace(value._record))
        assert not value.current(live.ctx)
    elif mutation == "nested_result":
        object.__setattr__(value._record.result, "copied", value._record.result.copied + 1)
        assert not value.current(live.ctx)
    elif mutation == "copy":
        copied = replace(value)
        assert not copied.current(live.ctx)
        assert not copied.bind_runtime(live.runtime)
    else:
        acknowledgement["acknowledgement"] = replace(acknowledgement["acknowledgement"], integrity=None)
    if mutation == "copy":
        # Issued value itself remains genuine; a copied view gains no identity.
        assert value.current(live.ctx)
    else:
        helper.acknowledge(live.ctx, outcome, **acknowledgement)
        assert not value.acknowledged()
        assert not any(e.get("event") == "context_delta_offered" for e in live.runtime.events())
    helper.close()


@pytest.mark.parametrize("shape", ["values", "keys"])
def test_conditional_pure_pin_refuses_aggregate_large_builtin_text(shape):
    from core.audit.conditional_member_copy import _conditional_builtin_pin
    if shape == "values":
        value = ["x" * 65536] * 9
    else:
        value = {str(index) + "k" * 4000: None for index in range(140)}
    with pytest.raises(ValueError, match="aggregate text pin bound"):
        _conditional_builtin_pin(value)


@pytest.mark.parametrize("phase", ["original_ack_scope", "pending_current"])
@pytest.mark.parametrize("material", ["body", "hypotheses", "request", "history"])
def test_actual_signed_ack_cannot_rebaseline_material_mutated_during_physical_callbacks(
        live, monkeypatch, phase, material):
    from core.audit.conditional_review_deferral import ConditionalReviewDeferral
    from core.audit.review_input_scope import ReviewInputScope
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()]); intake(live)
    outcome = live.last
    helper = ConditionalReviewDeferral(live.config, live.runtime)
    assert helper.prepare(live.ctx, outcome)
    value = helper.context
    acknowledgement = _actual_initial_ack(live, outcome)
    assert value.current(live.ctx) and not value.acknowledged()
    mutations = []
    def mutate():
        if material == "body":
            outcome.body += " changed during physical callback"
        elif material == "hypotheses":
            outcome.hypotheses = [{"mechanism": "foreign post-ACK concern", "confidence": "high"}]
        elif material == "request":
            outcome.review_result["conditional_verification_requests"][0]["declared_cwe"] = "CWE-190"
        else:
            outcome.review_result["review_claims"]["foreign_after_ack"] = "changed"
        mutations.append(material)
    if phase == "original_ack_scope":
        scope = outcome.review_input_scope
        assert type(scope) is ReviewInputScope
        original = ReviewInputScope.current
        def after_original(self, root):
            valid = original(self, root)
            if self is scope and valid and not mutations:
                mutate()  # Original signed row already exists; source stays current.
            return valid
        monkeypatch.setattr(ReviewInputScope, "current", after_original)
    else:
        owner = value._owner
        original = owner._review_context_pending
        def after_original(context, context_or_root):
            valid = original(context, context_or_root)
            if context is value and valid and not mutations:
                mutate()  # Delegate actual currentness; never fake its result.
            return valid
        monkeypatch.setattr(owner, "_review_context_pending", after_original)
    helper.acknowledge(live.ctx, outcome, **acknowledgement)
    assert mutations == [material]
    assert value.current(live.ctx), "Only mutable outcome drifted; original source/result remains current."
    assert not value.acknowledged()
    assert not any(event.get("event") == "context_delta_offered" for event in live.runtime.events())
    # A bare private call or repeated method call cannot create a new baseline.
    assert value._owner._acknowledge_review_context(value, outcome, None) is False
    helper.acknowledge(live.ctx, outcome, **acknowledgement)
    assert not value.acknowledged()
    helper.close()


@pytest.mark.parametrize("strict", [False, True])
def test_a_runtime_that_would_refuse_the_section_is_not_offered_it(live, monkeypatch, strict):  # noqa: F811 -- shared fixture
    from core.audit import conditional_review_deferral as deferral, knowledge_resume_normal
    from core.audit.tests.test_conditional_claim_pipeline import review, intake, declaration
    review(live, [declaration()])
    intake(live)
    helper = deferral.ConditionalReviewDeferral(live.config, live.runtime)
    ctx = dict(live.ctx)
    assert helper.prepare(ctx, live.last)
    acknowledgement = _actual_initial_ack(live, live.last)
    if strict:
        monkeypatch.setattr(knowledge_resume_normal, "original_normal_runtime",
                            lambda config: live.runtime)
    helper.acknowledge(ctx, live.last, **acknowledgement)
    offered = any(event.get("event") == "context_delta_offered" for event in live.runtime.events())
    assert offered is not strict
    log = (live.out / ".audit-log.jsonl").read_text()
    assert ("conditional_context_unsupported_by_runtime" in log) is strict
    helper.close()
