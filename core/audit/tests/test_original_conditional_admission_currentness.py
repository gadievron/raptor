"""UNRUN: genuine conditional advisory source -> signed ACK -> native SDK.

The SDK uses HTTPX MockTransport only. Conditional checks run the original
C source parser/validator. Original normal factory, actual unit issuance,
private formatter source receipts, WAL and native debit are never replaced.
"""
from contextlib import contextmanager
import json
from time import monotonic
from types import SimpleNamespace

import pytest
from core.audit import orchestrator as orch
from core.audit import knowledge_resume_normal as normal
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit import knowledge_resume_journal as journal
from core.audit.conditional_review_context import ConditionalResultContext
from core.audit.conditional_review_deferral import ConditionalReviewDeferral
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.llm_review import make_review_fn
from core.audit.ready_review_context import collect_ready_review_frames
from core.audit.run_lock import acquire_run_lock
from core.audit.tests.test_conditional_claim_pipeline import declaration
from core.audit.tests.test_member_copy_observation import FIXTURES
from core.audit.tests.test_original_primary_admission_currentness import observe_original_callbacks
from core.coverage import journal_mac
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

pytestmark = pytest.mark.fresh_process(whole_file=True)

KEY = ("protocol/parser.c", "parse_header", 25)
# Supported source-only make_review_fn schema override: test ownership and
# advisory delivery, not the default security prompt or a verified finding.
REQUEST_SCHEMA = {"type": "object", "properties": {
    key: {"type": "string"} for key in declaration()},
    "required": list(declaration()), "additionalProperties": False}
SCHEMA = {"type": "object", "properties": {
    "status": {"type": "string", "enum": ["suspicious"]},
    "body": {"type": "string"},
    "conditional_verification_requests": {"type": "array", "items": REQUEST_SCHEMA}},
    "required": ["status", "body", "conditional_verification_requests"],
    "additionalProperties": False}


@contextmanager
def section_is_offered():
    """The audit loop does not offer this section to the original runtime yet.

    It would refuse the re-review there. These tests cover the other half: once
    offered, the real client reserves, sends and accounts for it.
    """
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(normal, "original_normal_runtime", lambda _config: None)
        yield


@contextmanager
def native_conditional_case(sdk_clients, tmp_path, *, conditional=True, cap=None):
    target, out = tmp_path / "target", tmp_path / "run"
    for name, source in FIXTURES.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    # Quote accounting is byte based. Choose a fixed bound before the actual
    # factory; do not mutate governors after construction or after a refusal.
    # Observed initial envelope: 34421 tokens/.107675625 USD; leave room for
    # the actual conditional reading while preserving the .12 USD governor.
    bundle = sdk_clients(run_dir=out, token_cap=40000, max_calls=8)
    assert bundle.client.config.max_cost_per_scan == .12
    assert bundle.client.config.max_tokens_per_scan == 40000
    assert bundle.client.config.primary_model.max_tokens == 16
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve())})
    item = {"kind": "function", "name": KEY[1], "line_start": KEY[2],
            "line_end": 50, "sloc": 26}
    gap = {"file": KEY[0], **item}
    checklist = {"files": [{"path": KEY[0], "items": [item]}]}
    config = orch.OrchestratorConfig(target, out, immediate_verify=True)
    config.llm_budget_client = bundle.client
    config._knowledge_checkpoint_requirement = "required"
    config._knowledge_checkpoint_policy = "bc63-core-v1"
    config.study_job_call_limit = cap
    config.run_deadline_monotonic = monotonic() + 60
    config.inventory = checklist
    config.propagate_constraints = False
    handle = acquire_run_lock(out, "owned-native-conditional-sdk-control")
    assert handle is not None and handle.held
    runtime = None
    try:
        runtime = normal.initialize_original_normal_runtime(config,
            deadline_monotonic=config.run_deadline_monotonic)
        assert runtime is normal.original_normal_runtime(config)
        ctx = orch._build_context(config, gap, checklist, {}, {})
        assert "parse_header" in ctx["source"]
        quotes, prompts = [], []
        def observe_wire(request):
            pending, = bundle.client._attempt_reservation_store.pending()
            assert 0 < pending["reservation_tokens"] <= 40000
            assert 0 <= pending["reservation_usd"] <= .12
            quotes.append(pending["reservation_tokens"])
            body = json.loads(request.content)
            prompt = "\n".join(message["content"] for message in body["messages"]
                if message["role"] == "user" and type(message["content"]) is str)
            assert "parse_header" in prompt
            prompts.append(prompt)
        bundle.state["handler"] = observe_wire
        def transform(response):
            payload = {"status": "suspicious", "body": "Advisory source concern remains unresolved.",
                "conditional_verification_requests": ([declaration()]
                    if conditional and len(bundle.state["requests"]) == 1 else [])}
            message = response["choices"][0]["message"]
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
            return response
        bundle.state["transform"] = transform
        reviewer = make_review_fn(bundle.client, system_prompt="Inspect supplied source and return bounded JSON.",
            schema=SCHEMA, escalate_clean=False)
        selected = orch._knowledge_review_for_run(config, runtime, reviewer)
        outcome = runtime.wrap_unit(lambda actual_gap: selected(ctx, config))(gap)
        assert outcome is not None and len(bundle.state["requests"]) == 1
        # The maintained ordinary processor stamps this measured presentation
        # line before its canonical journal seam; it creates no new source grant.
        outcome.line = gap["line_start"]
        assert bundle.client._attempt_reservation_store.pending() == []
        result = orch.OrchestratorResult()
        returned = orch._verify_hypotheses_immediate(outcome, config, result, source=ctx["source"],
            source_is_numbered=True)
        assert returned is outcome
        helper = ConditionalReviewDeferral(config, runtime)
        prepared = helper.prepare(ctx, outcome)
        assert prepared is conditional
        # Actual original writer, MAC, source-scope ACK and ordinary tally.
        row = orch._commit_outcome(config, outcome, gap)
        assert journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
        assert orch._initial_publication_acknowledged(row, outcome, gap,
            target_path=target, source_scope=outcome.review_input_scope)
        orch._tally_outcome(result, outcome)
        with section_is_offered():
            helper.acknowledge(ctx, outcome, acknowledgement=row, gap=gap,
                source_scope=outcome.review_input_scope)
        helper.close()
        yield SimpleNamespace(runtime=runtime, config=config, bundle=bundle, ctx=ctx,
            gap=gap, checklist=checklist, selected=selected, result=result,
            outcome=outcome, prompts=prompts, quotes=quotes)
    finally:
        try:
            if runtime is not None:
                runtime.close("owned conditional SDK control")
        finally:
            handle.release()


def generated_continuation(c):
    with section_is_offered():
        frames = collect_ready_review_frames(c.runtime, c.result, c.config, c.checklist, {}, {},
            ready_joern_gaps=(), call_edges=(), classifications=None, disagreements=(), cache={},
            assemble=lambda gap: orch._build_context(c.config, gap, c.checklist, {}, {}))
    frame = frames[KEY]
    reservation, = c.runtime.ready_continuations(admission=lambda: True)
    ctx = frame.context()
    assert c.runtime.enrich_context(ctx, reservation)
    value = ctx["conditional_result_context"]
    assert type(value) is ConditionalResultContext and value.acknowledged_for_outcome(c.outcome)
    assert value.owned_by_runtime(c.runtime) and value.current(ctx)
    assert c.runtime._owned_reservation(reservation)
    return ctx, reservation, value


def dispatch_continuation(c, ctx):
    # Existing ordinary coordinator obtains the actual issued unit, never a
    # fabricated Scope, registration, owner, reservation or private SDK lease.
    return orch._knowledge_continuation_unit(c.config, c.runtime, c.gap,
        lambda: c.selected(ctx, c.config))


@pytest.mark.parametrize("cap", [None, 2], ids=["uncapped", "cap2"])
def test_real_conditional_ack_generates_sdk_continuation(sdk_clients, tmp_path, cap):
    with native_conditional_case(sdk_clients, tmp_path, cap=cap) as c:
        ctx, reservation, value = generated_continuation(c)
        try:
            outcome = dispatch_continuation(c, ctx)
            assert outcome is not None
            assert len(c.bundle.state["requests"]) == 2
            assert len(c.quotes) == 2
            assert "Executed conditional source-model result" in c.prompts[-1]
            assert c.runtime.context_was_delivered(reservation)
            assert c.bundle.client._attempt_reservation_store.pending() == []
            controller = hooks.original_controller(c.runtime)
            assert controller.state.floor(KEY)["calls"] >= 2
            assert c.runtime._calls[KEY] == 2
            assert value.current(c.config.target_path)
        finally:
            # This control stops at genuine delivery/settlement, not a newly
            # asserted completion/publication family or verified finding.
            c.runtime.fail(reservation, "owned stop after actual SDK settlement", ctx=ctx)


@pytest.mark.parametrize("mutation", ["source", "retained", "nested_result", "after_physical_result", "after_physical_reference", "after_physical_ack"])
def test_actual_post_wal_conditional_drift_refuses_before_second_wire(
        sdk_clients, tmp_path, monkeypatch, mutation):
    with native_conditional_case(sdk_clients, tmp_path) as c:
        ctx, reservation, value = generated_continuation(c)
        controller = hooks.original_controller(c.runtime)
        before = controller.state.floor(KEY)["calls"]
        assert before >= 1
        events = observe_original_callbacks(monkeypatch)
        seen = []
        def mutate():
            if mutation == "source":
                path = c.config.target_path / "protocol/message.h"
                path.write_bytes(path.read_bytes() + b"\n/* owned post-WAL drift */\n")
            elif mutation == "retained":
                path = c.config.out_dir / value.delivery_metadata()["retained_result"]
                path.write_bytes(path.read_bytes() + b"\n")
            elif mutation == "after_physical_ack":
                c.outcome.body += " changed after physical preflight"
            elif mutation == "after_physical_reference":
                value._record.result.revision_reference["function"] = "changed_owned_function"
            else:
                result = value._record.result
                object.__setattr__(result, "copied", result.copied + 1)
            seen.append(mutation)
        if mutation.startswith("after_physical"):
            original = c.runtime._conditional_dispatch_current
            def after_actual_physical(*args, **kwargs):
                valid = original(*args, **kwargs)
                if (valid and kwargs.get("physical") is True and not seen
                        and controller.state.floor(KEY)["calls"] >= before + 1):
                    mutate()  # Actual successful outside-lock post-WAL check.
                return valid
            monkeypatch.setattr(c.runtime, "_conditional_dispatch_current", after_actual_physical)
        else:
            original = journal.OriginalJournal._append
            def after_actual_wal(self, kind, body, deadline):
                receipt = original(self, kind, body, deadline)
                if self is controller and kind == "consumption_reserved" and not seen:
                    mutate()  # Delegate genuine original append before mutation.
                return receipt
            monkeypatch.setattr(journal.OriginalJournal, "_append", after_actual_wal)
        try:
            with pytest.raises(KnowledgeCallRefused):
                dispatch_continuation(c, ctx)
            assert seen == [mutation]
            assert len(c.bundle.state["requests"]) == 1 and events == []
            assert c.bundle.client._attempt_reservation_store.pending() == []
            assert c.runtime._calls[KEY] == 1  # Refused debit never committed.
            floor = controller.state.floor(KEY)
            assert floor["calls"] >= before + 1  # Original WAL floor never refunded.
            assert KEY in c.runtime._unknown_calls  # Original abandoned debit is conservative.
            assert not controller._pending_unit_debits and not controller._committed_unit_debits
            assert not value.dispatch_identity_current(c.runtime) if mutation in {
                "nested_result", "after_physical_result", "after_physical_reference", "after_physical_ack"} else not value.current(ctx)
        finally:
            c.runtime.fail(reservation, "owned post-WAL mutation refused", ctx=ctx)


def test_native_default_without_conditional_is_unchanged(sdk_clients, tmp_path):
    with native_conditional_case(sdk_clients, tmp_path, conditional=False) as c:
        assert len(c.bundle.state["requests"]) == 1 and len(c.quotes) == 1
        assert c.runtime._conditional_payloads == {} and c.runtime._conditional_dispatched == {}
        assert c.runtime._calls[KEY] == 1
        assert c.bundle.client._attempt_reservation_store.pending() == []
        assert hooks.original_controller(c.runtime).state.floor(KEY)["calls"] == 1


@pytest.mark.parametrize("stop_name", ["budget", "admission"])
def test_actual_native_conditional_binder_preserves_postreturn_owner_stop(
        sdk_clients, tmp_path, monkeypatch, stop_name):
    from core.audit.prepared_claim_pipeline import PreparedClaimPipeline
    from core.llm.budget_errors import LLMBudgetExceededError, LLMCallAdmissionRefused
    stop = (LLMBudgetExceededError if stop_name == "budget" else LLMCallAdmissionRefused)(
        "owned post-return conditional binder stop")
    with native_conditional_case(sdk_clients, tmp_path) as c:
        ctx, reservation, value = generated_continuation(c)
        pipeline = c.config.prepared_claim_pipeline
        assert type(pipeline) is PreparedClaimPipeline
        original = PreparedClaimPipeline.bind_conditional_live_review
        seen = []
        before_spend = c.bundle.client.reported_spend_usd
        before_floor = hooks.original_controller(c.runtime).state.floor(KEY)["calls"]

        def failing_binder(self, outcome, origin):
            if self is pipeline:
                # Reach the actual binder only after real second SDK settlement.
                assert len(c.bundle.state["requests"]) == 2
                assert c.bundle.client._attempt_reservation_store.pending() == []
                seen.append(outcome)
                raise stop
            return original(self, outcome, origin)

        monkeypatch.setattr(PreparedClaimPipeline, "bind_conditional_live_review", failing_binder)
        try:
            with pytest.raises(type(stop)) as caught:
                dispatch_continuation(c, ctx)
            assert caught.value is stop and len(seen) == 1
            codes = []
            tb = caught.value.__traceback__
            while tb is not None:
                codes.append(tb.tb_frame.f_code)
                tb = tb.tb_next
            assert failing_binder.__code__ in codes
            assert len(c.bundle.state["requests"]) == len(c.quotes) == 2
            assert c.bundle.client.reported_spend_usd > before_spend
            assert c.bundle.client.reported_spend_usd <= .12
            assert c.bundle.client._attempt_reservation_store.pending() == []
            assert c.bundle.client.pending_usage_reservations == []
            assert c.bundle.client._prepared_resource_reservations == {}
            assert c.runtime._calls[KEY] == 2
            assert hooks.original_controller(c.runtime).state.floor(KEY)["calls"] >= before_floor + 1
        finally:
            c.runtime.fail(reservation, "owned post-return binder stop", ctx=ctx)


@pytest.mark.parametrize("surface", ["result", "context", "outcome", "row", "ack", "scope", "binding", "review_key"])
def test_actual_conditional_post_wal_property_never_runs_in_final_cas(
        sdk_clients, tmp_path, monkeypatch, surface):
    """Genuine issued source/ACK/unit/WAL; foreign same-class descriptor refuses."""
    with native_conditional_case(sdk_clients, tmp_path) as c:
        ctx, reservation, value = generated_continuation(c)
        controller = hooks.original_controller(c.runtime)
        before = controller.state.floor(KEY)["calls"]
        owner, record = value._owner, value._record
        ack = owner._review_acknowledged[value._token][3]
        targets = {
            "result": (type(record.result), "copied"),
            "context": (type(value), "_record"),
            "outcome": (type(c.outcome), "body"),
            "row": (type(ack.row), "body"),
            "ack": (type(ack), "outcome"),
            "scope": (type(c.outcome.review_input_scope), "inputs"),
            "binding": (type(ack._binding), "values"),
        }
        cls, name = targets.get(surface, (None, None))
        original = c.runtime._conditional_dispatch_current
        callbacks, installed = [], []
        armed, foreign = [False], []
        changes = pytest.MonkeyPatch()
        def hostile(instance):
            callbacks.append((surface, instance))
            raise AssertionError("foreign conditional DATA descriptor executed")
        def after_actual_physical(*args, **kwargs):
            valid = original(*args, **kwargs)
            if (valid and kwargs.get("physical") is True and not installed
                    and controller.state.floor(KEY)["calls"] >= before + 1):
                if surface == "review_key":
                    class ForeignKey:
                        def __hash__(self):
                            return hash("conditional_verification_requests")
                        def __eq__(self, other):
                            if armed[0]:
                                callbacks.append((surface, other))
                                raise AssertionError("foreign model key equality executed")
                            return False
                    key = ForeignKey()
                    c.outcome.review_result[key] = None
                    foreign.append(key)
                    armed[0] = True
                else:
                    changes.setattr(cls, name, property(hostile), raising=False)
                installed.append(surface)
            return valid
        monkeypatch.setattr(c.runtime, "_conditional_dispatch_current", after_actual_physical)
        events = observe_original_callbacks(monkeypatch)
        try:
            with pytest.raises(KnowledgeCallRefused):
                dispatch_continuation(c, ctx)
            assert installed == [surface]
            assert callbacks == [], "No property/foreign Python may run under final owner locks."
            assert len(c.bundle.state["requests"]) == 1 and events == []
            assert c.bundle.client._attempt_reservation_store.pending() == []
            assert c.runtime._calls[KEY] == 1
            assert controller.state.floor(KEY)["calls"] >= before + 1
            assert KEY in c.runtime._unknown_calls
            assert not controller._pending_unit_debits and not controller._committed_unit_debits
            assert not value.dispatch_identity_current(c.runtime)
        finally:
            changes.undo()  # Restore class DATA layout before original retirement.
            armed[0] = False
            for key in foreign:
                del c.outcome.review_result[key]
            c.runtime.fail(reservation, "owned hostile conditional DATA refused", ctx=ctx)


def test_conditional_closed_pin_rejects_foreign_key_without_comparison():
    from core.audit.conditional_member_copy import _conditional_builtin_pin
    calls = []
    class ForeignKey:
        def __hash__(self):
            return 13
        def __eq__(self, other):
            calls.append("eq")
            raise AssertionError("foreign equality")
        def __lt__(self, other):
            calls.append("lt")
            raise AssertionError("foreign ordering")
    value = {"original": None, ForeignKey(): "foreign"}
    with pytest.raises(ValueError, match="mapping pin bound"):
        _conditional_builtin_pin(value)
    assert calls == []


def test_conditional_closed_pin_never_retains_foreign_child():
    from core.audit.conditional_member_copy import _conditional_builtin_pin
    class Foreign:
        def __eq__(self, other):
            raise AssertionError("foreign child compared")
    with pytest.raises(ValueError, match="non-original conditional pin type"):
        _conditional_builtin_pin({"original": [None, Foreign()]})



@pytest.mark.parametrize("replacement", [False, True])
def test_original_claim_copy_reads_owned_storage_without_public_property(monkeypatch, replacement):
    from core.audit.claims import ClaimRevision
    from core.audit.conditional_member_copy import _conditional_claim_hypothesis
    value = {"mechanism": "original", "nested": {"items": ["condition"]}}
    revision = ClaimRevision(value, pass_id="original-claim-copy", file="source.c",
        function="copy", line_start=1)
    original = ClaimRevision.hypothesis
    calls = []
    def getter(instance):
        calls.append(instance)
        if replacement:
            raise AssertionError("foreign public hypothesis getter executed")
        return original.fget(instance)
    monkeypatch.setattr(ClaimRevision, "hypothesis", property(getter))
    copied = _conditional_claim_hypothesis(revision)
    assert copied == value and calls == []
    copied["nested"]["items"].append("owned copy mutation")
    assert _conditional_claim_hypothesis(revision) == value
    value["nested"]["items"].append("caller mutation")
    assert _conditional_claim_hypothesis(revision)["nested"]["items"] == ["condition"]


def test_original_claim_copy_refuses_foreign_storage_descriptor_without_getter(monkeypatch):
    from core.audit.claims import ClaimRevision
    from core.audit.conditional_member_copy import _conditional_claim_hypothesis
    revision = ClaimRevision({"mechanism": "original"}, pass_id="original-claim-copy",
        file="source.c", function="copy", line_start=1)
    calls = []
    def getter(instance):
        calls.append(instance)
        raise AssertionError("foreign private hypothesis descriptor executed")
    monkeypatch.setattr(ClaimRevision, "_hypothesis", property(getter), raising=False)
    with pytest.raises(ValueError, match="foreign field descriptor"):
        _conditional_claim_hypothesis(revision)
    assert calls == []


def test_original_claim_copy_refuses_foreign_nested_deepcopy_hook():
    from core.audit.claims import ClaimRevision
    from core.audit.conditional_member_copy import _conditional_claim_hypothesis
    revision = ClaimRevision({"mechanism": "original"}, pass_id="original-claim-copy",
        file="source.c", function="copy", line_start=1)
    calls = []
    class Foreign:
        def __deepcopy__(self, memo):
            calls.append(memo)
            raise AssertionError("foreign deepcopy executed")
    # Same original revision; mutation occurs after genuine constructor copy.
    object.__getattribute__(revision, "__dict__")["_hypothesis"]["foreign"] = Foreign()
    with pytest.raises(ValueError, match="non-original conditional copy type"):
        _conditional_claim_hypothesis(revision)
    assert calls == []



def _original_observation_DATA():
    # Exact original immutable DATA class, no fake checker/execution receipt.
    from core.audit.member_copy_observation import MemberCopyObservation
    return MemberCopyObservation(source_units=(), spans=(), member_type_spellings=("a", "b"),
        argument_roles=(), declared_cwe=None, class_admission="unavailable", claim_reference=None)


def test_original_observation_init_false_defaults_are_pinned_without_instance_storage():
    from core.audit.conditional_member_copy import _conditional_builtin_pin, _OBSERVATION_DEFAULTS
    value = _original_observation_DATA()
    assert all(name not in object.__getattribute__(value, "__dict__") for name, _ in _OBSERVATION_DEFAULTS)
    pinned = _conditional_builtin_pin(value)
    assert pinned[0] is type(value) and len(pinned[1]) == 12
    object.__setattr__(value, "authority", True)
    assert _conditional_builtin_pin(value) != pinned


@pytest.mark.parametrize("name", ["status", "contract", "authority", "source_verified", "unresolved"])
@pytest.mark.parametrize("descriptor", [False, True])
def test_original_observation_class_default_change_cannot_rebaseline(monkeypatch, name, descriptor):
    from core.audit.conditional_member_copy import _conditional_builtin_pin
    value = _original_observation_DATA()
    _conditional_builtin_pin(value)  # Original class defaults admit DATA shape only.
    calls = []
    def getter(instance):
        calls.append(instance)
        raise AssertionError("foreign observation default getter executed")
    changed = {"status": "changed", "contract": "foreign", "authority": True,
        "source_verified": True, "unresolved": ("foreign",)}
    monkeypatch.setattr(type(value), name, property(getter) if descriptor else changed[name])
    with pytest.raises(ValueError, match="original observation default changed"):
        _conditional_builtin_pin(value)
    assert calls == []
