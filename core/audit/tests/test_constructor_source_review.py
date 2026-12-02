"""Constructor bodies remain reviewable without claiming construction dispatch."""
import pytest
from core.audit.context import assemble_context
from core.audit.constructor_definition_input import (
    ConstructorMethodInput, capture_constructor_definition, capture_constructor_method,
)
from core.audit.tests.test_original_primary_source_foundation import original_case
from core.audit import primary_review_input as primary
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients
from core.audit.corpus.tests.test_original_corpus_lifecycle import (
    _case, release_test_run_lock as release_test_run_lock,
)

# Deliberately outside the ordinary-constructor adapter: inheritance, aliasing,
# an effectful module statement, and a second class with the same method name.
SOURCE = """setup()
class URL(Base):
    def __init__(self, value):
        self.value = value

alias = URL
class Other:
    def __init__(self, value):
        self.other = value
"""


def context(tmp_path, *, line=3, end=4):
    return assemble_context(target_path=tmp_path, file_path="owned.py",
        function_name="__init__", line_start=line, line_end=end,
        caller_contract=False)


def test_actual_context_and_original_factory_review_constructor_body(tmp_path):
    path, config, runtime, ctx, calls, original = original_case(tmp_path)
    path.write_text(SOURCE)
    ctx.clear()
    ctx.update(context(tmp_path))
    assert ctx["function_qualified"] == "URL.__init__"
    assert capture_constructor_definition(tmp_path, "owned.py", 3) is None
    outcome = runtime.wrap_primary_source_review(original)(ctx, config)
    assert outcome is not None and len(calls) == 1
    receipt = calls[0][1]
    assert type(receipt.constructor_definition) is ConstructorMethodInput
    assert receipt.constructor_context is None
    assert receipt.qualification == "URL.__init__"
    assert calls[0][2] is True
    assert primary._primary_delivery_observation(receipt)["authority"] is False
    with pytest.raises(primary.SourceFoundationUnavailable):
        primary._require_completion_or_publication(outcome)


def test_same_named_constructor_is_bound_to_actual_class_and_line(tmp_path):
    path, config, runtime, ctx, calls, original = original_case(tmp_path)
    path.write_text(SOURCE)
    ctx.clear()
    ctx.update(context(tmp_path, line=8, end=9))
    assert ctx["function_qualified"] == "Other.__init__"
    runtime.wrap_primary_source_review(original)(ctx, config)
    assert len(calls) == 1
    assert calls[0][1].constructor_definition.line == 8


@pytest.mark.parametrize("change", ["wrong_name", "wrong_line", "source_changed", "injected_frame"])
def test_invalid_or_stale_method_source_stays_unavailable(tmp_path, change):
    path, config, runtime, _, calls, original = original_case(tmp_path)
    path.write_text(SOURCE)
    ctx = context(tmp_path)
    if change == "wrong_name":
        ctx["function_qualified"] = "Other.__init__"
    elif change == "wrong_line":
        ctx["line_start"] = 8
    elif change == "source_changed":
        path.write_text(SOURCE.replace("self.value = value", "self.value = None"))
    else:
        ctx["_constructor_context_frame"] = object()
    with pytest.raises(ValueError, match="original_input_unavailable"):
        runtime.wrap_primary_source_review(original)(ctx, config)
    assert calls == []


@pytest.mark.parametrize("source", [
    "class URL:\n    def __init__(self): pass\n    def __init__(self): pass\n",
    "class URL:\n    def __init__(self): pass\nclass URL:\n    def __init__(self): pass\n",
])
def test_ambiguous_qualified_declarations_do_not_acquire_method_input(tmp_path, source):
    (tmp_path / "owned.py").write_text(source)
    assert capture_constructor_method(tmp_path, "owned.py", 2) is None
    ctx = context(tmp_path, line=2, end=2)
    assert "function_qualified" not in ctx


def test_measured_qualification_invalidates_after_capture(tmp_path):
    path, config, runtime, ctx, calls, original = original_case(tmp_path)
    path.write_text(SOURCE)
    ctx.clear()
    ctx.update(context(tmp_path))
    runtime.wrap_primary_source_review(original)(ctx, config)
    receipt = calls[0][1]
    assert receipt.current(ctx)
    ctx["function_qualified"] = "Other.__init__"
    assert not receipt.current(ctx)


def test_context_produced_caller_hint_does_not_gain_constructor_authority(tmp_path):
    path, config, runtime, ctx, calls, original = original_case(tmp_path)
    path.write_text(SOURCE)
    (tmp_path / "caller.py").write_text("def make(value):\n    return URL(value)\n")
    ctx.clear()
    ctx.update(assemble_context(target_path=tmp_path, file_path="owned.py",
        function_name="__init__", line_start=3, line_end=4, caller_contract=False,
        context_map={"call_edges": [{"callee": "__init__", "callee_file": "owned.py",
            "caller": "make", "caller_file": "caller.py"}]}))
    assert ctx["callers"] and ctx["callers"][0]["file"] == "caller.py"
    assert ctx["function_qualified"] == "URL.__init__"
    outcome = runtime.wrap_primary_source_review(original)(ctx, config)
    assert len(calls) == 1
    receipt = calls[0][1]
    assert type(receipt.constructor_definition) is ConstructorMethodInput
    assert receipt.constructor_context is None
    assert primary._primary_delivery_observation(receipt)["authority"] is False
    with pytest.raises(primary.SourceFoundationUnavailable):
        primary._require_completion_or_publication(outcome)




@pytest.mark.parametrize("stale", [False, True], ids=["current", "changed-before-dispatch"])
def test_real_corpus_pipeline_constructor_sdk_source_binding(tmp_path, monkeypatch, sdk_clients, stale):
    import json
    import time
    from types import SimpleNamespace
    from core.audit import knowledge_resume_normal as normal
    from core.audit import orchestrator
    from core.audit.corpus import run_corpus
    from core.audit.run_lock import original_process_run_lock, RUN_LOCK_NAME
    from core.llm import transcript
    from core.run.metadata import load_run_metadata

    target, out, label = _case(tmp_path, monkeypatch)
    path = target / "unit.py"
    path.write_text(SOURCE)
    label.function_id = "unit.py:URL.__init__"
    label.source.line_start = 3
    label.source.line_end = 4
    bundle = sdk_clients(cap=20, token_cap=1000000, run_dir=None, prepared=False)
    monkeypatch.setattr(transcript, "build_llm_client", lambda **kwargs: bundle.client)
    response_body = {
        "hypothesis": "", "counter_hypothesis": "", "counter_direction": "refutes_vuln",
        "hypotheses": [], "body": "Measured constructor body; no construction or caller proof.",
        "cwe": "", "verdict_rationale": "No finding asserted by this source fixture.",
        "status": "clean", "reading_list": [], "language_reference_requests": [],
    }

    def transform(response):
        message = response["choices"][0]["message"]
        arguments = json.dumps(response_body)
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = arguments
        else:
            message["content"] = arguments
        return response

    bundle.state["transform"] = transform
    observed = []

    def admitted(config, review_fn, **kwargs):
        # The original pipeline built both the configured SDK and real config;
        # the original corpus producer already owns lock, lifecycle and config.
        assert config.llm_budget_client is bundle.client
        assert original_process_run_lock(out / RUN_LOCK_NAME).held
        assert load_run_metadata(out)["status"] == "running"
        config.run_deadline_monotonic = time.monotonic() + 30
        runtime = normal.initialize_original_normal_runtime(
            config, deadline_monotonic=config.run_deadline_monotonic)
        try:
            ctx = orchestrator._build_context(config,
                {"file": "unit.py", "name": "__init__", "line_start": 3, "line_end": 4},
                {}, None)
            assert ctx["function_qualified"] == "URL.__init__"
            selected = runtime.wrap_primary_source_review(review_fn)
            def original_unit(gap):
                key = runtime._gap_key(gap)
                issued = runtime._resume_original_issued_unit(key)
                assert issued is not None and issued.runtime is runtime
                if stale:
                    path.write_text(SOURCE.replace("self.value = value", "self.value = None"))
                return selected(ctx, config)
            invoke = runtime.wrap_unit(original_unit)
            gap = {"file": "unit.py", "name": "__init__", "line_start": 3}
            if stale:
                with pytest.raises(ValueError, match="original_input_unavailable"):
                    invoke(gap)
                assert bundle.state["requests"] == []
            else:
                def wire_observation(request):
                    receipt = primary.native_primary_input(ctx)
                    assert type(receipt.constructor_definition) is ConstructorMethodInput
                    assert receipt.qualification == "URL.__init__"
                    assert receipt.constructor_context is None
                    observed.append(receipt)
                bundle.state["handler"] = wire_observation
                outcome = invoke(gap)
                assert outcome.status == "clean" and not outcome.evidence_tool
                assert len(bundle.state["requests"]) == bundle.client._governed_calls == 1
                assert len(observed) == 1
                assert bundle.client.reported_spend_usd > 0
                assert not bundle.client.pending_usage_reservations
                assert bundle.client._attempt_reservation_store.pending() == []
                assert primary._primary_delivery_observation(observed[0])["authority"] is False
            return SimpleNamespace(terminated_by="complete")
        finally:
            runtime.close("constructor-sdk-source-control")

    monkeypatch.setattr(orchestrator, "run_orchestrator", admitted)
    run_corpus._run_audit_on_target(target, [label], out_dir=out, model="gpt-4o", static_only=True,
        run_budget=run_corpus.CorpusBudget(20, 60, group_cap=20))
    assert load_run_metadata(out)["status"] == "completed"
    assert len(bundle.state["requests"]) == (0 if stale else 1)
