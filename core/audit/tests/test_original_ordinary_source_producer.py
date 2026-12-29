"""UNRUN source controls: real factory/review/StudySubjects/ledger issuance.

The study intercept observes the actual production begin path and deliberately
stops BEFORE study admission/provider dispatch. This is not study-wire proof,
completion, ACK, Full ownership, or a restored-credit grant. Initial review uses
the original SDK fixture's HTTPX MockTransport. No private registry is populated.
"""
from contextlib import contextmanager
from dataclasses import replace
import json
import time

import pytest
from core.audit import knowledge_resume_normal as normal, knowledge_study as study
from core.audit import orchestrator
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.llm_review import make_review_fn
from core.audit.run_lock import acquire_run_lock
from core.concepts.subject_study import SubjectDispatchRefused
from core.json import save_json
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


# These controls test original capture/admission ownership, not the production
# security prompt's full findings/refutation output contract. Use the supported
# original make_review_fn overrides rather than enlarging/bypassing governors.
SOURCE_ONLY_REVIEW_SCHEMA = {
    "type": "object",
    "properties": {
        "status": {"type": "string", "enum": ["clean"]},
        "body": {"type": "string"},
        "reading_list": {"type": "array", "items": {
            "type": "object", "properties": {
                "subject": {"type": "string"}, "context": {"type": "string"}},
            "required": ["subject", "context"], "additionalProperties": False}},
    },
    "required": ["status", "body", "reading_list"],
    "additionalProperties": False,
}


def make_original_source_review(client):
    return make_review_fn(client,
        system_prompt="Inspect only the supplied source. Return the bounded source-test JSON.",
        schema=SOURCE_ONLY_REVIEW_SCHEMA, escalate_clean=False)


@contextmanager
def original_native_case(sdk_clients, tmp_path, *, study_job_call_limit=2, token_cap=10000,
                         provider_kind="openai", model_name=None, enable_caching=False, existing_target=None,
                         include_unrelated=False, checkpoint_io_timeout_s=30.0, before_runtime_configure=None, additional_model_names=()):
    target = tmp_path / "target" if existing_target is None else existing_target
    source = "class foo_t:\n    pass\ndef caller():\n    return foo_t()\n"
    if include_unrelated:
        source += "\ndef unrelated():\n    return 0\n"
    if existing_target is None:
        target.mkdir(parents=True)
        (target / "unit.py").write_text(source)
    else:
        # Reuse the real root and its reviewed function. The caller may have added
        # lines below it; it then decides what that means for the review.
        assert (target / "unit.py").read_bytes().startswith(source.encode())
    out = tmp_path / "run"
    sdk_kwargs = dict(run_dir=out, max_calls=8, token_cap=token_cap)
    if enable_caching:
        sdk_kwargs["enable_caching"] = True
    if model_name is not None:
        sdk_kwargs["model_name"] = model_name
    if additional_model_names:
        sdk_kwargs["additional_model_names"] = additional_model_names
    # Existing keyword-only adapters retain their original default-provider API.
    # Explicit provider selection is needed only by the Anthropic companion.
    if provider_kind == "openai":
        bundle = sdk_clients(**sdk_kwargs)
    else:
        bundle = sdk_clients(provider_kind, **sdk_kwargs)
    assert bundle.client.config.max_tokens_per_scan == token_cap
    assert bundle.client.config.max_cost_per_scan == 0.12
    assert bundle.client.config.primary_model.max_tokens == 16
    # At the original transport seam an accepted quote must still fit the
    # UNCHANGED fixture governor; this is observation, not a budget adjustment.
    bundle.state["original_source_quote_tokens"] = []
    def bounded_original_wire(request):
        if include_unrelated:
            from core.audit.knowledge_calls import _current, _Scope
            from core.audit import primary_review_input as primary
            scope = _current.get()
            receipt = primary._active_primary.get()
            assert type(scope) is _Scope and not scope.closed.is_set()
            assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
            with bundle.client._stats_lock:
                active = tuple(bundle.client._prepared_resource_reservations)
            matching = [item for item in bundle.client._attempt_reservation_store.pending()
                if item['attempt_id'] in active and item['work_id'] == scope.work_id
                and tuple(item['beneficiaries']) == scope.beneficiaries]
            assert len(matching) == 1
            row, = matching
        else:
            row, = bundle.client._attempt_reservation_store.pending()
        tokens = row["reservation_tokens"]
        assert type(tokens) is int and 0 < tokens <= bundle.client.config.max_tokens_per_scan
        assert 0 <= row["reservation_usd"] <= bundle.client.config.max_cost_per_scan
        body = json.loads(request.content)
        user = "\n".join(message["content"] for message in body["messages"]
                         if message["role"] == "user" and type(message["content"]) is str)
        if include_unrelated:
            occurrence = receipt.owner.occurrence
            expected = {('unit.py','caller',3): ('def caller():','return foo_t()'),
                        ('unit.py','unrelated',6): ('def unrelated():','return 0')}
            assert occurrence in expected
            assert all(part in user for part in expected[occurrence])
        else:
            assert "def caller():" in user and "return foo_t()" in user
        bundle.state["original_source_quote_tokens"].append(tokens)
    bundle.state["handler"] = bounded_original_wire
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve()),
        "checkpoint_io_timeout_s": checkpoint_io_timeout_s})
    config = orchestrator.OrchestratorConfig(target_path=target, out_dir=out,
        checkpoint_io_timeout_s=checkpoint_io_timeout_s)
    config.llm_budget_client = bundle.client
    if include_unrelated:
        config.inventory = {'files':[{'path':'unit.py','items':[
            {'kind':'function','name':'caller','line_start':3,'line_end':4,'sloc':2},
            {'kind':'function','name':'unrelated','line_start':6,'line_end':7,'sloc':2}]}]}
    config._knowledge_checkpoint_requirement = "required"
    config._knowledge_checkpoint_policy = "bc63-core-v1"
    config.study_job_call_limit = study_job_call_limit
    config.run_deadline_monotonic = time.monotonic() + 120
    handle = acquire_run_lock(out, "owned-original-source-producer")
    assert handle is not None and handle.held
    runtime = None
    try:
        if before_runtime_configure is not None:
            before_runtime_configure(config)
        runtime = normal.initialize_original_normal_runtime(
            config, deadline_monotonic=config.run_deadline_monotonic)
        assert runtime is normal.original_normal_runtime(config)
        ctx = {"file": "unit.py", "function": "caller", "line_start": 3,
               "line_end": 4, "source": "def caller():\n    return foo_t()\n", "language": "python"}
        yield runtime, config, ctx, bundle
    finally:
        try:
            if runtime is not None:
                runtime.close("owned original producer control")
        finally:
            handle.release()


def _reading_response(response):
    payload = {"status": "clean", "body": "Source only; declaration needed.",
               "reading_list": [{"subject": "foo_t", "context": "construction"}]}
    if "choices" in response:
        # Existing OpenAI fixture payload and tool/text behavior unchanged.
        message = response["choices"][0]["message"]
        if message.get("tool_calls"):
            message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
        else:
            message["content"] = json.dumps(payload)
    else:
        # Actual Anthropic SDK HTTPX MockTransport response vocabulary.
        # Preserve its id/name/usage envelope; supply only scripted model JSON.
        for block in response["content"]:
            if block.get("type") == "tool_use":
                block["input"] = json.loads(json.dumps(payload))
            elif block.get("type") == "text":
                block["text"] = json.dumps(payload)
    return response


def _issue_original_requests(runtime, config, ctx, bundle):
    bundle.state["transform"] = _reading_response
    original = make_original_source_review(bundle.client)
    selected = runtime.wrap_primary_source_review(original)
    issued = []
    def actual_unit(gap):
        key = runtime._gap_key(gap)
        lease = runtime._resume_original_issued_unit(key)
        assert lease is not None and lease.runtime is runtime
        issued.append(lease)
        return selected(ctx, config)
    result = runtime.wrap_unit(actual_unit)({"file": "unit.py", "name": "caller", "line_start": 3})
    assert result is not None and len(bundle.state["requests"]) == 1
    assert len(bundle.state["original_source_quote_tokens"]) == 1
    assert len(issued) == 1 and issued[0].retired.is_set() and issued[0].lease.closed.is_set()
    # Read the actual accepted records; never install a request/cycle/owner.
    with runtime._lock:
        requests = tuple(value for value in runtime._requests.values() if value.kind == "target_study")
    assert len(requests) == 1
    return requests


def test_original_fresh_factory_issues_current_ordinary_dispatch(sdk_clients, tmp_path, monkeypatch):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        requests = _issue_original_requests(runtime, config, ctx, bundle)
        begin = runtime.begin_original_ordinary_source_dispatch
        seen = []
        def observe_actual_begin(**kwargs):
            subjects, packet = kwargs["subjects"], kwargs["packet"]
            assert type(subjects) is study.StudySubjects
            assert subjects.current_packet() is packet
            token, reason = begin(**kwargs)
            assert token is not None and reason == ""
            assert runtime.original_ordinary_study_dispatch_current(kwargs["requests"], token)
            seen.append(token)
            runtime.finish_source_dispatch(token)
            assert not runtime.original_ordinary_study_dispatch_current(kwargs["requests"], token)
            raise SubjectDispatchRefused("owned stop after real original issuance; before debit")
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", observe_actual_begin)
        study.study_batch(requests, runtime, config, orchestrator.OrchestratorResult(),
                          checklist={}, should_stop=lambda: False)
        assert len(seen) == 1
        assert len(bundle.state["requests"]) == 1  # No study SDK/wire/acceptance claim.


def test_generic_begin_copy_and_replay_never_gain_ordinary_issuance(sdk_clients, tmp_path, monkeypatch):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        requests = _issue_original_requests(runtime, config, ctx, bundle)
        original_begin = runtime.begin_original_ordinary_source_dispatch
        seen = []
        def observe_actual_begin(**kwargs):
            _subjects, packet, submitted = kwargs["subjects"], kwargs["packet"], kwargs["requests"]
            token, reason = runtime.begin_source_dispatch(requests=submitted, packet=packet,
                jobs=kwargs["jobs"], owner_id=kwargs["owner_id"])
            assert token is not None and reason == ""
            assert not runtime.original_ordinary_study_dispatch_current(submitted, token)
            runtime.finish_source_dispatch(token)
            copied_packet = replace(packet)
            refused, _ = original_begin(**{**kwargs, "packet": copied_packet})
            assert refused is None
            replay = study._ReplaySubjects(packet, on_update=runtime.notify)
            assert study._original_ordinary_source_descriptor(runtime, replay, submitted) is None
            real, reason = original_begin(**kwargs)
            assert real is not None and reason == ""
            assert not runtime.original_ordinary_study_dispatch_current(submitted, replace(real))
            assert runtime.original_ordinary_study_dispatch_current(submitted, real)
            seen.append(real)
            runtime.finish_source_dispatch(real)
            raise SubjectDispatchRefused("owned stop after negative pairs; before debit")
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", observe_actual_begin)
        study.study_batch(requests, runtime, config, orchestrator.OrchestratorResult(),
                          checklist={}, should_stop=lambda: False)
        assert len(seen) == 1 and len(bundle.state["requests"]) == 1


def test_native_unselected_review_refuses_before_worker(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        calls = []
        def worker(*args):
            calls.append(args)
            raise AssertionError("unselected renderer must not run")
        with pytest.raises(KnowledgeCallRefused, match="original_native_review_producer_unselected"):
            runtime.wrap_review(worker)(ctx, config)
        assert calls == [] and bundle.state["requests"] == []


@pytest.mark.parametrize("study_job_call_limit", [None, 2], ids=["uncapped", "cap2"])
@pytest.mark.parametrize("invalidator", ["ledger_replaced", "cap_selection_changed", "unknown", "retired"])
def test_native_ordinary_dispatch_rejects_changed_custody_before_wire(
        sdk_clients, tmp_path, monkeypatch, study_job_call_limit, invalidator):
    from core.audit.study_job_ledger import SourceDispatchLedger, SemanticStudyJobLedger
    with original_native_case(sdk_clients, tmp_path,
                              study_job_call_limit=study_job_call_limit) as (runtime, config, ctx, bundle):
        requests = _issue_original_requests(runtime, config, ctx, bundle)
        begin = runtime.begin_original_ordinary_source_dispatch
        seen = []
        def observe_actual_begin(**kwargs):
            token, reason = begin(**kwargs)
            assert token is not None and reason == ""
            assert runtime.original_ordinary_study_dispatch_current(requests, token)
            ledger = runtime._dispatch_ledger(token)
            assert ledger is not None
            capped, ordinary = runtime._study_jobs, runtime._ordinary_dispatch_custody
            try:
                if invalidator == "ledger_replaced":
                    if capped is None:
                        runtime._ordinary_dispatch_custody = SourceDispatchLedger()
                    else:
                        runtime._study_jobs = SemanticStudyJobLedger(study_job_call_limit)
                elif invalidator == "cap_selection_changed":
                    runtime._study_jobs = SemanticStudyJobLedger(2) if capped is None else None
                elif invalidator == "unknown":
                    runtime.mark_source_dispatch_unknown(token)
                else:
                    runtime.finish_source_dispatch(token)
                assert not runtime.original_ordinary_study_dispatch_current(requests, token)
                with pytest.raises(KnowledgeCallRefused):
                    runtime.source_dispatch_valid(token)
                assert runtime.admit_source_attempt(requests, dispatch_lease=token) is False
            finally:
                runtime._study_jobs, runtime._ordinary_dispatch_custody = capped, ordinary
                runtime.finish_source_dispatch(token)
            assert not runtime.original_ordinary_study_dispatch_current(requests, token)
            seen.append(token)
            raise SubjectDispatchRefused("owned negative control before study wire")
        monkeypatch.setattr(runtime, "begin_original_ordinary_source_dispatch", observe_actual_begin)
        study.study_batch(requests, runtime, config, orchestrator.OrchestratorResult(),
                          checklist={}, should_stop=lambda: False)
        assert len(seen) == 1 and len(bundle.state["requests"]) == 1
