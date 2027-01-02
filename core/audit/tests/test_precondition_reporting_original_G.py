"""Post-loop observations must not mutate an originally acknowledged review."""
from copy import deepcopy
from contextlib import contextmanager
import json
import time
from core.audit import knowledge_resume_normal as normal
from core.audit.run_lock import acquire_run_lock
from core.json import save_json
import pytest
from core.audit import orchestrator as orch, ordinary_primary_publication as publication
from core.audit.primary_review_input import SourceFoundationUnavailable
from core.audit.tests.conftest import (
    _isolated_mac_keys as _isolated_mac_keys,
    _isolated_scorecard_sidecar as _isolated_scorecard_sidecar,
    _reset_llm_egress_state as _reset_llm_egress_state,
)
from core.audit.tests.test_ordinary_primary_durable_G import (
    invoke_actual_processor, closed_optional_metadata as closed_optional_metadata,
)
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients

pytestmark = pytest.mark.fresh_process(whole_file=True)

@contextmanager
def original_reporting_case(sdk_clients, tmp_path, *, study_job_call_limit=2, token_cap=10000,
                         provider_kind="openai", model_name=None, enable_caching=False, existing_target=None,
                         include_unrelated=False, checkpoint_io_timeout_s=30.0, before_runtime_configure=None, additional_model_names=(), fixture_source=None):
    target = tmp_path / "target" if existing_target is None else existing_target
    source = fixture_source or "class foo_t:\n    pass\ndef caller():\n    return foo_t()\n"
    if include_unrelated:
        source += "\ndef unrelated():\n    return 0\n"
    if existing_target is None:
        target.mkdir(parents=True)
        (target / "unit.py").write_text(source)
    else:
        # Reuse real unchanged bytes/root; never rewrite-and-waive source version.
        assert (target / "unit.py").read_bytes() == source.encode()
    out = tmp_path / "run"
    sdk_kwargs = dict(run_dir=out, max_calls=8, token_cap=token_cap, cap=2.0)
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
    assert bundle.client.config.max_cost_per_scan == 2.0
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
            assert "def caller():" in user and source.splitlines()[3].strip() in user
        bundle.state["original_source_quote_tokens"].append(tokens)
    bundle.state["handler"] = bounded_original_wire
    save_json(out / "audit-run-config.json", {"target_path": str(target.resolve()),
        "checkpoint_io_timeout_s": checkpoint_io_timeout_s})
    config = orch.OrchestratorConfig(target_path=target, out_dir=out,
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
               "line_end": 4, "source": "".join(source.splitlines(True)[2:4]), "language": "python"}
        yield runtime, config, ctx, bundle
    finally:
        try:
            if runtime is not None:
                runtime.close("owned original producer control")
        finally:
            handle.release()


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("phase", ["precondition-check", "deferred-claim"])
def test_original_ack_survives_observational_precondition_reporting(
        sdk_clients, tmp_path, monkeypatch, phase):
    payload = {
        "hypothesis": "Caller may omit a count bound.",
        "hypotheses": [{"mechanism": "Caller may omit a count bound.",
                        "confidence": "medium", "counter": "Caller may validate the count.",
                        "counter_scope": "cross_function", "guard_type": "bounds",
                        "assumed_property": "Caller validates the count."}],
        "counter_hypothesis": "Caller may validate the count.",
        "counter_direction": "refutes_vuln", "cwe": "CWE-190",
        "verdict_rationale": "Unverified source-only concern.",
        "reading_list": [], "language_reference_requests": [],
        "preconditions": [{"assumption": "Caller does not bound count.",
                           "check_type": "caller_bounds_checks",
                           "location": {"file": "unit.py", "function": "caller"},
                           "expect_absent": True, "parameter": "count"}],
    }
    events = []
    original_audit = orch.append_audit_log

    def observe(out_dir, event):
        events.append(deepcopy(event))
        return original_audit(out_dir, event)

    monkeypatch.setattr(orch, "append_audit_log", observe)
    with original_reporting_case(sdk_clients, tmp_path, token_cap=300000) as (
            runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle, status="suspicious", payload_update=payload,
                production_schema=True)
            assert len(receipts) == len(bundle.state["requests"]) == 1
            assert outcome.review_result["preconditions"] == payload["preconditions"]
            original = publication.require_original_completion_or_publication(outcome)
            review = deepcopy(outcome.review_result)
            if phase == "precondition-check":
                orch._promote_suspicious_preconditions(result, config)
                assert any(e.get("action") == "precondition_verification"
                           and e.get("role") == "postloop-check-observation-not-authority"
                           and e["verification"]["checks"] for e in events)
            else:
                orch._note_ambiguous_claim_material(
                    outcome, outcome.hypothesis, config,
                    phase="precondition-promotion", reason="ambiguous-claim-material")
                assert any(e.get("action") == "claim_material_deferred"
                           and e.get("reason") == "ambiguous-claim-material"
                           and e.get("adjudication") == "unverified" for e in events)
            # Validate the original G before asserting equality: the preimage
            # therefore exposes the actual material_not_current refusal.
            assert publication.require_original_completion_or_publication(outcome) is original
            assert outcome.review_result == review and result.outcomes == [outcome]
            assert outcome.status == "suspicious" and len(bundle.state["requests"]) == 1
            orch._resolve_gate_demoted(result, config, checklist=config.inventory,
                                       available_tools={}, mechanical_findings={})
            current, = result.outcomes
            assert publication.require_original_completion_or_publication(current)
            # Reporting conservation never exempts real canonical changes.
            for field in ("status", "hypothesis", "precondition"):
                if field == "precondition":
                    row = current.review_result["preconditions"][0]
                    old = row["parameter"]
                    row["parameter"] = "changed-count"
                else:
                    old = getattr(current, field)
                    setattr(current, field, "finding" if field == "status" else "changed-claim")
                with pytest.raises(SourceFoundationUnavailable,
                                   match="original_ordinary_G_completion_or_publication_unavailable"):
                    publication.require_original_completion_or_publication(current)
                if field == "precondition":
                    row["parameter"] = old
                else:
                    setattr(current, field, old)
                assert publication.require_original_completion_or_publication(current)
            assert bundle.client.config.max_cost_per_scan == 2.0
            assert bundle.client._attempt_reservation_store.pending() == []


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_positive_precondition_defers_without_replacing_current_G(
        sdk_clients, tmp_path, monkeypatch):
    events = []
    original_audit = orch.append_audit_log
    def observe(out_dir, event):
        events.append(deepcopy(event))
        return original_audit(out_dir, event)
    monkeypatch.setattr(orch, "append_audit_log", observe)
    source = 'class foo_t:\n    pass\ndef caller():\n    return open("report.txt")\n'
    payload = {
        "hypothesis": "An unvalidated path reaches a file-opening API.",
        "hypotheses": [{"mechanism": "An unvalidated path reaches a file-opening API.",
                        "confidence": "medium", "counter": "The path may already be constrained.",
                        "counter_scope": "cross_function", "guard_type": "validation",
                        "assumed_property": "The input path is constrained."}],
        "counter_hypothesis": "The path may already be constrained.",
        "counter_direction": "refutes_vuln", "cwe": "CWE-22",
        "verdict_rationale": "Source observation is not a licensed native replacement.",
        "reading_list": [], "language_reference_requests": [],
        "preconditions": [{"assumption": "This function reaches a file-opening API.",
                           "check_type": "function_reaches_sink",
                           "location": {"file": "unit.py", "function": "caller"},
                           "expect_absent": False}],
    }
    with original_reporting_case(sdk_clients, tmp_path, token_cap=300000,
                                 fixture_source=source) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            prior, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle, status="suspicious", payload_update=payload,
                production_schema=True)
            assert len(receipts) == len(bundle.state["requests"]) == 1
            commit = publication.require_original_completion_or_publication(prior)
            review = deepcopy(prior.review_result)
            orch._promote_suspicious_preconditions(result, config)
            verification, = [e["verification"] for e in events
                              if e.get("action") == "precondition_verification"]
            assert verification["all_supported"] is True
            assert verification["checks"][0]["grade"] == "structural"
            assert any(e.get("action") == "precondition_promotion_deferred"
                       and e.get("reason") == "original_precondition_transition_unavailable"
                       and e.get("prior_retained") is True for e in events)
            assert result.outcomes == [prior] and prior.status == "suspicious"
            assert prior.review_result == review and result.precondition_promoted == 0
            assert "Native precondition promotion is unavailable; original assessment retained." in result.processing_limitations
            assert publication.require_original_completion_or_publication(prior) is commit
            orch._resolve_gate_demoted(result, config, checklist=config.inventory,
                                       available_tools={}, mechanical_findings={})
            assert publication.require_original_completion_or_publication(result.outcomes[0])


def test_legacy_positive_precondition_keeps_detached_promoted_review(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.py").write_text('def caller():\n    return open("report.txt")\n')
    prior = orch.ReviewOutcome(file="unit.py", function="caller", line=1,
        status="suspicious", body="Legacy source-only review.",
        hypothesis="An input path reaches a file-opening API.",
        review_result={"hypothesis": "An input path reaches a file-opening API.",
                       "preconditions": [{"assumption": "The function reaches a file-opening API.",
                         "check_type": "function_reaches_sink",
                         "location": {"file": "unit.py", "function": "caller"},
                         "expect_absent": False}]})
    result = orch.OrchestratorResult(outcomes=[prior], suspicious=1)
    (tmp_path / "run").mkdir()
    config = orch.OrchestratorConfig(target_path=target, out_dir=tmp_path / "run")
    orch._promote_suspicious_preconditions(result, config)
    promoted, = result.outcomes
    assert promoted is not prior and promoted.status == "finding"
    assert result.precondition_promoted == 1
    assert promoted.review_result["precondition_verification"]["all_supported"] is True
    assert promoted.review_result is not prior.review_result
    assert promoted.review_result["preconditions"] is not prior.review_result["preconditions"]
    promoted.review_result["preconditions"][0]["assumption"] = "changed candidate observation"
    assert prior.review_result["preconditions"][0]["assumption"] == "The function reaches a file-opening API."


@pytest.mark.fresh_process
@pytest.mark.slow
def test_original_clean_ack_survives_refuted_dispatch_cwe_inference(
        sdk_clients, tmp_path, monkeypatch):
    payload = {
        "hypothesis": "Integer overflow in right-shift operation.",
        "hypotheses": [{"mechanism": "Integer overflow in right-shift operation.",
                        "confidence": "refuted", "counter": "The shift is defined.",
                        "counter_scope": "local", "guard_type": None,
                        "assumed_property": None}],
        "counter_hypothesis": "The shift is defined.",
        "counter_direction": "refutes_vuln", "cwe": "",
        "verdict_rationale": "Valid fixed-width encoding.",
        "reading_list": [], "language_reference_requests": [],
    }
    seeded = []
    def chain(hypothesis, file_path, cwe="", **kwargs):
        seeded.append(cwe)
        return []
    monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", chain)
    monkeypatch.setattr(orch, "_run_tool_chain", lambda *a, **k: [])
    with original_reporting_case(sdk_clients, tmp_path, token_cap=300000) as (
            runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle, status="clean", payload_update=payload,
                production_schema=True)
            original = publication.require_original_completion_or_publication(outcome)
            before = deepcopy(outcome.review_result)
            orch._promote_clean_refuted(result, config, checklist=config.inventory)
            assert publication.require_original_completion_or_publication(outcome) is original
            assert seeded and set(seeded) == {"CWE-190"}
            assert outcome.review_result == before and result.outcomes == [outcome]
            assert outcome.status == "clean" and len(bundle.state["requests"]) == 1
            # Real material changes still fail the original identity gate.
            outcome.review_result["hypothesis"] = "changed canonical claim"
            with pytest.raises(SourceFoundationUnavailable,
                               match="original_ordinary_G_completion_or_publication_unavailable"):
                publication.require_original_completion_or_publication(outcome)


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("phase", ["critique-suspicious", "primary", "zero-dispatch", "secondary"])
@pytest.mark.parametrize("old_stamping_behavior", [False, True])
def test_original_ack_at_each_observational_cwe_classification_boundary(
        sdk_clients, tmp_path, monkeypatch, phase, old_stamping_behavior):
    """Reach genuine post-ACK calls; stop before independent downstream writes.

    The negative control replays only the historical inferred-CWE write
    after classification. It is a metadata-write replay, not an old-source run.
    No checker receipt, promotion, or whole-pass completion is manufactured.
    """
    class ClassificationObserved(BaseException):
        pass
    mechanism = "Integer overflow in count arithmetic."
    payload = {
        "hypothesis": mechanism,
        "hypotheses": [{"mechanism": mechanism, "confidence": "medium"},
                       {"mechanism": "Integer overflow in a secondary count.",
                        "confidence": "medium"}],
        "counter_hypothesis": "", "counter_direction": "supports_vuln", "cwe": "",
        "verdict_rationale": "An unverified arithmetic concern.",
        "reading_list": [], "language_reference_requests": [],
    }
    # All actual tool/provider work remains at the maintained owned SDK seam.
    monkeypatch.setattr(orch, "_run_tool_chain", lambda *a, **k: [])
    monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *a, **k: [])
    monkeypatch.setattr(orch, "_has_refuting_counter", lambda *a, **k: False)
    with original_reporting_case(sdk_clients, tmp_path, token_cap=300000) as (
            runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle,
                status="suspicious",
                payload_update=payload, production_schema=True)
            original = publication.require_original_completion_or_publication(outcome)
            before = deepcopy(outcome.review_result)
            assert not before.get("cwe_inferred")
            helper = orch._effective_cwe
            reached = []
            def classify(current, counters=None, *, stamp_review=True):
                assert current is outcome and stamp_review is True
                value = helper(current, counters)
                if old_stamping_behavior:
                    # Replay the historical metadata write only; the new
                    # ACK-aware classifier itself stays unchanged.
                    current.review_result["cwe_inferred"] = value
                reached.append(value)
                raise ClassificationObserved
            monkeypatch.setattr(orch, "_effective_cwe", classify)
            config.critique_interval = 1
            config.zero_dispatch_resweep_seconds = 30
            config._presweep_loss_warned = True
            with pytest.raises(ClassificationObserved):
                if phase.startswith("critique-"):
                    orch._run_critique(result, config)
                elif phase == "primary":
                    orch._promote_suspicious_one(result, config, 0, outcome,
                                                 checklist=config.inventory, synthesis_queue=[])
                elif phase == "zero-dispatch":
                    orch._resweep_zero_dispatch_suspicious(result, config,
                        checklist=config.inventory, max_workers=1)
                else:
                    orch._dispatch_secondary_hypotheses(result, config,
                                                        checklist=config.inventory)
            assert reached == ["CWE-190"] and len(bundle.state["requests"]) == 1
            if old_stamping_behavior:
                assert outcome.review_result["cwe_inferred"] == "CWE-190"
                with pytest.raises(SourceFoundationUnavailable,
                                   match="original_ordinary_G_completion_or_publication_unavailable"):
                    publication.require_original_completion_or_publication(outcome)
                # Restore only test-owned mutation for orderly fixture cleanup.
                outcome.review_result.clear()
                outcome.review_result.update(before)
            else:
                assert outcome.review_result == before
            assert publication.require_original_completion_or_publication(outcome) is original
            assert result.outcomes == [outcome]


@pytest.mark.fresh_process
@pytest.mark.slow
@pytest.mark.parametrize("phase", ["uncorrelated-context", "correlated-context",
    "critique-suspicious", "primary", "zero-dispatch", "secondary", "premise"])
def test_original_ack_survives_normal_return_postloop_observations(
        sdk_clients, tmp_path, monkeypatch, phase):
    """Normal-return ACK preservation; no fabricated finding or tool proof.

    Context cases cover the real retention helpers on a suspicious ACK.
    The source-only SDK fixture cannot ground a finding under G2; actual
    finding-critique branch coverage remains a separate explicit obligation.
    """
    from types import SimpleNamespace
    mechanism = "Integer overflow in count arithmetic."
    payload = {
        "hypothesis": mechanism,
        "hypotheses": [{"mechanism": mechanism, "confidence": "medium"},
                       {"mechanism": "Integer overflow in a secondary count.",
                        "confidence": "medium"}],
        "counter_hypothesis": "", "counter_direction": "supports_vuln", "cwe": "",
        "verdict_rationale": "An unverified arithmetic concern.",
        "reading_list": [], "language_reference_requests": [],
    }
    events, calls = [], []
    append = orch.append_audit_log
    def record(out_dir, event):
        events.append(deepcopy(event))
        return append(out_dir, event)
    def chain(*args, **kwargs):
        return [{"type": "semgrep", "config": {}}]
    def inconclusive(*args, **kwargs):
        calls.append(kwargs.get("cwe"))
        if kwargs.get("inconclusive_types") is not None:
            kwargs["inconclusive_types"].add("semgrep")
        return []
    monkeypatch.setattr(orch, "_run_tool_chain", lambda *a, **k: [])
    monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", lambda *a, **k: [])
    monkeypatch.setattr(orch, "_has_refuting_counter", lambda *a, **k: False)
    with original_reporting_case(sdk_clients, tmp_path, token_cap=300000) as (
            runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(
                runtime, config, bundle,
                status="suspicious",
                payload_update=payload, production_schema=True)
            original = publication.require_original_completion_or_publication(outcome)
            before = publication._material_values(outcome)
            monkeypatch.setattr(orch, "append_audit_log", record)
            monkeypatch.setattr(orch, "_run_tool_chain", inconclusive)
            monkeypatch.setattr(orch, "_hypothesis_to_tool_chain", chain)
            # This control isolates static inconclusive observations. The
            # separate synthesis fallback is not the path under test.
            monkeypatch.setattr(orch, "_synthesize_unmapped_suspicious", lambda *a, **k: None)
            monkeypatch.setattr(orch, "_correlated_mech_detector_tool", lambda *a, **k: None)
            monkeypatch.setattr(orch, "run_prefilter", lambda **kw: SimpleNamespace(hits=[]))
            config.critique_interval = 1
            config.zero_dispatch_resweep_seconds = 30
            config._presweep_loss_warned = True
            assert outcome.status == "suspicious"  # G2 remains enforced.
            if phase in ("uncorrelated-context", "correlated-context"):
                hit = SimpleNamespace(tool="semgrep", rule_id="owned", line=3, message="detail")
                if phase == "uncorrelated-context":
                    orch._record_uncorrelated_hits(outcome, [hit], config=config)
                    orch._record_uncorrelated_hits(outcome, [], config=config)
                else:
                    assert orch._post_ack_observation(outcome, config,
                        "critique_correlated_hits", [{"tool": hit.tool,
                            "rule_id": hit.rule_id, "line": hit.line, "message": hit.message}])
            elif phase.startswith("critique-"):
                orch._run_critique(result, config)
            elif phase == "primary":
                orch._promote_suspicious_one(result, config, 0, outcome,
                    checklist=config.inventory, synthesis_queue=[])
            elif phase == "zero-dispatch":
                orch._resweep_zero_dispatch_suspicious(result, config,
                    checklist=config.inventory, max_workers=1)
            elif phase == "secondary":
                orch._dispatch_secondary_hypotheses(result, config, checklist=config.inventory)
            else:
                orch._note_premise_blocked_validation(outcome,
                    {"mechanism": mechanism, "counter": "Caller may bound count."},
                    ["owned:local-confirm"], config, result.tier_counters)
                orch._record_uncorrelated_hits(outcome, [], config=config)
            assert publication.require_original_completion_or_publication(outcome) is original
            assert publication._material_values(outcome) == before
            assert result.outcomes == [outcome] and len(bundle.state["requests"]) == 1
            if phase in ("critique-suspicious", "primary", "zero-dispatch", "secondary"):
                assert calls and all(cwe == "CWE-190" for cwe in calls)
            if phase == "zero-dispatch":
                observed = [e for e in events if e.get("action") == "zero_dispatch_channel_observation"]
                assert observed and observed[-1]["observation"]["inconclusive"] == ["semgrep"]
                assert observed[-1]["observation"]["ran"] == ["semgrep"]
            if phase in ("uncorrelated-context", "correlated-context", "premise"):
                assert any(e.get("role") == "postloop-observation-awaits-original-G-transition" for e in events)
            outcome.status = "clean" if outcome.status != "clean" else "finding"
            with pytest.raises(SourceFoundationUnavailable,
                               match="original_ordinary_G_completion_or_publication_unavailable"):
                publication.require_original_completion_or_publication(outcome)
