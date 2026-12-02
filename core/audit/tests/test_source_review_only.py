"""Original inventory/context/SDK delivery, with conservative downstream use."""
from copy import deepcopy
import json

import pytest

from core.audit.context import assemble_context, format_context_for_prompt
from core.audit.llm_review import make_review_fn
from core.audit.orchestrator import OrchestratorConfig, ReviewOutcome, _model_withdrawal_assessment
from core.audit.source_review_only import FIELD, NOTICE, limited, require_delivery, retain
from core.inventory.builder import build_inventory
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


def owned_context(tmp_path, source=b"static void __sched annotated(void) { return; }\n", *, name="annotated", line_start=None):
    pytest.importorskip("tree_sitter_c")
    target = tmp_path / "target"
    target.mkdir()
    path = target / "unit.c"
    path.write_bytes(source)
    inventory = build_inventory(str(target), output_dir=str(tmp_path / "inventory"), parallel=False)
    file, = inventory["files"]
    item, = [item for item in file["items"] if item["kind"] == "function" and item["name"] == name
             and (line_start is None or item["line_start"] == line_start)]
    assert FIELD in item
    ctx = assemble_context(target_path=target, file_path="unit.c", function_name=name,
        line_start=item["line_start"], line_end=item["line_end"], checklist=inventory,
        inventory=inventory, caller_contract=False)
    assert ctx[FIELD] == item[FIELD]
    return target, path, inventory, ctx


@pytest.mark.parametrize("status", ["clean", "suspicious", "finding"])
def test_actual_sdk_preserves_verdict_and_delivers_original_errors(tmp_path, sdk_clients, status):
    target, _, _, ctx = owned_context(tmp_path)
    ctx["triage_bucket"] = "glance"
    bundle = sdk_clients(cap=20, token_cap=1000000, max_output_tokens=4096)
    def transform(response):
        response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = json.dumps({
            "status": status, "body": "Literal source observation", "hypothesis": "bounded concern"})
        return response
    bundle.state["transform"] = transform
    config = OrchestratorConfig(target_path=target, out_dir=tmp_path / "run")
    schema = {"type": "object", "properties": {
        "status": {"type": "string", "enum": ["clean", "suspicious", "finding"]},
        "body": {"type": "string"}, "hypothesis": {"type": "string"}},
        "required": ["status", "body", "hypothesis"]}
    outcome = make_review_fn(bundle.client, schema=schema, escalate_clean=False)(ctx, config)
    assert outcome.status == status
    assert outcome.review_result["status"] == status
    assert outcome.body == "Literal source observation"
    assert limited(outcome)
    request, = bundle.state["requests"]
    wire = json.loads(request.content)
    prompt = "\n".join(message["content"] for message in wire["messages"] if isinstance(message.get("content"), str))
    assert NOTICE in prompt
    assert "static void __sched annotated(void) { return; }\n" in prompt
    assert '"raw_token": "__sched"' in prompt
    assert '"grammar_complete": false' in prompt
    assert '"abi_verified": false' in prompt
    assert outcome.review_result[FIELD]["review_source"] == ctx[FIELD]["review_source"]
    if status == "clean":
        assert outcome.clean_basis == "source_review_only"
        assert outcome.compute_tier(target_path=target) == "speculative"


def test_changed_source_malformed_descriptor_and_budget_refuse_before_dispatch(tmp_path):
    _, path, _, ctx = owned_context(tmp_path)
    prompt = format_context_for_prompt(ctx, budget_limit=0)
    require_delivery(ctx, prompt, 0)
    for changed in (prompt.replace(NOTICE, ""), prompt.replace("__sched", "__other")):
        with pytest.raises(ValueError, match="prompt_not_fitted"):
            require_delivery(ctx, changed, 0)
    with pytest.raises(ValueError, match="prompt_not_fitted"):
        require_delivery(ctx, prompt, 1)
    bad = deepcopy(ctx)
    bad[FIELD]["version"] = True
    with pytest.raises(ValueError, match="changed_or_malformed"):
        format_context_for_prompt(bad)
    path.write_bytes(path.read_bytes() + b"/* changed */\n")
    with pytest.raises(ValueError, match="changed_or_malformed"):
        format_context_for_prompt(ctx)


@pytest.mark.parametrize("status", ["clean", "suspicious", "finding"])
def test_history_collection_hydration_coverage_reuse_and_negatives(tmp_path, status):
    from core.audit.collector import append_journal_for_outcome
    from core.audit.gaps import _reuse_ineligibility
    from core.audit.review_claims import merge_history, panel_context_history, read_history, record_intake
    from core.audit.verdict_reuse import outcome_from_entry
    from core.audit.verification_results import claims_refuted
    from core.coverage.journal import entry_earns_function_coverage, load_entries
    from core.coverage.journal_mac import verify_row
    target, _, _, ctx = owned_context(tmp_path)
    result = {FIELD: ctx[FIELD], "status": status}
    result["review_claims"] = retain(None, result)
    history = result["review_claims"]
    assert history[FIELD]["review_source"] == ctx[FIELD]["review_source"]
    assert read_history(history) == history
    assert limited(record_intake(history, []))
    assert limited(merge_history(history, None))
    assert limited(panel_context_history(None, [{"review_claims": history}]))
    outcome = ReviewOutcome(file="unit.c", function="annotated", status=status,
        body="literal observation", review_result=result)
    outcome.line = 1
    prior = ReviewOutcome(file="unit.c", function="annotated", status="suspicious", body="prior concern", hypothesis="prior")
    prior.line = 1
    assert not claims_refuted(outcome, ["prior"], source_identity=None, claim_outcome=prior)
    assert _model_withdrawal_assessment(None, prior, outcome, None)["reason"] == "source_review_only"
    row = append_journal_for_outcome(out_dir=tmp_path / "journal", target_path=target,
        run_id="owned", outcome=outcome, gap={"file": "unit.c", "name": "annotated", "line_start": 1, "line_end": 1})
    assert row is not None
    loaded, = load_entries(tmp_path / "journal", fresh=True)
    assert verify_row(loaded.to_dict(), loaded.integrity)
    tampered = deepcopy(loaded.to_dict())
    tampered["review_claims"].pop(FIELD)
    assert not verify_row(tampered, loaded.integrity)
    assert limited(loaded.review_claims)
    assert not entry_earns_function_coverage(loaded)
    assert _reuse_ineligibility(loaded, loaded.key, current_strategies_fn=lambda *args: [],
        current_model=None) == "source_review_only"
    hydrated = outcome_from_entry(loaded)
    assert limited(hydrated) and hydrated.status == loaded.verdict
    # The existing publication gate still demotes unsupported findings; this
    # source-only lane supplies no invented tool evidence to bypass it.
    assert loaded.verdict == ("suspicious" if status == "finding" else status)


def test_source_only_loss_blocks_otherwise_matching_negative_receipts(tmp_path):
    from core.audit.refutation_source import capture_source_identity
    from core.audit.verification_results import ClaimRefutation, ProbeOutcome, claims_refuted
    target, _, _, ctx = owned_context(tmp_path)
    identity = capture_source_identity(target, "unit.c")
    assert identity is not None
    receipt = ClaimRefutation("unit.c", "annotated", 1, "prior concern",
        (ProbeOutcome("fixture", "refuted", "owned-scoped-check"),), identity)
    outcome = ReviewOutcome(file="unit.c", function="annotated", status="clean",
        body="literal judgement", hypothesis="prior concern", claim_refutations=[receipt])
    outcome.line = 1
    # This control reaches the existing matching-receipt path. Source-only
    # admission must narrow it even when the source/claim receipt matches.
    assert claims_refuted(outcome, ["prior concern"], source_identity=identity)
    outcome.review_result = {"review_claims": retain(None, ctx)}
    assert not claims_refuted(outcome, ["prior concern"], source_identity=identity)
    assert outcome.compute_tier(target_path=target) == "speculative"


def test_plain_source_stays_on_ordinary_path(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    (target / "unit.c").write_text("int annotated(void) { return 0; }\n")
    ctx = assemble_context(target_path=target, file_path="unit.c", function_name="annotated",
        line_start=1, line_end=1, caller_contract=False)
    assert not limited(ctx)
    assert NOTICE not in format_context_for_prompt(ctx)


def test_original_runtime_keeps_source_only_loss_after_actual_sdk_return(tmp_path, sdk_clients):
    from core.audit.knowledge_runtime import AuditKnowledgeRuntime
    from core.audit.orchestrator import StudyQueue
    from core.audit import primary_review_input as primary
    target, _, _, ctx = owned_context(tmp_path)
    ctx["triage_bucket"] = "glance"
    bundle = sdk_clients(cap=20, token_cap=1000000, max_output_tokens=4096)
    schema = {"type": "object", "properties": {
        "status": {"type": "string"}, "body": {"type": "string"}}, "required": ["status", "body"]}
    def transform(response):
        response["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"] = json.dumps({
            "status": "clean", "body": "Literal source judgement"})
        return response
    bundle.state["transform"] = transform
    runtime = AuditKnowledgeRuntime(target, StudyQueue(), deadline=float("inf"))
    config = OrchestratorConfig(target_path=target, out_dir=tmp_path / "run")
    reviewer = make_review_fn(bundle.client, schema=schema, escalate_clean=False)
    outcome = runtime.wrap_primary_source_review(reviewer)(ctx, config)
    assert len(bundle.state["requests"]) == 1
    assert outcome.status == "clean" and limited(outcome)
    assert limited(outcome.review_result["review_claims"])
    assert primary.native_primary_input(ctx) is None
    assert outcome.compute_tier(target_path=target) == "speculative"


def test_loss_survives_history_overflow_malformed_hydration_and_replacement(tmp_path):
    from core.audit.orchestrator import _retain_delivered_context_history
    from core.audit.review_claims import panel_context_history
    from core.audit.verdict_reuse import outcome_from_entry
    from core.coverage.journal import ReviewJournalEntry
    _, _, _, ctx = owned_context(tmp_path)
    history = retain(None, ctx)
    overflow = deepcopy(history)
    overflow["review"] = "x" * 65536
    projected = panel_context_history(overflow, [{"review_claims": history}])
    assert limited(projected)
    assert limited(panel_context_history(overflow, []))
    row = ReviewJournalEntry(ts="", run_id="owned", file="unit.c", function="annotated",
        verdict="suspicious", source_hash="", review_claims=overflow)
    assert limited(outcome_from_entry(row))
    prior = ReviewOutcome(file="unit.c", function="annotated", status="suspicious", body="prior")
    fresh = ReviewOutcome(file="unit.c", function="annotated", status="suspicious", body="fresh",
        review_result={FIELD: ctx[FIELD], "review_claims": overflow})
    retained = _retain_delivered_context_history(prior, fresh)
    assert retained is not None and limited(retained)
