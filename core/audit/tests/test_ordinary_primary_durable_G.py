"""UNRUN actual-SDK G candidate controls; default auditor G stays disabled.

Every positive starts in the real normal runtime/source/unit/SDK/formatter,
then uses the actual original processor and hardened canonical journal writer.
No constructed completion/ACK/lease/Scope/owner or budget governor patch.
"""
from dataclasses import replace
import json
from time import monotonic

import pytest
from core.audit import orchestrator as orch, primary_review_input as primary
from core.audit import ordinary_primary_native as native
from core.audit import ordinary_primary_publication as publication
from core.audit import knowledge_resume_runtime_hooks as hooks
from core.audit.knowledge_calls import KnowledgeCallRefused
from core.audit.llm_review import make_review_fn
from core.audit.shared_state import SharedState
from core.audit.tests.test_original_ordinary_source_producer import original_native_case, _reading_response
from core.audit.tests.test_original_ordinary_source_producer import SOURCE_ONLY_REVIEW_SCHEMA
from core.coverage import journal, journal_mac, journal_compact
from core.coverage.ordinary_commit import KEY, has_descriptor, row_admitted
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients as sdk_clients


@pytest.fixture(autouse=True)
def closed_optional_metadata(monkeypatch):
    # Supported hermetic metadata availability only: source, native SDK,
    # original formatter/delivery/owner/currentness/leases remain unmodified.
    from core.audit import context
    from core.sage import hooks as sage_hooks
    monkeypatch.setattr(context, "_get_tool_catalog", lambda: "")
    monkeypatch.setattr(sage_hooks, "_get_client", lambda: None)


def invoke_actual_processor(runtime, config, bundle, *, status="clean", statuses=None, configure=None, prior_result=None, reviewed_outcomes=None,
                            payload_update=None, escalate_clean=False, production_schema=False):
    config.prefilter = False
    config.triage = False
    config.clean_check = False
    config.max_refinements = 0
    config.sage_recall = False
    config.sweep_validate_findings = False
    config.immediate_verify = False
    config.automatic_witnesses = False
    config.dynamic_validation = False
    config.propagate_constraints = False
    config.critique_interval = 0
    config.blind_first_pass = True  # No optional proactive tool/provider work.
    item = {"kind": "function", "name": "caller", "line_start": 3, "line_end": 4, "sloc": 2}
    gap = {"file": "unit.py", **item, "force_review": True}
    checklist = {"files": [{"path": "unit.py", "items": [item]}]}
    config.inventory = checklist
    schema = {**SOURCE_ONLY_REVIEW_SCHEMA, "properties": {
        **SOURCE_ONLY_REVIEW_SCHEMA["properties"],
        "status": {"type": "string", "enum": ["clean", "finding", "suspicious"]},
        "hypothesis": {"type": "string"}}}
    # Preserve the original default request/cache identity. Extra model fields
    # belong only to controls explicitly requesting those response payloads.
    if payload_update is not None and "counter_hypothesis" in payload_update:
        schema["properties"]["counter_hypothesis"] = {"type": "string"}
    if payload_update is not None and "hypotheses" in payload_update:
        schema["properties"]["hypotheses"] = {
            "type": "array", "items": {"type": "object", "properties": {
                "mechanism": {"type": "string"}, "confidence": {"type": "string"}},
                "required": ["mechanism", "confidence"], "additionalProperties": False}}
    def transform(response):
        value = _reading_response(response)
        message = value["choices"][0]["message"] if "choices" in value else None
        selected_status = (statuses[min(len(bundle.state["requests"])-1,len(statuses)-1)]
                           if statuses is not None else status)
        payload = {"status": selected_status, "body": "Owned source-only G control.",
                   "reading_list": [], "hypothesis": "Unverified concern" if selected_status == "finding" else ""}
        if payload_update is not None:
            payload.update(payload_update)
        if message is not None:
            if message.get("tool_calls"):
                message["tool_calls"][0]["function"]["arguments"] = json.dumps(payload)
            else:
                message["content"] = json.dumps(payload)
        else:
            for block in value["content"]:
                if block["type"]=="tool_use": block["input"]=payload
                elif block["type"]=="text": block["text"]=json.dumps(payload)
        return value
    bundle.state["transform"] = transform
    reviewer = make_review_fn(bundle.client,
        system_prompt=None if production_schema else "Inspect supplied source; return bounded source-test JSON.",
        schema=None if production_schema else schema, escalate_clean=escalate_clean)
    shared = SharedState(checklist=checklist)
    if configure is not None:
        configure(config,shared,gap)
    result = prior_result if prior_result is not None else orch.OrchestratorResult()
    receipts = []
    previous = bundle.state["handler"]
    def actual_wire(request):
        if previous is not None:
            previous(request)
        receipt = primary._active_primary.get()
        assert receipt is not None and primary.native_primary_input(receipt.context) is receipt
        assert receipt.owner.primary_input_required is True
        receipts.append(receipt)
    bundle.state["handler"] = actual_wire
    actual = runtime.wrap_unit(orch.review_one_function)
    outcome = actual(gap, shared, config, reviewer, result,
        start_time=monotonic(), knowledge_runtime=runtime,reviewed_outcomes=reviewed_outcomes)
    return outcome, result, gap, receipts


def actual_row(config):
    rows = journal.load_entries(config.out_dir, fresh=True)
    assert len(rows) == 1
    row = rows[0]
    assert journal_mac.entry_provenance(row) == journal_mac.ROW_VERIFIED
    assert has_descriptor(row) and row_admitted(row, out_dir=config.out_dir)
    return row


@pytest.mark.slow
def test_actual_sdk_original_copy_processor_signed_writer_and_durable_ack(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, gap, receipts = invoke_actual_processor(runtime, config, bundle)
            assert outcome.status == "clean" and result.outcomes == [outcome]
            assert len(bundle.state["requests"]) == len(receipts) == 1
            row = actual_row(config)
            completion = primary._require_completion_or_publication(outcome)
            ticket = completion.pending.ticket
            assert ticket.native is not outcome and ticket.evidence.outcome is ticket.native
            assert ticket.native.review_result is not outcome.review_result
            assert KEY not in ticket.native.review_result["review_claims"]
            assert ticket.native.claim_refutations is outcome.claim_refutations
            assert native.original_primary_outcome_identity_current(ticket.evidence, receipts[0], ticket.native)
            assert completion.pending.entry.body == outcome.body == row.body
            assert publication.original_live_acknowledged(outcome, completion.pending.entry, gap)
            assert runtime._calls[("unit.py", "caller", 3)] == 1
            assert hooks.original_controller(runtime).state.floor(("unit.py", "caller", 3))["calls"] >= 1
            assert bundle.client.reported_spend_usd > 0
            assert bundle.client.config.max_cost_per_scan == .12
            assert bundle.client.config.max_tokens_per_scan == 30000
            assert bundle.client._attempt_reservation_store.pending() == []


def test_actual_trusted_processor_changes_derived_without_mutating_native(sdk_clients, tmp_path):
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle, status="finding")
            assert outcome.status in {"suspicious", "dark"}
            row = actual_row(config)
            completion = primary._require_completion_or_publication(outcome)
            ticket = completion.pending.ticket
            assert ticket.native.status == "finding"
            assert ticket.native.body == "Owned source-only G control."
            assert outcome.body != ticket.native.body
            assert row.verdict == outcome.status
            assert native.original_primary_outcome_identity_current(ticket.evidence, ticket.receipt, ticket.native)
            assert len(bundle.state["requests"]) == 1 and bundle.client._attempt_reservation_store.pending() == []


def test_real_pending_raw_cache_is_readmitted_only_after_actual_commit(sdk_clients, tmp_path, monkeypatch):
    pending_observations = []
    original = publication._processed_physical
    def observe_after_write(ticket, outcome, *, pending=None):
        valid = original(ticket, outcome, pending=pending)
        path = ticket.receipt.owner.out_dir / journal.JOURNAL_FILENAME
        if path.exists() and path.stat().st_size and not pending_observations:
            loaded = journal.load_entries_checked(ticket.receipt.owner.out_dir)
            assert loaded.entries == [] and loaded.complete is False and loaded.ordinary_pending == 1
            assert loaded.ordinary_pending_cost_usd > 0
            assert journal.latest_entries(ticket.receipt.owner.out_dir) == {}
            pending_observations.append(loaded)
        return valid  # Actual guard result is never fabricated.
    monkeypatch.setattr(publication, "_processed_physical", observe_after_write)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            assert pending_observations and result.outcomes == [outcome]
            loaded = journal.load_entries_checked(config.out_dir)  # Same raw journal bytes/cache.
            assert loaded.complete is True and len(loaded.entries) == 1
            assert journal.latest_entry(config.out_dir, "unit.py:caller") is not None
            assert len(bundle.state["requests"]) == 1


@pytest.mark.parametrize("mutation", ["source", "required_bool", "native_body"])
def test_actual_postwrite_refusal_burns_ticket_and_cold_pending_never_credits(
        sdk_clients, tmp_path, monkeypatch, mutation):
    changed = []
    original = publication._processed_physical
    def after_actual_write(ticket, outcome, *, pending=None):
        path = ticket.receipt.owner.out_dir / journal.JOURNAL_FILENAME
        if path.exists() and path.stat().st_size and not changed:
            if mutation == "source":
                target = ticket.receipt.config.target_path / "unit.py"
                target.write_bytes(target.read_bytes() + b"\n# owned postwrite drift\n")
            elif mutation == "required_bool":
                object.__setattr__(ticket.receipt.owner, "primary_input_required", False)
            else:
                ticket.native.body += " changed after actual signed append"
            changed.append(mutation)
        return original(ticket, outcome, pending=pending)
    monkeypatch.setattr(publication, "_processed_physical", after_actual_write)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            assert changed == [mutation] and outcome.status == "error"
            assert all(item.status == "error" for item in result.outcomes)
            # Actual durable artifact is a signed pending row, NOT no-write.
            path = config.out_dir / journal.JOURNAL_FILENAME
            raw = json.loads(path.read_text().splitlines()[0])
            assert journal_mac.verify_row(raw, raw.get("integrity"))
            assert has_descriptor(raw) and not list((config.out_dir / "ordinary-commits").glob("*.json"))
            assert not runtime._assessment_owners.primary_publications
            loaded = journal.load_entries_checked(config.out_dir, fresh=True)
            assert loaded.entries == [] and not loaded.complete and loaded.ordinary_pending == 1
            assert loaded.ordinary_pending_cost_usd > 0
            assert journal.reviewed_set(config.out_dir) == set()
            assert journal.latest_entries(config.out_dir) == {}
            with pytest.raises(journal.JournalIncomplete, match="ordinary_commit_pending"):
                journal.require_complete_entries(config.out_dir)
            assert len(bundle.state["requests"]) == 1 and bundle.client.reported_spend_usd > 0
            assert bundle.client._attempt_reservation_store.pending() == []
            assert hooks.original_controller(runtime).state.floor(("unit.py", "caller", 3))["calls"] >= 1
            ticket = next(iter(runtime._assessment_owners.primary_completions.values()))
            assert ticket.stage == "writing"
            # Explicit negative replay of same consumed writer ticket; not a
            # provider retry or an automatic resubmission.
            try:
                orch._commit_outcome(config, ticket.outcome, ticket.epoch.gap)
            except ValueError:
                pass
            assert len(path.read_text().splitlines()) == 1 and len(bundle.state["requests"]) == 1


@pytest.mark.parametrize("tamper", ["remove", "rewrite"])
def test_commit_tamper_rechecks_warm_latest_index_fold_and_reuse(sdk_clients, tmp_path, tamper):
    from core.audit import gaps, verdict_reuse
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            outcome, _result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            row = actual_row(config)
            assert journal.latest_entry(config.out_dir, row.key) is not None
            project = tmp_path / "project"
            project.mkdir()
            assert journal.merge_into_index(project, config.out_dir) == 1
            assert journal.load_index_full(project)
            commit = config.out_dir / "ordinary-commits" / (row.review_claims[KEY]["commit_id"] + ".json")
            if tamper == "remove":
                commit.unlink()  # OWN tmp artifact; original paid journal remains.
            else:
                commit.write_text(commit.read_text().replace("original-ordinary-g-cas-v1", "foreign-cas"))
            assert not row_admitted(row, out_dir=config.out_dir)
            assert journal.load_entries(config.out_dir) == [] and journal.latest_entries(config.out_dir) == {}
            assert journal.latest_entry(config.out_dir, row.key) is None
            assert journal.load_index_full(project) == {} and journal.load_index(project) == {}
            assert not journal.is_function_grade(row)
            assert not gaps._review_context_current(row, config.target_path)
            with pytest.raises(ValueError, match="zero_cost_reuse"):
                verdict_reuse.outcome_from_entry(row)
            assert len(bundle.state["requests"]) == 1 and bundle.client.reported_spend_usd > 0
            assert bundle.client._attempt_reservation_store.pending() == []


def test_G_rows_do_not_prune_slim_supersede_or_become_spend_carriers(sdk_clients, tmp_path):
    from core.audit import verdict_reuse
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            invoke_actual_processor(runtime, config, bundle)
            row = actual_row(config)
            assert journal._reemission_identity(row) is None
            assert journal_compact._supersede_identity(row) is None
            assert journal_compact._slim_eligible(row) is False
            assert journal._slim_index_row(row.to_dict()) is None
            with pytest.raises(ValueError, match="lossy_transform"):
                journal_compact._spend_carrier_line(row, row.to_dict())
            with pytest.raises(ValueError, match="zero_cost_reuse"):
                verdict_reuse.outcome_from_entry(row)
            # A copied G-shaped zero-cost row still cannot enter duplicate
            # pruning or strip the original commit dependency.
            copied = replace(row, reused=True, cost_usd=0.0)
            assert journal._reemission_identity(copied) is None
            assert not row_admitted(copied, out_dir=config.out_dir)


@pytest.mark.parametrize("stop", [OSError("owned fsync failure"), KeyboardInterrupt("owned fsync interruption")])
def test_actual_semantic_commit_then_artifact_IO_stop_has_honest_uncertainty(
        sdk_clients, tmp_path, monkeypatch, stop):
    from core.coverage import ordinary_commit
    original = ordinary_commit._strict_sync_directory
    observed = []
    def stopped_after_visibility(path):
        # Artifact really exists and original semantic CAS already happened.
        observed.append(path)
        raise stop
    monkeypatch.setattr(ordinary_commit, "_strict_sync_directory", stopped_after_visibility)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            try:
                outcome, result, _gap, _receipts = invoke_actual_processor(runtime, config, bundle)
            except KeyboardInterrupt as error:
                assert error is stop
            else:
                assert type(stop) is OSError and outcome.status == "error"
                assert all(item.status == "error" for item in result.outcomes)
            assert observed and len(bundle.state["requests"]) == 1
            assert not runtime._assessment_owners.primary_publications  # No fake live ACK.
            # Valid actual artifact may cold-admit the already semantically
            # committed historical row; do NOT claim rollback or refund.
            loaded = journal.load_entries_checked(config.out_dir, fresh=True)
            assert loaded.complete and len(loaded.entries) == 1
            assert bundle.client.reported_spend_usd > 0 and bundle.client._attempt_reservation_store.pending() == []
    monkeypatch.setattr(ordinary_commit, "_strict_sync_directory", original)


def test_actual_SDK_return_required_flag_tamper_cannot_select_legacy(sdk_clients, tmp_path, monkeypatch):
    original = native.record_original_primary_outcome
    observed = []
    def after_original_constructor(ctx, config, result, outcome):
        value = original(ctx, config, result, outcome)
        receipt = primary._active_primary.get()
        assert receipt is not None and receipt.owner.primary_input_required is True
        object.__setattr__(receipt.owner, "primary_input_required", False)
        observed.append(receipt)
        return value
    monkeypatch.setattr(native, "record_original_primary_outcome", after_original_constructor)
    with original_native_case(sdk_clients, tmp_path, token_cap=30000) as (runtime, config, _ctx, bundle):
        with publication._original_ordinary_g_candidate(config, runtime):
            with pytest.raises(KnowledgeCallRefused):
                invoke_actual_processor(runtime, config, bundle)
            assert observed and len(bundle.state["requests"]) == 1
            assert journal.load_entries(config.out_dir, fresh=True) == []
            assert not list((config.out_dir / "ordinary-commits").glob("*.json"))
            assert not runtime._assessment_owners.primary_publications
            assert bundle.client.reported_spend_usd > 0 and bundle.client._attempt_reservation_store.pending() == []


def test_default_unselected_old_row_and_MAC_semantics_remain_unchanged(sdk_clients, tmp_path):
    from core.audit.tests.test_original_primary_admission_currentness import invoke_actual_original
    with original_native_case(sdk_clients, tmp_path) as (runtime, config, ctx, bundle):
        outcome = invoke_actual_original(runtime, config, ctx, bundle)
        assert outcome is not None and len(bundle.state["requests"]) == 1
        assert not outcome.review_result["review_claims"].get(KEY)
        gap = {"file": "unit.py", "name": "caller", "line_start": 3, "line_end": 4}
        outcome.line = 3  # Existing canonical presentation association.
        row = orch._commit_outcome(config, outcome, gap)
        assert row is not None and not has_descriptor(row)
        assert journal_mac.GENERATION_CURRENT == 1
        raw = row.to_dict()
        assert journal_mac.verify_row(raw, raw["integrity"])
        assert journal_mac.mint_row(raw) == raw["integrity"]
        assert journal.load_entries_checked(config.out_dir, fresh=True).complete
        assert len(journal.load_entries(config.out_dir)) == 1
        with pytest.raises(primary.SourceFoundationUnavailable):
            primary._require_completion_or_publication(outcome)
