"""Recorded checker outputs survive normal JSON export without verdict authority."""

from core.audit.tests._chain_source_inventory import _bind_chain_inventory

import json
from pathlib import Path

import pytest

from core.audit import check_trace
from core.audit.findings_export import export_findings, write_graded_findings
from core.audit.orchestrator import OrchestratorConfig, ReviewOutcome, _run_tool_chain
from core.audit.refutation_source import SourceIdentity
from core.audit.sweep import SweepResult
from core.audit.verification_results import ToolChainResult

pytestmark = pytest.mark.usefixtures("_owned_audit_key_metadata")


FIXTURES = json.loads((Path(__file__).parent / "fixtures/check_trace/observations.json").read_text())


def _result(sample):
    return SweepResult(tool="semgrep", file_path="a.c", function_name="f", rule_id="fixture-rule", **sample)


def _record(out, sample, hypothesis="Fixture assertion", line=1):
    results = ToolChainResult(file="a.c", function="f", line_start=line, hypothesis=hypothesis,
                              source_identity=SourceIdentity("a" * 64, (1, 2, 3, 4, 5)))
    check_trace.record_check_observation(out, results, tool="semgrep", verdict=sample["outcome"],
                                       rule_id="fixture-rule", reason=sample["details"]["reason"], result=_result(sample))


@pytest.mark.parametrize("sample", FIXTURES, ids=lambda x: x["outcome"])
def test_saved_results_export_with_claim_source_and_payload(tmp_path, sample):
    _record(tmp_path, sample)
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                            hypothesis="Fixture assertion")
    write_graded_findings(export_findings([finding]), tmp_path)
    exported = json.loads((tmp_path / "findings-graded.json").read_text())
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    check = sidecar["checks"][0]
    assert check["outcome"] == sample["outcome"]
    assert check["scope"]["source_identity"]["sha256"] == "a" * 64
    assert check["result"]["data"]["details"] == sample["details"]
    assert check["result"]["data"]["errors"] == sample["errors"]
    link = exported["findings"][0]["verification_trace"]["check_results"]
    assert link == {"artifact": "verification-checks.json", "status": "recorded",
                    "references": [{"id": check["id"], "matches_final_claim": True}]}
    assert sidecar["history_complete"] is False
    assert finding.status == "suspicious"
    assert exported["findings"][0]["discovery"]["confirmed_by"] == []


def test_old_claims_other_locations_and_clean_functions_remain_distinct(tmp_path):
    _record(tmp_path, FIXTURES[0], hypothesis="Earlier assertion")
    _record(tmp_path, FIXTURES[1], line=40)
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                            hypothesis="Current assertion")
    write_graded_findings(export_findings([finding]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    refs = graded["findings"][0]["verification_trace"]["check_results"]["references"]
    assert len(sidecar["checks"]) == 2
    assert refs == [{"id": sidecar["checks"][0]["id"], "matches_final_claim": False}]
    write_graded_findings(export_findings([]), tmp_path)
    assert len(json.loads((tmp_path / "verification-checks.json").read_text())["checks"]) == 2


def test_unsigned_tampered_and_replayed_rows_do_not_become_check_results(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    _record(out, FIXTURES[0])
    path = out / ".audit-log.jsonl"
    signed = json.loads(path.read_text())
    modified = {**signed, "outcome": "refuted"}
    unsigned = {k: v for k, v in signed.items() if k != "integrity"}
    with path.open("a") as stream:
        stream.write(json.dumps(modified) + "\n" + json.dumps(unsigned) + "\n")
    write_graded_findings(export_findings([]), out)
    assert len(json.loads((out / "verification-checks.json").read_text())["checks"]) == 1
    other = tmp_path / "other"
    other.mkdir()
    (other / ".audit-log.jsonl").write_text(json.dumps(signed) + "\n")
    write_graded_findings(export_findings([]), other)
    assert json.loads((other / "verification-checks.json").read_text())["checks"] == []


def test_large_and_invalid_payloads_preserve_effective_outcome(tmp_path):
    for raw in ["x" * (check_trace._PAYLOAD_BYTES + 1), float("nan")]:
        sample = {**FIXTURES[0], "details": {"reason": "fixture", "data": raw}}
        _record(tmp_path, sample)
    write_graded_findings(export_findings([]), tmp_path)
    checks = json.loads((tmp_path / "verification-checks.json").read_text())["checks"]
    assert [c["outcome"] for c in checks] == ["confirmed", "confirmed"]
    assert all(c["result"]["complete"] is False for c in checks)
    assert checks[0]["result"]["reason"] == "payload_size_limit"
    assert len(checks[0]["result"]["preview"]) <= check_trace._PREVIEW_CHARS
    assert checks[1]["result"]["reason"].startswith("payload_serialization:")


def test_failed_sidecar_write_does_not_publish_stale_links_or_block_findings(tmp_path, monkeypatch):
    from core.audit.claim_verification import ClaimVerification

    _record(tmp_path, FIXTURES[0])
    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "unverified concern"})])
    (tmp_path / "verification-checks.json").write_text('{"checks":["stale"]}')

    def fail(*args, **kwargs):
        raise OSError("fixture write failure")

    monkeypatch.setattr(check_trace, "save_json", fail)
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture")
    write_graded_findings(export_findings([finding]), tmp_path)
    trace = json.loads((tmp_path / "findings-graded.json").read_text())["findings"][0]["verification_trace"]
    assert trace["check_results"] == {"artifact": None, "references": [], "status": "export_error"}
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    summary = graded["verification_summary"]
    assert summary["export_status"] == "export_error"
    assert summary["observations"]["retained"]["records"] == 0
    assert summary["findings"]["without_matching_observations"] == 1
    assert summary["claim_observations"]["artifact"] is None
    assert summary["claim_observations"]["status"] == "export_error"
    assert summary["claim_observations"]["retained_events"] == 0


@pytest.mark.parametrize("sample", FIXTURES, ids=lambda x: x["outcome"])
def test_real_chain_records_classification_without_running_a_tool(tmp_path, monkeypatch, sample):
    import core.audit.orchestrator as orch

    (tmp_path / "a.c").write_text("int f(void) { return 0; }\n")
    rule = tmp_path / "r.yml"
    rule.write_text("rules: []\n")
    monkeypatch.setattr(orch, "_memoized_sweep_step", lambda *a, **kw: _result(sample))
    out = tmp_path / "out"
    out.mkdir()
    result = _run_tool_chain(
        [{"type": "semgrep", "config": {"rule": str(rule)}}],
        config=_bind_chain_inventory(OrchestratorConfig(target_path=tmp_path, out_dir=out), "a.c"),
        file_path="a.c", function_name="f", source="int f(void) { return 0; }\n",
        line_start=1, hypothesis="Fixture assertion",
    )
    write_graded_findings(export_findings([]), out)
    checks = json.loads((out / "verification-checks.json").read_text())["checks"]
    assert checks[0]["outcome"] == result.outcomes[0].verdict == sample["outcome"]
    assert checks[0]["result"]["data"]["request"] == {"rule": str(rule)}
    assert bool(result) is (sample["outcome"] == "confirmed")


def test_reporting_failure_does_not_change_tool_chain_result(tmp_path, monkeypatch):
    import core.audit.orchestrator as orch

    (tmp_path / "a.c").write_text("int f(void) { return 0; }\n")
    rule = tmp_path / "r.yml"
    rule.write_text("rules: []\n")
    monkeypatch.setattr(orch, "_memoized_sweep_step", lambda *a, **kw: _result(FIXTURES[0]))

    def fail(*args, **kwargs):
        raise OSError("fixture telemetry failure")

    monkeypatch.setattr(check_trace, "record_check_observation", fail)
    result = _run_tool_chain(
        [{"type": "semgrep", "config": {"rule": str(rule)}}],
        config=_bind_chain_inventory(OrchestratorConfig(target_path=tmp_path, out_dir=tmp_path / "out"), "a.c"),
        file_path="a.c", function_name="f", source="int f(void) { return 0; }\n",
        line_start=1, hypothesis="Fixture assertion",
    )
    assert result == ["semgrep:fixture-rule"]
    assert result.outcomes[0].verdict == "confirmed"


def test_changed_source_keeps_raw_result_separate_from_effective_outcome(tmp_path, monkeypatch):
    import core.audit.orchestrator as orch

    source = "int f(void) { return 0; }\n"
    (tmp_path / "a.c").write_text(source)
    rule = tmp_path / "r.yml"
    rule.write_text("rules: []\n")
    out = tmp_path / "out"
    out.mkdir()

    def changed(*args, **kwargs):
        (tmp_path / "a.c").write_text("int f(void) { return 1; }\n")
        return _result(FIXTURES[1])

    monkeypatch.setattr(orch, "_memoized_sweep_step", changed)
    result = _run_tool_chain(
        [{"type": "semgrep", "config": {"rule": str(rule)}}],
        config=_bind_chain_inventory(OrchestratorConfig(target_path=tmp_path, out_dir=out), "a.c"),
        file_path="a.c", function_name="f", source=source, line_start=1, hypothesis="Fixture assertion",
    )
    write_graded_findings(export_findings([]), out)
    check = json.loads((out / "verification-checks.json").read_text())["checks"][0]
    assert result.outcomes[0].verdict == check["outcome"] == "inconclusive"
    assert check["result"]["data"]["outcome"] == "refuted"
    assert "source changed" in check["reason"]


def test_ambiguous_function_location_does_not_link_unrelated_checks(tmp_path):
    _record(tmp_path, FIXTURES[0], line=0)
    findings = [ReviewOutcome(file="a.c", function="f", line=0, status="suspicious", body="Fixture",
                              hypothesis=h) for h in ["First assertion", "Second assertion"]]
    write_graded_findings(export_findings(findings), tmp_path)
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    for finding in graded["findings"]:
        assert finding["verification_trace"]["check_results"]["references"] == []
        assert finding["verification_trace"]["check_results"]["status"] == "ambiguous_scope"
    assert len(json.loads((tmp_path / "verification-checks.json").read_text())["checks"]) == 1
    assert graded["verification_summary"]["findings"]["trace_statuses"] == {"ambiguous_scope": 2}
    assert graded["verification_summary"]["observations"]["not_linked_to_findings"]["records"] == 1


def test_summary_separates_matching_earlier_and_unlinked_observations(tmp_path):
    _record(tmp_path, FIXTURES[0], hypothesis="Current assertion")
    _record(tmp_path, FIXTURES[1], hypothesis="Earlier assertion")
    _record(tmp_path, FIXTURES[2], hypothesis="Current assertion")
    _record(tmp_path, FIXTURES[3], hypothesis="Earlier assertion", line=40)
    _record(tmp_path, FIXTURES[4], line=90)
    findings = [
        ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                      hypothesis="Current assertion"),
        ReviewOutcome(file="a.c", function="f", line=40, status="suspicious", body="Fixture",
                      hypothesis="Different assertion"),
        ReviewOutcome(file="a.c", function="g", line=10, status="dark", body="Fixture",
                      hypothesis="Unrecorded assertion"),
    ]
    write_graded_findings(export_findings(findings), tmp_path)
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    summary = graded["verification_summary"]
    assert summary["findings"] == {
        "total": 3, "with_matching_observations": 1, "without_matching_observations": 2,
        "trace_statuses": {"recorded": 2, "unavailable": 1},
    }
    groups = summary["observations"]
    assert groups["retained"]["records"] == 5
    assert groups["matching_final_claim"]["outcomes"] == {"confirmed": 1, "inconclusive": 1}
    assert groups["other_claims"]["outcomes"] == {"refuted": 1, "error": 1}
    assert groups["not_linked_to_findings"]["outcomes"] == {"skipped": 1}
    assert sum(groups[k]["records"] for k in ("matching_final_claim", "other_claims", "not_linked_to_findings")) == 5
    assert groups["retained"]["by_tool"] == {"semgrep": {s["outcome"]: 1 for s in FIXTURES}}
    assert groups["retained"]["checker_assumptions"] == {"reported": 2, "unavailable": 3}
    assert json.loads((tmp_path / "verification-checks.json").read_text())["summary"] == groups["retained"]


def test_marker_without_observations_does_not_inflate_summary(tmp_path):
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                            evidence_tool="semgrep:fixture-rule")
    write_graded_findings(export_findings([finding]), tmp_path)
    summary = json.loads((tmp_path / "findings-graded.json").read_text())["verification_summary"]
    assert summary["findings"]["with_matching_observations"] == 0
    assert summary["findings"]["without_matching_observations"] == 1
    assert summary["observations"]["matching_final_claim"]["outcomes"] == {}
    assert summary["observations"]["retained"]["records"] == 0


def test_summary_keeps_conflicting_outcomes_without_adjudicating_them(tmp_path):
    _record(tmp_path, FIXTURES[0])
    _record(tmp_path, FIXTURES[1])
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                            hypothesis="Fixture assertion")
    write_graded_findings(export_findings([finding]), tmp_path)
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    summary = graded["verification_summary"]
    assert summary["observations"]["matching_final_claim"]["outcomes"] == {"confirmed": 1, "refuted": 1}
    assert summary["findings"]["with_matching_observations"] == 1
    assert graded["findings"][0]["status"] == finding.status == "suspicious"
    assert graded["findings"][0]["discovery"]["confirmed_by"] == []


def test_summary_reports_partial_payloads_and_unavailable_source_identity(tmp_path):
    sample = {**FIXTURES[0], "details": {"reason": "fixture", "assumptions": []}}
    results = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis="Fixture assertion")
    check_trace.record_check_observation(tmp_path, results, tool="semgrep", verdict="confirmed",
                                       rule_id="fixture-rule", result=_result(sample))
    large = {**sample, "details": {"reason": "fixture", "data": "x" * (check_trace._PAYLOAD_BYTES + 1)}}
    _record(tmp_path, large)
    write_graded_findings(export_findings([]), tmp_path)
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    summary = graded["verification_summary"]["observations"]["retained"]
    assert summary["payloads"] == {"complete": 1, "partial": 1, "unavailable": 0}
    assert summary["source_identity"] == {"recorded": 1, "unavailable": 1}
    assert summary["checker_assumptions"] == {"reported": 1, "unavailable": 1}
    assert graded["verification_summary"]["findings"]["total"] == 0
    assert graded["verification_summary"]["observations"]["not_linked_to_findings"]["records"] == 2


@pytest.mark.parametrize("status", ["clean", "suspicious"])
def test_each_hypothesis_links_its_own_recorded_observations(tmp_path, status):
    from core.json import load_json

    _record(tmp_path, FIXTURES[1], hypothesis="First claim")
    _record(tmp_path, FIXTURES[0], hypothesis="Independent claim")
    _record(tmp_path, FIXTURES[0], hypothesis="Unrelated claim", line=40)
    outcome = ReviewOutcome(file="a.c", function="f", line=1, status=status, body="Review",
                            hypothesis="First claim", hypotheses=[
                                {"mechanism": "First claim", "confidence": "refuted", "counter": "Caller validates"},
                                {"mechanism": "Independent claim", "confidence": "medium"},
                                {"mechanism": "Missing claim", "confidence": "low"},
                            ])
    write_graded_findings(export_findings([outcome]), tmp_path)
    saved = load_json(tmp_path / "findings-graded.json")
    checks = load_json(tmp_path / "verification-checks.json")["checks"]
    trace = (saved["clean_review_traces"][0] if status == "clean"
             else saved["findings"][0]["verification_trace"])
    reviews = trace["hypothesis_reviews"]
    assert reviews[0]["check_results"]["references"] == [{"id": checks[0]["id"]}]
    assert reviews[1]["check_results"]["references"] == [{"id": checks[1]["id"]}]
    assert reviews[2]["check_results"]["status"] == "unavailable"
    assert reviews[2]["check_results"]["references"] == []
    assert all(review["support_status"] == "not_assessed" for review in reviews)
    assert trace["check_results"]["references"] == [
        {"id": checks[0]["id"], "matches_final_claim": True},
        {"id": checks[1]["id"], "matches_final_claim": False},
    ]
    assert outcome.status == status
    if status == "clean":
        assert saved["findings"] == []
        assert saved["verification_summary"]["clean_reviews"] == {
            "total": 1, "with_matching_observations": 1, "without_matching_observations": 0,
        }
        assert saved["verification_summary"]["findings"]["total"] == 0


@pytest.mark.parametrize("fail_export", [False, True])
def test_clean_hypothesis_links_fail_closed_on_ambiguity_or_export_error(tmp_path, monkeypatch, fail_export):
    from core.json import load_json

    _record(tmp_path, FIXTURES[1], hypothesis="Claim")
    if fail_export:
        def fail(*args, **kwargs):
            raise OSError("fixture export failure")
        monkeypatch.setattr(check_trace, "save_json", fail)
    outcomes = [ReviewOutcome(file="a.c", function="f", line=1, status=status, body="Review",
                              hypothesis="Claim", hypotheses=[{"mechanism": "Claim", "confidence": "refuted"}])
                for status in ["clean", "suspicious"]]
    write_graded_findings(export_findings(outcomes), tmp_path)
    saved = load_json(tmp_path / "findings-graded.json")
    traces = [saved["clean_review_traces"][0], saved["findings"][0]["verification_trace"]]
    for trace in traces:
        for link in [trace["check_results"], trace["hypothesis_reviews"][0]["check_results"]]:
            assert link["references"] == []
            assert link["status"] == ("export_error" if fail_export else "ambiguous_scope")
        assert trace["hypothesis_reviews"][0]["support_status"] == "not_assessed"


def test_replayed_event_is_linked_and_counted_once(tmp_path):
    from core.audit.record import append_audit_log, load_verified_audit_log

    _record(tmp_path, FIXTURES[0])
    row = load_verified_audit_log(tmp_path)[0]
    # Re-signing and key order do not turn one event into a new observation.
    append_audit_log(tmp_path, dict(reversed(list(row.items()))))
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious",
                            body="Fixture", hypothesis="Fixture assertion")
    write_graded_findings(export_findings([finding]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    assert sidecar["checks"] == [{k: v for k, v in row.items() if k != "integrity"}]
    assert sidecar["quarantined_checks"] == []
    assert sidecar["event_admission"] == {
        "input_records": 2, "accepted_records": 1, "duplicate_records": 1,
        "invalid_records": 0, "conflicting_ids": 0, "quarantined_records": 0,
    }
    assert graded["verification_summary"]["event_admission"] == sidecar["event_admission"]
    assert graded["verification_summary"]["observations"]["retained"]["records"] == 1
    assert graded["findings"][0]["verification_trace"]["check_results"]["references"] == [
        {"id": row["id"], "matches_final_claim": True},
    ]
    assert graded["findings"][0]["status"] == "suspicious"
    assert graded["findings"][0]["discovery"]["confirmed_by"] == []


@pytest.mark.parametrize("order", [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)])
def test_conflicting_event_id_quarantines_all_variants_regardless_of_delivery_order(tmp_path, order):
    from core.audit.record import append_audit_log, load_verified_audit_log

    seed = tmp_path / "seed"
    seed.mkdir()
    _record(seed, FIXTURES[0])
    original = load_verified_audit_log(seed)[0]
    conflict = {**original, "outcome": "refuted"}
    rows = [original, original, conflict]
    out = tmp_path / "out"
    out.mkdir()
    for index in order:
        append_audit_log(out, rows[index])
    # A separate event describing the same check is retained, without claiming
    # it is an independent execution or additional corroboration.
    independent = {**original, "id": "different-event"}
    append_audit_log(out, independent)
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious",
                            body="Fixture", hypothesis="Fixture assertion")
    write_graded_findings(export_findings([finding]), out)
    sidecar = json.loads((out / "verification-checks.json").read_text())
    graded = json.loads((out / "findings-graded.json").read_text())
    assert [check["id"] for check in sidecar["checks"]] == ["different-event"]
    assert {check["outcome"] for check in sidecar["quarantined_checks"]} == {"confirmed", "refuted"}
    assert {check["id"] for check in sidecar["quarantined_checks"]} == {original["id"]}
    assert sidecar["event_admission"] == {
        "input_records": 4, "accepted_records": 1, "duplicate_records": 1,
        "invalid_records": 0, "conflicting_ids": 1, "quarantined_records": 2,
    }
    refs = graded["findings"][0]["verification_trace"]["check_results"]["references"]
    assert refs == [{"id": "different-event", "matches_final_claim": True}]
    assert graded["verification_summary"]["event_admission"] == sidecar["event_admission"]
    assert graded["verification_summary"]["observations"]["retained"]["records"] == 1
    assert finding.status == graded["findings"][0]["status"] == "suspicious"
    assert graded["findings"][0]["discovery"]["confirmed_by"] == []
    assert len(load_verified_audit_log(out)) == 4  # append-only history is intact


@pytest.mark.parametrize("change", [
    {"scope": {"file": "other.c"}},
    {"scope": None},
    {"reason": "changed interpretation"},
    {"result": {"complete": False, "reason": "missing payload"}},
])
@pytest.mark.parametrize("reverse", [False, True])
def test_event_conflicts_include_scope_reason_and_payload(change, reverse):
    row = {"action": "verification_check", "schema_version": 1, "id": "event", "scope": {},
           "reason": "original", "result": {"complete": True}}
    rows = [row, {**row, **change}]
    checks, quarantined, admission = check_trace._admit_check_events(rows[::-1] if reverse else rows)
    assert checks == []
    assert len(quarantined) == 2
    assert admission["conflicting_ids"] == 1
    assert row["reason"] == "original"


@pytest.mark.parametrize("event_id", [None, "", "  ", 9])
def test_invalid_event_identity_is_disclosed_without_linking(event_id):
    row = {"action": "verification_check", "schema_version": 1, "id": event_id, "scope": {}}
    checks, quarantined, admission = check_trace._admit_check_events([row])
    assert checks == quarantined == []
    assert admission["invalid_records"] == admission["input_records"] == 1


@pytest.mark.parametrize("status", ["clean", "suspicious"])
def test_conflicting_ids_do_not_link_reviews_or_individual_hypothesis_traces(tmp_path, status):
    from core.audit.record import append_audit_log, load_verified_audit_log

    _record(tmp_path, FIXTURES[0])
    original = load_verified_audit_log(tmp_path)[0]
    append_audit_log(tmp_path, {**original, "reason": "different explanation"})
    outcome = ReviewOutcome(file="a.c", function="f", line=1, status=status,
                            body="Fixture", hypothesis="Fixture assertion",
                            hypotheses=[{"mechanism": "Fixture assertion"}])
    write_graded_findings(export_findings([outcome]), tmp_path)
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    trace = (graded["clean_review_traces"][0] if status == "clean"
             else graded["findings"][0]["verification_trace"])
    assert trace["hypothesis_reviews"]
    assert trace["check_results"]["references"] == []
    assert all(review["check_results"]["references"] == [] for review in trace["hypothesis_reviews"])
    kind = "clean_reviews" if status == "clean" else "findings"
    assert graded["verification_summary"][kind]["with_matching_observations"] == 0
    assert graded["verification_summary"][kind]["without_matching_observations"] == 1
    assert graded["verification_summary"]["event_admission"]["conflicting_ids"] == 1
    assert outcome.status == status


@pytest.mark.parametrize("validation_first", [False, True])
def test_source_withdrawal_links_exact_snapshot_independently_of_delivery_order(tmp_path, validation_first):
    from core.audit.record import append_audit_log, load_verified_audit_log

    old = SourceIdentity("a" * 64, (1, 2, 3, 4, 5))
    current = SourceIdentity("b" * 64, (1, 2, 3, 4, 6))
    scope = {"file": "a.c", "function": "f", "line_start": 1, "hypothesis": "Fixture assertion"}
    results = ToolChainResult(**scope, source_identity=old)

    def withdraw():
        check_trace.record_source_invalidation(tmp_path, results, source_identity_after=current,
                                              prior_receipts=("semgrep:fixture-rule",), prior_outcomes=())

    if validation_first:
        withdraw()
    _record(tmp_path, FIXTURES[0])
    if not validation_first:
        withdraw()
    # Same claim and occurrence, but a different source snapshot: no transfer.
    check_trace.record_check_observation(tmp_path, ToolChainResult(**scope, source_identity=current),
        tool="semgrep", verdict="confirmed", rule_id="fixture-rule", result=_result(FIXTURES[0]))
    invalidation = next(row for row in load_verified_audit_log(tmp_path) if row["tool"] == "source_binding")
    append_audit_log(tmp_path, invalidation)  # duplicate delivery is still one event
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    witnesses = [check for check in sidecar["checks"] if check["tool"] == "semgrep"]
    old_witness = next(check for check in witnesses if check["scope"]["source_identity"]["sha256"] == old.sha256)
    current_witness = next(check for check in witnesses if check["scope"]["source_identity"]["sha256"] == current.sha256)
    assert old_witness["outcome"] == "confirmed"
    assert old_witness["source_applicability"] == {"status": "invalidated", "validation_ids": [invalidation["id"]]}
    assert "source_applicability" not in current_witness  # absence is not a freshness certificate
    assert sidecar["source_validation"] == {
        "invalidations": 1, "invalidated_observations": 1, "unbound_inputs": 0,
        "scope": "source_file_only", "revalidated_at_export": False,
    }
    assert sidecar["event_admission"]["duplicate_records"] == 1


@pytest.mark.parametrize("provenance", ["unsigned", "tampered", "foreign"])
def test_unverified_source_withdrawals_do_not_annotate_retained_checks(tmp_path, provenance):
    from core.audit.record import load_verified_audit_log, stamp_audit_log_row

    seed = tmp_path / "seed"
    seed.mkdir()
    results = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis="Fixture assertion",
                              source_identity=SourceIdentity("a" * 64, (1, 2, 3, 4, 5)))
    check_trace.record_source_invalidation(seed, results, source_identity_after=None,
                                          prior_receipts=("semgrep:fixture-rule",), prior_outcomes=())
    row = load_verified_audit_log(seed)[0]
    out = tmp_path / "out"
    out.mkdir()
    _record(out, FIXTURES[0])
    if provenance == "unsigned":
        row.pop("integrity")
    elif provenance == "tampered":
        row = stamp_audit_log_row(row, out)
        row["reason"] = "edited after signing"
    with (out / ".audit-log.jsonl").open("a") as stream:
        stream.write(json.dumps(row) + "\n")
    write_graded_findings(export_findings([]), out)
    sidecar = json.loads((out / "verification-checks.json").read_text())
    assert len(sidecar["checks"]) == 1
    assert "source_applicability" not in sidecar["checks"][0]
    assert sidecar["source_validation"]["invalidations"] == 0


def test_conflicting_source_withdrawal_ids_are_quarantined_before_scope_linking(tmp_path):
    from core.audit.record import append_audit_log, load_verified_audit_log

    _record(tmp_path, FIXTURES[0])
    results = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis="Fixture assertion",
                              source_identity=SourceIdentity("a" * 64, (1, 2, 3, 4, 5)))
    check_trace.record_source_invalidation(tmp_path, results, source_identity_after=None,
                                          prior_receipts=("semgrep:fixture-rule",), prior_outcomes=())
    row = load_verified_audit_log(tmp_path)[1]
    append_audit_log(tmp_path, {**row, "reason": "conflicting payload for the same event"})
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    assert len(sidecar["quarantined_checks"]) == 2
    assert len(sidecar["checks"]) == 1
    assert "source_applicability" not in sidecar["checks"][0]
    assert sidecar["source_validation"]["invalidations"] == 0


def test_source_withdrawal_survives_payload_truncation(tmp_path):
    _record(tmp_path, FIXTURES[0])
    results = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis="Fixture assertion",
                              source_identity=SourceIdentity("a" * 64, (1, 2, 3, 4, 5)))
    check_trace.record_source_invalidation(tmp_path, results, source_identity_after=None,
        prior_receipts=("x" * (check_trace._PAYLOAD_BYTES + 1),), prior_outcomes=())
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    witness, withdrawal = sidecar["checks"]
    assert withdrawal["result"]["complete"] is False
    assert witness["source_applicability"] == {"status": "invalidated", "validation_ids": [withdrawal["id"]]}


def test_source_withdrawal_cannot_bind_an_unknown_dispatch_identity(tmp_path):
    results = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis="Fixture assertion")
    check_trace.record_check_observation(tmp_path, results, tool="semgrep", verdict="confirmed",
                                        rule_id="fixture-rule", result=_result(FIXTURES[0]))
    check_trace.record_source_invalidation(tmp_path, results, source_identity_after=None,
                                          prior_receipts=("semgrep:fixture-rule",), prior_outcomes=())
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    assert sidecar["source_validation"]["invalidations"] == 0
    assert "source_applicability" not in sidecar["checks"][0]


def test_source_withdrawal_does_not_attach_to_an_independent_claim(tmp_path):
    _record(tmp_path, FIXTURES[0], hypothesis="Independent claim")
    results = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis="Fixture assertion",
                              source_identity=SourceIdentity("a" * 64, (1, 2, 3, 4, 5)))
    check_trace.record_source_invalidation(tmp_path, results, source_identity_after=None,
                                          prior_receipts=("semgrep:fixture-rule",), prior_outcomes=())
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "verification-checks.json").read_text())
    assert sidecar["source_validation"]["invalidations"] == 1
    assert sidecar["source_validation"]["invalidated_observations"] == 0
    assert "source_applicability" not in sidecar["checks"][0]


def _claim_summary(out, records, *, file="consumer.c", function="consumer"):
    check_trace.record_claim_observations(out, file=file, function=function, line_start=13,
                                         verifications=records)


def test_claim_summary_is_context_not_check_evidence_or_resume_authority(tmp_path):
    from core.audit.claim_verification import ClaimVerification
    from core.audit.orchestrator import get_reviewed_set
    from core.audit.record import load_verified_audit_log

    record = ClaimVerification({"mechanism": "a claim", "action": "orchestrator_review",
                               "status": "clean", "key": "consumer.c:consumer:13"},
                              ("semgrep:explicit-error-discard",))
    _claim_summary(tmp_path, [record])
    rows = load_verified_audit_log(tmp_path)
    assert len(rows) == 1 and rows[0]["role"] == "unadjudicated_observation"
    checks, quarantined, admission = check_trace._admit_check_events(rows)
    assert checks == quarantined == [] and admission["input_records"] == 0
    assert not get_reviewed_set(tmp_path)


def test_claim_summary_snapshot_is_mutation_isolated(tmp_path, monkeypatch):
    from core.audit.claim_verification import ClaimVerification

    original = {"mechanism": "a claim", "counter": {"facts": ["original"]}}
    record = ClaimVerification(original)
    captured = []
    monkeypatch.setattr(check_trace, "append_audit_log", lambda out, event: captured.append(event))
    _claim_summary(tmp_path, [record])
    original["counter"]["facts"].append("mutated")
    view = record.hypothesis
    view["counter"]["facts"].append("another mutation")
    assert captured[0]["observations"]["data"]["details"][0]["hypothesis"]["counter"] == {"facts": ["original"]}


@pytest.mark.parametrize("value,reason", [("x" * (64 * 1024), "payload_size_limit"),
                                         (float("nan"), "payload_serialization:")])
def test_partial_claim_payload_keeps_producer_binding(tmp_path, value, reason):
    from dataclasses import asdict

    from core.json import dumps_artifact, loads

    from core.audit.claim_verification import ClaimVerification
    from core.audit.record import load_verified_audit_log
    from core.audit.verification_results import VerificationScope

    binding = VerificationScope("producer.c", "producer", 7, "a claim", SourceIdentity("a" * 64, (1, 2, 3, 4, 5)))
    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "a claim", "extra": value}, binding=binding)])
    event, = load_verified_audit_log(tmp_path)
    assert event["producer_bindings"] == [loads(dumps_artifact(asdict(binding)))]
    assert event["consumer_scope"]["file"] == "consumer.c"
    assert event["observations"]["complete"] is False
    assert event["observations"]["reason"].startswith(reason)


def test_oversized_claim_metadata_is_explicitly_unavailable_and_readable(tmp_path):
    from core.audit.claim_verification import ClaimVerification
    from core.audit.record import load_verified_audit_log
    from core.audit.verification_results import VerificationScope

    binding = VerificationScope("producer.c", "producer", 7, "x" * (128 * 1024))
    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "a claim"}, binding=binding)],
                   function="x" * (16 * 1024))
    event, = load_verified_audit_log(tmp_path)
    assert event["producer_bindings"] is None and not event["producer_bindings_complete"]
    assert event["consumer_scope"] is None and not event["consumer_scope_complete"]
    assert event["metadata_omissions"] == ["producer_bindings_size_limit", "consumer_scope_size_limit"]
    assert event["observations"]["complete"] is True
    assert len((tmp_path / ".audit-log.jsonl").read_bytes()) < 1024 * 1024


def test_tampered_and_cross_run_claim_summaries_are_not_authenticated(tmp_path):
    from core.audit.claim_verification import ClaimVerification
    from core.audit.record import load_verified_audit_log

    out = tmp_path / "out"
    out.mkdir()
    _claim_summary(out, [ClaimVerification({"mechanism": "a claim"})])
    path = out / ".audit-log.jsonl"
    original = path.read_text()
    row = json.loads(original)
    row["role"] = "supported"
    path.write_text(original + json.dumps(row) + "\n")
    assert len(load_verified_audit_log(out)) == 1
    other = tmp_path / "other"
    other.mkdir()
    (other / ".audit-log.jsonl").write_text(original)
    assert load_verified_audit_log(other) == []


def test_normal_export_retains_claim_inputs_without_verification_links(tmp_path):
    from core.audit.claims import ClaimRevision
    from core.audit.claim_verification import ClaimVerification

    hyp = {"mechanism": "Fixture assertion", "claim_id": "model-owned", "status": "finding"}
    revision = ClaimRevision(hyp, pass_id="intake", file="a.c", function="f", line_start=1)
    check_trace.record_claim_observations(tmp_path, file="a.c", function="f", line_start=1,
        verifications=[ClaimVerification(hyp, ("semgrep:alleged",), claim_revision=revision),
                       ClaimVerification({"mechanism": "untested concern"}, refuted=True)])
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                            hypothesis="Fixture assertion")
    write_graded_findings(export_findings([finding]), tmp_path)
    graded = json.loads((tmp_path / "findings-graded.json").read_text())
    sidecar = json.loads((tmp_path / "claim-observations.json").read_text())
    row, = sidecar["claim_observations"]
    assert row["claim_revisions"][0] == revision.reference()
    assert row["claim_revisions"][1] is None
    assert row["observations"]["data"]["details"][0]["hypothesis"] == hyp
    assert row["observations"]["data"]["details"][1]["proposed_refutation"] is True
    checks = json.loads((tmp_path / "verification-checks.json").read_text())
    assert checks["checks"] == []
    assert checks["summary"]["records"] == 0
    summary = graded["verification_summary"]["claim_observations"]
    assert summary["retained_events"] == summary["event_admission"]["accepted_records"] == 1
    assert summary["role"] == "unadjudicated_observation" and summary["status"] == "recorded"
    assert summary["history_complete"] is False
    assert graded["findings"][0]["verification_trace"]["check_results"]["references"] == []
    assert graded["findings"][0]["discovery"]["confirmed_by"] == []
    assert finding.status == "suspicious"


def test_claim_export_rejects_unsigned_tampered_and_cross_run_rows(tmp_path):
    from core.audit.claim_verification import ClaimVerification

    out, other = tmp_path / "out", tmp_path / "other"
    out.mkdir()
    other.mkdir()
    _claim_summary(out, [ClaimVerification({"mechanism": "a claim"})])
    path = out / ".audit-log.jsonl"
    original = path.read_text()
    signed = json.loads(original)
    unsigned = {k: v for k, v in signed.items() if k != "integrity"}
    path.write_text(original + json.dumps({**signed, "observation_count": 42}) + "\n"
                    + json.dumps(unsigned) + "\n")
    write_graded_findings(export_findings([]), out)
    assert len(json.loads((out / "claim-observations.json").read_text())["claim_observations"]) == 1
    (other / ".audit-log.jsonl").write_text(original)
    write_graded_findings(export_findings([]), other)
    assert json.loads((other / "claim-observations.json").read_text())["claim_observations"] == []


@pytest.mark.parametrize("conflict", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_claim_export_deduplicates_or_quarantines_signed_event_variants(tmp_path, conflict, reverse):
    from core.audit.claim_verification import ClaimVerification
    from core.audit.record import append_audit_log, load_verified_audit_log

    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "a claim"})])
    original = {k: v for k, v in load_verified_audit_log(tmp_path)[0].items() if k != "integrity"}
    # Invalid conflicting shape must quarantine the valid variant too.
    variant = {**original, "observation_count": -1} if conflict else dict(original)
    (tmp_path / ".audit-log.jsonl").unlink()
    for row in ([variant, original] if reverse else [original, variant]):
        append_audit_log(tmp_path, row)
    _record(tmp_path, FIXTURES[0])
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "claim-observations.json").read_text())
    admission = sidecar["event_admission"]
    assert len(json.loads((tmp_path / "verification-checks.json").read_text())["checks"]) == 1
    assert admission["input_records"] == 2
    if conflict:
        assert sidecar["claim_observations"] == []
        assert len(sidecar["quarantined_claim_observations"]) == 2
        assert admission["conflicting_ids"] == admission["invalid_records"] == 1
    else:
        assert len(sidecar["claim_observations"]) == 1
        assert sidecar["quarantined_claim_observations"] == []
        assert admission["duplicate_records"] == 1


def test_claim_export_retains_disclosed_partial_payload_and_metadata(tmp_path):
    from core.audit.claims import ClaimRevision
    from core.audit.claim_verification import ClaimVerification

    hyp = {"mechanism": "a" * (80 * 1024)}
    revision = ClaimRevision(hyp, pass_id="intake", file="a.c", function="f" * (140 * 1024), line_start=1)
    check_trace.record_claim_observations(tmp_path, file="a.c", function="f" * (20 * 1024), line_start=1,
        verifications=[ClaimVerification(hyp, claim_revision=revision)])
    write_graded_findings(export_findings([]), tmp_path)
    sidecar = json.loads((tmp_path / "claim-observations.json").read_text())
    row, = sidecar["claim_observations"]
    assert row["consumer_scope"] is row["claim_revisions"] is None
    assert not row["observations"]["complete"]
    assert set(row["metadata_omissions"]) == {"consumer_scope_size_limit", "claim_revisions_size_limit"}
    assert sidecar["event_admission"]["invalid_records"] == 0


def test_claim_export_keeps_legacy_missing_lineage_explicit(tmp_path):
    from core.audit.claim_verification import ClaimVerification
    from core.audit.record import append_audit_log, load_verified_audit_log

    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "a claim"})])
    row = load_verified_audit_log(tmp_path)[0]
    for key in ("integrity", "claim_revisions", "claim_revisions_complete"):
        row.pop(key, None)
    (tmp_path / ".audit-log.jsonl").unlink()
    append_audit_log(tmp_path, row)
    write_graded_findings(export_findings([]), tmp_path)
    retained, = json.loads((tmp_path / "claim-observations.json").read_text())["claim_observations"]
    assert "claim_revisions" not in retained
    assert retained["producer_bindings"] == [None]


@pytest.mark.parametrize("failed_artifact", ["claim-observations.json", "verification-checks.json"])
def test_claim_and_check_artifact_failures_are_independent(tmp_path, monkeypatch, failed_artifact):
    from core.audit.claim_verification import ClaimVerification

    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "a claim"})])
    _record(tmp_path, FIXTURES[0])
    original = check_trace.save_json
    def save(path, data):
        if path.name == failed_artifact:
            raise OSError("owned artifact failure")
        return original(path, data)
    monkeypatch.setattr(check_trace, "save_json", save)
    write_graded_findings(export_findings([]), tmp_path)
    summary = json.loads((tmp_path / "findings-graded.json").read_text())["verification_summary"]
    if failed_artifact == "claim-observations.json":
        assert summary["claim_observations"]["status"] == "export_error"
        assert summary["claim_observations"]["artifact"] is None
        assert summary["export_status"] == "recorded"
        assert summary["observations"]["retained"]["records"] == 1
    else:
        assert summary["export_status"] == "export_error"
        assert summary["artifact"] is None
        assert summary["claim_observations"]["status"] == "recorded"
        assert summary["claim_observations"]["retained_events"] == 1


def test_claim_history_does_not_expand_checker_artifact(tmp_path):
    from core.audit.claim_verification import ClaimVerification

    _record(tmp_path, FIXTURES[0])
    write_graded_findings(export_findings([]), tmp_path)
    before = (tmp_path / "verification-checks.json").read_bytes()
    _claim_summary(tmp_path, [ClaimVerification({"mechanism": "a" * (80 * 1024)})])
    write_graded_findings(export_findings([]), tmp_path)
    assert (tmp_path / "verification-checks.json").read_bytes() == before
    claims = json.loads((tmp_path / "claim-observations.json").read_text())
    assert len(claims["claim_observations"]) == 1


def test_normal_export_indexes_revision_without_promoting_raw_checks(tmp_path):
    from core.audit.claims import ClaimRevision
    from core.audit.claim_verification import ClaimVerification

    hyp = {"mechanism": "Fixture assertion"}
    revision = ClaimRevision(hyp, pass_id="intake", file="a.c", function="f", line_start=1)
    producer = ToolChainResult(file="a.c", function="f", line_start=1, hypothesis=hyp["mechanism"],
                               claim_revision=revision)
    check_trace.record_claim_observations(tmp_path, file="a.c", function="f", line_start=1,
        verifications=[ClaimVerification(hyp, claim_revision=revision)])
    check_trace.record_check_observation(tmp_path, producer, tool="semgrep", verdict="confirmed",
                                       rule_id="fixture", result=_result(FIXTURES[0]))
    finding = ReviewOutcome(file="a.c", function="f", line=1, status="suspicious", body="Fixture",
                            hypothesis=hyp["mechanism"])
    write_graded_findings(export_findings([finding]), tmp_path)
    claims = json.loads((tmp_path / "claim-observations.json").read_text())
    checks = json.loads((tmp_path / "verification-checks.json").read_text())
    indexed, = claims["claim_index"]["claims"]
    assert indexed["claim_reference"] == revision.event_reference()
    assert indexed["producer_check_ids"] == [checks["checks"][0]["id"]]
    assert indexed["adjudication"] == "unadjudicated"
    assert "hypothesis" not in indexed and "statement" not in indexed
    assert claims["producer_checks_artifact"] == "verification-checks.json"
    assert finding.status == "suspicious"


def test_conflicting_revision_definitions_do_not_change_checker_export(tmp_path):
    from copy import deepcopy
    from uuid import uuid4
    from core.audit.claims import ClaimRevision
    from core.audit.claim_verification import ClaimVerification
    from core.audit.record import append_audit_log, load_verified_audit_log

    hyp = {"mechanism": "Fixture assertion"}
    revision = ClaimRevision(hyp, pass_id="intake", file="a.c", function="f", line_start=1)
    check_trace.record_claim_observations(tmp_path, file="a.c", function="f", line_start=1,
        verifications=[ClaimVerification(hyp, claim_revision=revision)])
    original = load_verified_audit_log(tmp_path)[0]
    variant = deepcopy({k: v for k, v in original.items() if k != "integrity"})
    variant["id"] = uuid4().hex
    variant["observations"]["data"]["details"][0]["hypothesis"]["mechanism"] = "different concern"
    append_audit_log(tmp_path, variant)
    _record(tmp_path, FIXTURES[0])
    write_graded_findings(export_findings([]), tmp_path)
    claims = json.loads((tmp_path / "claim-observations.json").read_text())
    assert claims["claim_index"]["claims"] == []
    quarantine, = claims["claim_index"]["quarantined_revisions"]
    assert quarantine["revision_id"] == revision.revision_id
    assert len(claims["claim_observations"]) == 2
    assert len(json.loads((tmp_path / "verification-checks.json").read_text())["checks"]) == 1
