"""One real SDK/G publication carries a retained, narrowly scoped source fact.

Original parser/preparation binds the fixed source; only raw checker transport
is inert. This proves integration/invalidation, not live solver correctness or security impact.
No history, original owner, lease, G receipt or publication ACK is fabricated.
"""
from copy import deepcopy
from dataclasses import asdict
import json
import sys
from types import SimpleNamespace

import pytest

from core.audit import orchestrator as orch
from core.audit.claim_verification import ClaimVerification
from core.audit.findings_export import write_graded_findings
from core.audit.report import generate_report, write_report, write_markdown_report, _format_summary
from core.audit.review_claims import record_intake
from .test_original_source_claim_ACK import _run, owned_shutdown  # noqa: F401 -- original lifecycle fixture
from .test_ordinary_primary_durable_G import actual_row, closed_optional_metadata  # noqa: F401
from core.llm.tests.test_prepared_attempt_reservation import sdk_clients  # noqa: F401


@pytest.fixture
def supported_prepared_case(tmp_path, monkeypatch):
    # Unlike the inert unit-level preparation fixture, keep ALL original parser
    # and preparation definitions installed for original publication custody.
    from core.audit import prepared_claim_context as preparation
    from core.audit.claim_support_contracts import PreparedTargetBinding
    from core.audit.claims import ClaimRevision
    from core.audit.integer_abi import integer_abi_key
    from core.audit.integer_witness import source_model_scope
    from core.audit.prepared_claim_pipeline import PreparedClaimPipeline
    from core.audit.probe_function_scope import source_for_function, source_binding
    from core.audit.refutation_source import capture_source_identity
    from core.audit.smt_claim_contracts import PreparedSMTAnchor
    from core.audit.sweep import SweepResult
    from core.audit.verification_results import VerificationScope

    source = b"int Read(int Value) { if (Value >= 2147483647) return Value + 1; return 0; }"
    root, out = tmp_path / "target", tmp_path / "out"
    root.mkdir()
    out.mkdir()
    (root / "unit.c").write_bytes(source)
    identity = capture_source_identity(root, "unit.c")
    scope, selected = source_for_function(source.decode(), "unit.c", "Read")
    assert scope.status == "selected" and selected is not None
    assert (scope.start, scope.end) == (0, len(source))
    operation = preparation.bind_arithmetic_operation(
        selected, ("Value", "1"), "+", language="c", integer_abi="ilp32")
    assert operation.status == operation.type_status == "bound"
    assert operation.guard_status != "unavailable"
    anchor = PreparedSMTAnchor("unit.c", identity, source, scope.start, scope.end, selected.encode())
    target = PreparedTargetBinding("prepared-unit", "prepared-target", "prepared-build",
        ("prepared-dependency", "integer-abi:" + integer_abi_key("ilp32")),
        tuple(source_model_scope()["assumptions"]), "source", "source-language")
    manifest = tmp_path / "fixture-manifest.json"
    manifest.write_text(json.dumps({"target": asdict(target), "source_sha256": identity.sha256,
                                   "byte_start": scope.start, "byte_end": scope.end}))

    def reload_current():
        data = json.loads(manifest.read_text())
        saved_target = dict(data["target"])
        for key in ("dependencies", "assumptions", "correspondence_ids"):
            saved_target[key] = tuple(saved_target[key])
        content = (root / "unit.c").read_bytes()
        current = capture_source_identity(root, "unit.c")
        if current is None or current.sha256 != data["source_sha256"]:
            return None
        start, end = data["byte_start"], data["byte_end"]
        return (PreparedTargetBinding(**saved_target),
                PreparedSMTAnchor("unit.c", current, content, start, end, content[start:end]))

    statement = "integer overflow in `Value + 1`"
    revision = ClaimRevision({"mechanism": statement}, pass_id="pipeline-pass",
                             file="unit.c", function="Read", line_start=1)
    binding = VerificationScope("unit.c", "Read", 1, statement, identity)
    record = ClaimVerification(revision.hypothesis, binding=binding, claim_revision=revision)
    prepared = preparation.prepare_overflow_claim_context(revision=revision, scope=binding,
        anchor=anchor, target=target, integer_abi="ilp32", current_prepared=reload_current)
    assert isinstance(prepared, preparation.PreparedOverflowContext)
    pipeline = PreparedClaimPipeline(root, out)
    pipeline.stage(record, target=target, anchor=anchor, current_prepared=reload_current)
    details = {"feasible": True, "model": {"Value": 2147483647}, "witness_validated": True,
        "mathematical_result": 2147483648,
        "result_range": {"minimum": -2147483648, "maximum": 2147483647},
        **source_model_scope(),
        "source_scope": source_binding(selected, "Read", verb="check-overflow",
                                       integer_abi="ilp32", hypothesis=statement),
        "source_operation": preparation._operation_details(operation, "ilp32"),
        "smt_execution": {"identity_status": "matched", "scope": "worker-invocation-only",
                          "request_id": "actual-request", "executed_request_id": "actual-request"}}
    result = SweepResult(tool="smt", file_path="unit.c", function_name="Read",
                         outcome="confirmed", rule_id="smt:check-overflow", details=details)
    c = SimpleNamespace(root=root, out=out, scope=binding, anchor=anchor, target=target,
                        pipeline=pipeline, record=record, result=result, calls=[])

    def inert(**kwargs):
        c.calls.append(kwargs)
        return deepcopy(c.result)

    monkeypatch.setattr(orch, "run_smt_verb_direct", inert)
    return c


@pytest.mark.slow
@pytest.mark.parametrize('fault', ['healthy', 'stale-raw-result', 'incorrect-model'])
def test_supported_fact_reaches_original_SDK_G_and_default_reports(
        supported_prepared_case, tmp_path, monkeypatch, sdk_clients, fault):  # noqa: F811
    c = supported_prepared_case
    # Dispatch selection is inert. The original IHV intake, original tool-chain
    # preparation/retention, and every SDK/G/collector/reader guard still run.
    from core.audit import cwe_dispatch
    monkeypatch.setattr(cwe_dispatch, 'route_hypothesis_to_checkers',
                        lambda *a, **k: SimpleNamespace(dominated=True))
    monkeypatch.setattr(orch, '_hypothesis_to_tool_chain',
                        lambda *a, **k: [{'type': 'smt', 'config': {'verb': 'check-overflow'}}])
    monkeypatch.setattr(orch, '_gather_library_candidates', lambda *a, **k: [])
    if fault == 'incorrect-model':
        c.result.details['model'] = {'Value': 0}
    original_staged = c.pipeline._staged[c.pipeline._key(c.record)]
    staged = []
    observed = []
    previous = sys.getprofile()
    intake_code = record_intake.__code__
    ihv_code = orch._verify_hypotheses_immediate.__code__

    def stage_actual_intake(frame, event, value):
        if (event == 'return' and frame.f_code is intake_code
                and frame.f_back is not None and frame.f_back.f_code is ihv_code):
            revision, = frame.f_locals['revisions']
            assert (revision.file, revision.function, revision.line_start) == ('unit.c', 'Read', 1)
            assert revision.hypothesis['mechanism'] == c.scope.hypothesis
            # Stage the ORIGINAL live intake revision using the existing API;
            # never replace the returned history or mint an authority object.
            record = ClaimVerification(revision.hypothesis, binding=c.scope, claim_revision=revision)
            c.pipeline.stage(record, target=c.target, anchor=c.anchor,
                             current_prepared=original_staged.current)
            staged.append(revision)
        if previous is not None:
            previous(frame, event, value)

    def observe_original_ACK(value, source):
        from core.audit import ordinary_primary_publication as g
        assert source == c.root / 'unit.c'
        assert g.original_live_acknowledged(value.outcome, value.acknowledgement, value.gap)
        observed.append(value)

    try:
        sys.setprofile(stage_actual_intake)
        result, error, config, out = _run(tmp_path, monkeypatch, sdk_clients,
            observe_original_ACK, prepared_case=c)
    finally:
        sys.setprofile(previous)
    assert error is None and result is not None
    assert len(staged) == len(observed) == len(c.calls) == 1
    revision, = staged
    bound, = observed
    signed = actual_row(config)
    assert signed.body == bound.outcome.body
    history = signed.review_claims
    material = history['source_claim_material']
    claim, = material['claims']
    assert claim['claim_id'] == revision.claim_id and claim['revision_id'] == revision.revision_id
    assert claim['intake_pass_id'] == revision.pass_id
    assert material['origin_pass_id'] == bound.owner.pass_id
    assert material['occurrence'] == ['unit.c', 'Read', 1]
    assert len((out / 'review-journal.jsonl').read_text().splitlines()) == 1
    assert len(config.prepared_claim_pipeline._source_claim_publications) == 1
    assert len(config.prepared_claim_pipeline._source_claim_transitions) == 1
    if fault == 'incorrect-model':
        assert claim['state'] == 'unresolved' and claim['accepted_event_ids'] == []
    else:
        assert claim['state'] == 'supported'
        fact, = c.pipeline.source_claim_snapshot().facts
        assert claim['accepted_event_ids'] == [fact.event_id]
        assert fact.request_id == fact.executed_request_id == 'actual-request'
        if fault == 'stale-raw-result':
            raw, = (out / 'prepared-smt-results').glob('*.json')
            raw.write_text('{}')
    sealed = deepcopy(history)
    original_status, original_body = bound.outcome.status, bound.outcome.body
    export = {'findings': [], 'clean_review_traces': [], 'stats': {}}
    write_graded_findings(export, out, prepared_claim_pipeline=c.pipeline)
    payload = export['source_claim_decisions']
    row, = payload['rows']
    decision, = row['claims']
    expected = 'supported' if fault == 'healthy' else 'unresolved'
    assert decision['claim_id'] == revision.claim_id and decision['revision_id'] == revision.revision_id
    assert decision['state'] == expected
    if fault == 'healthy':
        assert decision['accepted_event_ids'] == claim['accepted_event_ids']
    elif fault == 'stale-raw-result':
        assert row['state'] == 'unresolved' and row['reason'] == 'published_state_not_reproduced'
        assert decision['reason'] == 'published_state_not_reproduced'
        assert 'accepted_event_ids' not in decision
        assert 'missing_obligations' not in decision
    else:
        assert decision['accepted_event_ids'] == []
    assert payload['status_authority'] is False and payload['observed_at_export'] is True
    assert json.loads((out / 'findings-graded.json').read_text())['source_claim_decisions'] == payload
    report = generate_report(out, target_path=c.root)
    recorded = {**payload,
        'currentness': 'recorded-at-export-not-revalidated-on-report-load',
        'publication_authentication': 'not-revalidated-on-report-load'}
    assert report['source_claim_decisions'] == recorded
    report_path = write_report(report, out)
    assert json.loads(report_path.read_text())['source_claim_decisions'] == recorded
    markdown_path = write_markdown_report(report, out, target_path=c.root)
    markdown = markdown_path.read_text()
    console = _format_summary(report)
    count = '1 supported, 0 unresolved' if fault == 'healthy' else '0 supported, 1 unresolved'
    assert count in markdown and count in console
    assert revision.claim_id in markdown and revision.revision_id in markdown
    assert 'source freshness has not been checked again' in markdown
    assert actual_row(config).review_claims == sealed
    assert bound.outcome.status == original_status and bound.outcome.body == original_body
