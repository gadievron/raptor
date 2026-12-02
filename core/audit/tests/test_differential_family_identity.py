"""One declared peer cannot supply several members of a differential quorum."""
from core.audit.differential import (
    CONTRACT_ACCEPT_REJECT, MIN_CONFORMING_EXECUTED, OBS_ACCEPT, OBS_REJECT,
    VERDICT_CONFIRMED, VERDICT_INCONCLUSIVE, MemberObservation, VectorVerdict,
    classify_lead, classify_vector, differential_applicable, usable_family,
)


def _lead(peers):
    return {"dimension": "guard-predicate", "file": "pkg/dev.py", "function": "dev",
            "line": 1, "family_functions": peers}


def _peers():
    return [{"file": f"pkg/peer_{index}.py", "function": "peer", "line": 1}
            for index in range(MIN_CONFORMING_EXECUTED)]


def _observations(peers):
    return [MemberObservation(peer["function"], peer["file"], OBS_REJECT) for peer in peers]


def _vector(peers):
    return classify_vector(CONTRACT_ACCEPT_REJECT,
        MemberObservation("dev", "pkg/dev.py", OBS_ACCEPT), _observations(peers), vector_index=0)


def test_repeated_peer_rows_cannot_satisfy_family_floor():
    peer = _peers()[0]
    repeated = [dict(peer) for _ in range(MIN_CONFORMING_EXECUTED)]
    admitted, reason = differential_applicable(_lead(repeated))
    assert not admitted and "repeats" in reason
    assert usable_family(_lead(repeated)) == [peer]
    vector = _vector(repeated)
    assert vector.verdict == VERDICT_INCONCLUSIVE
    lead = classify_lead(CONTRACT_ACCEPT_REJECT, [vector], family_floor=MIN_CONFORMING_EXECUTED)
    assert not lead.meets_family_floor


def test_same_function_name_in_distinct_files_remains_distinct():
    peers = _peers()
    assert differential_applicable(_lead(peers)) == (True, "")
    assert usable_family(_lead(peers)) == peers
    vector = _vector(peers)
    lead = classify_lead(CONTRACT_ACCEPT_REJECT, [vector], family_floor=MIN_CONFORMING_EXECUTED)
    assert vector.verdict == VERDICT_CONFIRMED and lead.meets_family_floor


def test_deviant_cannot_supply_a_conforming_peer_observation():
    peers = _peers()
    peers[0] = {"file": "pkg/dev.py", "function": "dev", "line": 1}
    assert not differential_applicable(_lead(peers))[0]
    assert _vector(peers).verdict == VERDICT_INCONCLUSIVE


def test_preclassified_vector_cannot_bypass_distinct_member_floor():
    repeated = [_peers()[0]] * MIN_CONFORMING_EXECUTED
    supplied = VectorVerdict(vector_index=0, verdict=VERDICT_CONFIRMED,
        reason="supplied directional label", contract=CONTRACT_ACCEPT_REJECT,
        deviant=MemberObservation("dev", "pkg/dev.py", OBS_ACCEPT), conforming=_observations(repeated))
    lead = classify_lead(CONTRACT_ACCEPT_REJECT, [supplied], family_floor=MIN_CONFORMING_EXECUTED)
    assert lead.verdict == VERDICT_INCONCLUSIVE and not lead.meets_family_floor


def test_invalid_earlier_vector_does_not_hide_a_valid_directional_vector():
    invalid = VectorVerdict(vector_index=0, verdict=VERDICT_CONFIRMED,
        reason="repeated peer label", contract=CONTRACT_ACCEPT_REJECT,
        deviant=MemberObservation("dev", "pkg/dev.py", OBS_ACCEPT),
        conforming=_observations([_peers()[0]] * MIN_CONFORMING_EXECUTED))
    valid = _vector(_peers())
    lead = classify_lead(CONTRACT_ACCEPT_REJECT, [invalid, valid], family_floor=MIN_CONFORMING_EXECUTED)
    assert lead.verdict == VERDICT_CONFIRMED and lead.meets_family_floor
    assert lead.vectors == [invalid, valid]


def test_normal_differential_pass_rejects_repeated_family_before_proposal(tmp_path):
    from core.audit.orchestrator import OrchestratorConfig, OrchestratorResult, _run_differential_verification
    from core.audit.record import load_audit_log

    target, out = tmp_path / "target", tmp_path / "out"
    target.mkdir()
    out.mkdir()
    calls = []
    def forbidden(prompt, system):
        calls.append(prompt)
        raise AssertionError("duplicate family reached the proposal client")
    result = OrchestratorResult()
    lead = _lead([_peers()[0]] * MIN_CONFORMING_EXECUTED)
    returned = _run_differential_verification(result,
        OrchestratorConfig(target_path=target, out_dir=out), {"leads": [lead]}, llm_client=forbidden)
    assert calls == [] and returned == [] and result.outcomes == []
    assert result.reviewed == result.findings == result.suspicious == 0
    records = [row for row in load_audit_log(out) if row.get("action") == "differential_verification"]
    assert len(records) == 1
    assert any("repeats" in item["reason"] for item in records[0]["skipped_ineligible"])
    assert records[0]["leads_executed"] == records[0]["executions"] == 0
