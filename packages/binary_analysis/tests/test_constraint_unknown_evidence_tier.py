"""Real constraint results keep inconclusive checks out of the proof tier."""

import json

import pytest

from core.evidence import EvidenceTier
from packages.binary_analysis.constraints import validate_constraint_file
from packages.binary_analysis.validation_handoff import build_validation_handoff


@pytest.mark.parametrize("conditions,expected,tier", [
    (["Value / 2 == 0"], None, EvidenceTier.HEURISTIC),
    (["Value == 2"], True, EvidenceTier.SMT_PROVED),
    (["Value == 2", "Value == 3"], False, EvidenceTier.SMT_PROVED),
], ids=["unsupported-numeric-clause", "sat", "unsat"])
def test_real_constraint_status_controls_evidence_and_handoff(tmp_path, conditions, expected, tier):
    pytest.importorskip("z3")
    payload = {"profile": "uint8", "conditions": conditions}
    path = tmp_path / "conditions.json"
    path.write_text(json.dumps(payload))
    packet, evidence = validate_constraint_file(path, binary_sha256="b" * 64)

    assert packet["input"] == payload
    result = packet["result"]
    assert result["feasible"] is expected
    assert len(evidence) == 1
    record = evidence[0]
    assert record.tier is tier
    assert record.confidence == ("candidate" if expected is None else "confirmed")
    assert packet["evidence_id"] == record.id
    assert record.data == {"conditions": conditions, "profile": "uint8", "result": result}
    if expected is None:
        assert result["unknown"] == conditions
        assert len(result["unknown_reasons"]) == 1
        assert result["unknown_reasons"][0]["text"] == conditions[0]
        assert result["unknown_reasons"][0]["kind"]
        assert result["unknown_reasons"][0]["detail"]
    else:
        assert result["unknown"] == []

    handoff = build_validation_handoff(
        target_path=str(tmp_path / "metadata-only.bin"), binary_sha256="b" * 64,
        context_map={"constraints": packet, "candidate_flows": [
            {"id": "flow", "source_function": "Read"},
        ]}, evidence=evidence, decompilations={},
    )
    available = handoff["evidence_available"]
    assert available["constraints_present"] is True
    assert available["tiers"][EvidenceTier.SMT_PROVED.value] == (0 if expected is None else 1)
    missing = handoff["candidate_flows"][0]["missing_evidence"]
    requirement = "explicit_constraint_check_if_the_claim_depends_on_path_feasibility"
    assert (requirement in missing) is (expected is None)
    assert handoff["can_promote_findings"] is False
    assert handoff["candidate_flows"][0]["can_promote_to_finding"] is False
