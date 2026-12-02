"""Summary presence must not invent CFG or path proof."""
from types import SimpleNamespace
import pytest
from core.analysis.summaries import FunctionSummary
from core.analysis.taint_summaries import TaintSummary
from core.audit.evidence_grade import grade_evidence_record, EvidenceSource, Confidence
from core.evidence import EvidenceRecord, EvidenceTier


def test_actual_php_zero_rule_heuristic_summary_remains_unverified_observation():
    # Exact persisted source-derived fields of the paid PHP target summary;
    # no reviewer label, response, gold or expected verdict enters a prompt.
    summary = FunctionSummary(function="deleteUser", file="unit.php",
        taint_rules=[], preconditions=[], returns=[], error_paths=[],
        callees=["strlen", "exec"], evidence_tier=EvidenceTier.HEURISTIC,
        source="mechanical", confidence="medium")
    record = EvidenceRecord(file="unit.php", function="deleteUser", taint_summary=summary)
    item, = grade_evidence_record(record)
    assert item.source == EvidenceSource.TAINT_APPROX
    assert item.confidence == Confidence.LOW
    assert item.description == "Heuristic taint-summary observation; flow unverified"
    assert "CFG" not in item.description
    assert record.taint_summary is summary and summary.taint_rules == []


def test_actual_cfg_call_observations_keep_their_distinct_lineage():
    summary = TaintSummary(function="f", params=("value",),
        call_arg_taint=frozenset({("sink", 0, 0)}))
    item, = grade_evidence_record(EvidenceRecord(file="a.py", function="f", taint_summary=summary))
    assert item.description == "CFG-derived parameter-flow observations"
    assert item.confidence == Confidence.HIGH
    assert "path-sensitive" not in item.description


@pytest.mark.parametrize("summary", [
    TaintSummary(function="f", params=("value",)),
    TaintSummary(function="f", params=("value",), call_arg_taint=frozenset({("sink",0,0)}), summary_unknown=True),
    TaintSummary(function="f", params=("value",), call_arg_taint=frozenset({("sink",0,0)}), summary_unconverged=True),
    SimpleNamespace(call_arg_taint=frozenset({("sink",0,0)})),
    {"call_arg_taint": [["sink",0,0]]},
    FunctionSummary(function="f", file="a.c", evidence_tier=EvidenceTier.XREF_BACKED),
])
def test_empty_unknown_and_foreign_summaries_cannot_claim_cfg_flow(summary):
    item, = grade_evidence_record(EvidenceRecord(file="unit", function="f", taint_summary=summary))
    assert item.confidence == Confidence.LOW
    assert "CFG" not in item.description
    assert "unverified" in item.description
