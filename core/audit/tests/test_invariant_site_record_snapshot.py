"""Site result records are independent data snapshots."""

from core.audit.invariant_smt import SiteResult


def test_serialized_model_edits_leave_original_result_unchanged() -> None:
    result = SiteResult(line=3, code="Count = 1;", verdict="unknown", model={"Count": 1})
    record = result.to_dict()
    assert record["model"] == {"Count": 1}
    record["model"]["Count"] = 2
    record["model"]["Other"] = 3
    assert result.model == {"Count": 1}
    assert result.to_dict()["model"] == {"Count": 1}


def test_model_edits_leave_existing_record_unchanged() -> None:
    result = SiteResult(line=3, code="Count = 1;", verdict="unknown", model={"Count": 1})
    record = result.to_dict()
    result.model["Count"] = 2
    assert record["model"] == {"Count": 1}


def test_empty_model_remains_omitted() -> None:
    result = SiteResult(line=3, code="Count = 1;", verdict="unknown")
    assert result.to_dict() == {"line": 3, "code": "Count = 1;", "verdict": "unknown"}
