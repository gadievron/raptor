"""List-valued condition-result metadata is serialized by value."""

from core.audit.condition_smt import AuthBypassResult


def test_serialized_list_edits_leave_original_result_unchanged() -> None:
    result = AuthBypassResult(bypassed_checks=["check"])
    record = result.to_dict()
    record["bypassed_checks"].append("other")
    assert result.bypassed_checks == ["check"]
    assert result.to_dict()["bypassed_checks"] == ["check"]


def test_result_list_edits_leave_existing_record_unchanged() -> None:
    result = AuthBypassResult(bypassed_checks=["check"])
    record = result.to_dict()
    result.bypassed_checks.clear()
    assert record["bypassed_checks"] == ["check"]


def test_empty_list_remains_omitted() -> None:
    result = AuthBypassResult()
    assert result.to_dict() == {"bypass_found": False, "reasoning": ""}
