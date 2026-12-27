"""Site report reasons use stored text presence."""

import pytest

from core.audit.invariant_smt import SiteResult


class HiddenTruth(str):
    def __bool__(self) -> bool:
        return False


class InventedTruth(str):
    def __bool__(self) -> bool:
        return True


class RaisedTruth(str):
    def __bool__(self) -> bool:
        raise AssertionError("virtual reason truth called")


@pytest.mark.parametrize("cls", [HiddenTruth, InventedTruth, RaisedTruth])
@pytest.mark.parametrize("text", ["", "stored reason"])
def test_site_reason_uses_stored_text(cls: type[str], text: str) -> None:
    reason = cls(text)
    result = SiteResult(line=1, code="data-only", verdict="unknown", reason=reason).to_dict()
    if text:
        assert result["reason"] is reason
    else:
        assert "reason" not in result
