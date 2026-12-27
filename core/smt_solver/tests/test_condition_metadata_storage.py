"""Condition metadata admission uses stored dictionary and text values."""

import pytest

from packages.exploit_feasibility.smt_path import _normalise_conditions


class RedirectedMetadata(dict[str, object]):
    def __contains__(self, key: object) -> bool:
        return False

    def __getitem__(self, key: str) -> object:
        return "shadow"

    def get(self, key: str, default: object = None) -> object:
        return {"condition": "shadow < 0", "step_index": 99, "negated": True}.get(key, default)


class RaisingMetadata(dict[str, object]):
    def __contains__(self, key: object) -> bool:
        raise RuntimeError("metadata lookup override called")

    def __getitem__(self, key: str) -> object:
        raise RuntimeError("metadata lookup override called")

    def get(self, key: str, default: object = None) -> object:
        raise RuntimeError("metadata lookup override called")


class FalseText(str):
    def __bool__(self) -> bool:
        return False


class RaisingTruthText(str):
    def __bool__(self) -> bool:
        raise RuntimeError("text truth override called")


class TruthyEmptyText(str):
    def __bool__(self) -> bool:
        return True


@pytest.mark.parametrize("metadata_type", [RedirectedMetadata, RaisingMetadata])
@pytest.mark.parametrize("key", ["text", "condition"])
def test_metadata_uses_stored_predicate_index_and_polarity(
    metadata_type: type[dict[str, object]], key: str,
) -> None:
    metadata = metadata_type({key: "Value > 0", "step_index": 4, "negated": False})
    result = _normalise_conditions([metadata])
    assert [(item.text, item.step_index, item.negated) for item in result] == [
        ("Value > 0", 4, False),
    ]
    assert dict.get(metadata, key) == "Value > 0"


@pytest.mark.parametrize("text_type", [FalseText, RaisingTruthText])
@pytest.mark.parametrize("key", ["text", "condition"])
def test_nonempty_stored_text_does_not_invoke_truth_hooks(text_type: type[str], key: str) -> None:
    result = _normalise_conditions([{key: text_type("Value > 0")}])
    assert result[0].text == "Value > 0"
    assert type(result[0].text) is str


@pytest.mark.parametrize("key", ["text", "condition"])
def test_truthy_empty_stored_text_is_rejected(key: str) -> None:
    with pytest.raises(ValueError, match="missing 'text'"):
        _normalise_conditions([{key: TruthyEmptyText("")}])


@pytest.mark.parametrize("metadata_type", [RedirectedMetadata, RaisingMetadata])
def test_invalid_stored_primary_does_not_fall_back_to_legacy(
    metadata_type: type[dict[str, object]],
) -> None:
    with pytest.raises(ValueError, match="missing 'text'"):
        _normalise_conditions([metadata_type({"text": None, "condition": "Value > 0"})])
