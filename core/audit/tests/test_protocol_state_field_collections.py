"""Optional learned state metadata keeps its iterable and filtering contracts."""

from collections.abc import Iterator

import pytest

from core.audit.protocol_state import _learned_state_fields


@pytest.mark.parametrize("value", [1, True, 0.5])
def test_noniterable_state_field_collection_is_empty(value: object) -> None:
    assert _learned_state_fields({"state_fields": value}) == {}


@pytest.mark.parametrize("kind", ["list", "tuple", "iterator"])
def test_valid_iterable_retains_the_original_entry(kind: str) -> None:
    entry = {"field": "State", "provenance": "study_receipt", "authority": "peer"}
    collection = [entry] if kind == "list" else (entry,) if kind == "tuple" else iter([entry])
    out = _learned_state_fields({"state_fields": collection})
    assert out == {"State": entry}
    assert out["State"] is entry


@pytest.mark.parametrize("value", [None, False, 0, "State", {"field": "State"}])
def test_existing_empty_and_nonrecord_collections_stay_empty(value: object) -> None:
    assert _learned_state_fields({"state_fields": value}) == {}


def test_invalid_records_and_prior_labels_do_not_hide_a_valid_entry() -> None:
    entry = {"field": " State ", "provenance": "study_receipt"}
    out = _learned_state_fields({"state_fields": [None, "State", {}, {"field": "Other", "provenance": "llm_prior"}, entry]})
    assert out == {"State": entry}
    assert out["State"] is entry


def test_iteration_body_errors_keep_propagating() -> None:
    def records() -> Iterator[dict[str, str]]:
        yield {"field": "State", "provenance": "study_receipt"}
        raise TypeError("state metadata iteration failed")

    with pytest.raises(TypeError, match="state metadata iteration failed"):
        _learned_state_fields({"state_fields": records()})
