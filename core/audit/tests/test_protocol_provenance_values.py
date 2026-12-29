"""Provenance markers use stored text, not an enum or subclass display name."""

from enum import Enum

import pytest

from core.audit.protocol_state import _invariant_receipt, _learned_state_fields


class Tier(str, Enum):
    PRIOR = "llm_prior"
    VERBATIM = "verbatim"


class DisplayLabel(str):
    def __str__(self) -> str:
        return "verbatim" if str.__str__(self) == "llm_prior" else "llm_prior"


@pytest.mark.parametrize("consumer", ["invariant", "state"])
@pytest.mark.parametrize(("provenance", "accepted"), [
    (Tier.PRIOR, False),
    (Tier.VERBATIM, True),
    (DisplayLabel("llm_prior"), False),
    (DisplayLabel("verbatim"), True),
    ("llm_prior", False),
    ("verbatim", True),
])
def test_provenance_uses_the_stored_marker_value(consumer: str, provenance: str, accepted: bool) -> None:
    if consumer == "invariant":
        entry = {"statement": "Used <= Capacity", "provenance": provenance, "receipt": {"file": "notes.md"}}
        out = _invariant_receipt({"invariants": [entry]}, "Used <= Capacity")
        assert (out is entry) is accepted
        assert out is entry if accepted else out is None
    else:
        entry = {"field": "State", "provenance": provenance}
        out = _learned_state_fields({"state_fields": [entry]})
        assert ("State" in out) is accepted
        if accepted:
            assert out["State"] is entry


@pytest.mark.parametrize("provenance", [None, "", False, 1, ["llm_prior"], {"source": "test"}])
def test_untiered_legacy_state_hints_remain_available(provenance: object) -> None:
    entry = {"field": "State", "provenance": provenance}
    assert _learned_state_fields({"state_fields": [entry]})["State"] is entry
