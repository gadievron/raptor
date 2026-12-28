"""A remark naming the statement's source is prose; any other suffix is a call."""

import pytest

from core.audit.protocol_state import _invariant_receipt


def _entry(statement: str) -> dict:
    return {"statement": statement, "provenance": "study_receipt",
            "receipt": {"file": "notes.md", "quote": statement}}


@pytest.mark.parametrize("statement", [
    "Used <= Capacity (contract)",
    "invariant: Used <= Capacity (from the specification).",
    "Used <= Capacity ( per spec ); Other <= Limit",
    "Used <= Capacity /* bytes */ (from docs)",
    "Used <= Capacity (from RFC 793)",
    "Used <= Capacity (per rfc793).",
    "Used <= Capacity (in RFC-9110); Other <= Limit",
    "Used <= Capacity (see the manual)",
    "Used <= Capacity (per manual)",
    "Used <= Capacity (in the manual)",
    "Used <= Capacity (from the man page)",
])
def test_source_remark_keeps_the_original_receipt(statement: str) -> None:
    entry = _entry(statement)
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is entry


@pytest.mark.parametrize("statement", [
    "Used <= Capacity(contract)",
    "Used <= Capacity (contract) + 1",
    "Used <= Capacity (contract)->size",
    "Used <= Capacity (contract).size",
    "Used <= Capacity (contract)[index]",
    "Used <= Capacity (contract, index)",
    "Used <= Capacity (contract_id)",
    "Used <= Capacity (from)",
    "Used <= Capacity (unsigned int)",
    "Used <= Capacity (RFC 793)",
    "Used <= Capacity (rfc793)",
    "Used <= Capacity (manual)",
    "Used <= Capacity (man page)",
    "Used <= Capacity (from RFC)",
    "Used <= Capacity (from RFC 793 + 1)",
    "Used <= Capacity (from RFC 793a)",
    "Used <= Capacity (from RFC 793) + 1",
    "Used <= Capacity (see manual)[index]",
    "Used <= Capacity (see manual_mode)",
    "Used <= Capacity (in manual)",
    "Used <= Capacity (in manual mode)",
    "Used <= Capacity (inmanual)",
    "Used <= Capacity (from man)",
    "Used <= Capacity (by the manual)",
    "Used <= Capacity (from header)",
    "Used <= Capacity(from RFC 793)",
])
def test_call_operand_is_not_a_source_remark(statement: str) -> None:
    assert _invariant_receipt(
        {"invariants": [_entry(statement)]}, "Used <= Capacity") is None


def test_remark_on_another_clause_does_not_admit_a_call() -> None:
    statement = "Used <= Capacity (index); Other <= Limit (contract)"
    entry = _entry(statement)
    assert _invariant_receipt({"invariants": [entry]}, "Used <= Capacity") is None
    assert _invariant_receipt({"invariants": [entry]}, "Other <= Limit") is entry


def test_statement_quoted_with_its_remark_still_matches() -> None:
    entry = _entry("Used <= Capacity (contract)")
    assert _invariant_receipt(
        {"invariants": [entry]}, "Used <= Capacity (contract)") is entry
