"""Documented learned transfer names survive vocabulary construction."""

import pytest

from core.audit.condition_smt import DomainVocabulary


@pytest.mark.parametrize("entries", [
    ["transfer_item"],
    [{"name": "transfer_item"}],
    [{"name": "transfer_item", "provenance": "verbatim"}],
    [{"name": "transfer_item", "provenance": "mechanical"}],
    ("transfer_item",),
    ["transfer_item(void)"],
])
def test_learned_transfer_entries_use_existing_name_admission(entries: object) -> None:
    vocab = DomainVocabulary.from_domain_model({"boundary_transfers": entries})
    assert vocab.boundary_transfers == frozenset({"transfer_item"})


def test_transfer_only_vocabulary_retains_content() -> None:
    vocab = DomainVocabulary.from_domain_model({"boundary_transfers": ["move_item"]})
    assert vocab.has_content


def test_transfer_names_preserve_existing_type_and_provenance_filters() -> None:
    vocab = DomainVocabulary.from_domain_model({"boundary_transfers": [
        "transfer_item", "transfer_item",
        {"name": "read_item", "provenance": "llm_prior"},
        {"name": True}, True, 17, "two words",
        {"name": "move_item", "provenance": "mechanical"},
    ]})
    assert vocab.boundary_transfers == frozenset({"transfer_item", "move_item"})


@pytest.mark.parametrize("entries", [None, "transfer_item", True, 7, {"name": "transfer_item"}])
def test_malformed_transfer_collection_is_not_iterated(entries: object) -> None:
    vocab = DomainVocabulary.from_domain_model({"boundary_transfers": entries})
    assert vocab.boundary_transfers == frozenset()


def test_existing_fields_are_preserved_with_transfer_names() -> None:
    vocab = DomainVocabulary.from_domain_model({
        "security_fields": ["reviewed_field"],
        "boundary_transfers": ["transfer_item"],
    })
    assert vocab.security_fields == frozenset({"reviewed_field"})
    assert vocab.boundary_transfers == frozenset({"transfer_item"})
