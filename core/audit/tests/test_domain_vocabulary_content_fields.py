"""Validated field-only vocabulary is content, while filtered rows are not."""

import pytest

from core.audit.condition_smt import DomainVocabulary


def test_direct_field_only_vocabulary_has_content() -> None:
    vocab = DomainVocabulary(security_fields=frozenset({"reviewed_field"}))
    assert vocab.has_content


@pytest.mark.parametrize("key", ["security_fields", "security_attributes", "sensitive_fields"])
def test_loaded_field_only_vocabulary_keeps_its_presence(key: str) -> None:
    vocab = DomainVocabulary._from_domain_model_only({key: ["reviewed_field"]})
    assert vocab.security_fields == frozenset({"reviewed_field"})
    assert vocab.has_content


def test_empty_vocabulary_keeps_original_empty_flag() -> None:
    assert not DomainVocabulary().has_content


def test_other_populated_vocabulary_keeps_original_presence() -> None:
    assert DomainVocabulary(allocators=frozenset({"take_item"})).has_content


def test_prior_only_field_keeps_original_provenance_filter() -> None:
    vocab = DomainVocabulary._from_domain_model_only({"security_fields": [
        {"name": "reviewed_field", "provenance": "llm_prior"},
    ]})
    assert vocab.security_fields == frozenset()
    assert not vocab.has_content
