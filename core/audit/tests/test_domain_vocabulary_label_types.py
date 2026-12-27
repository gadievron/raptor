"""Text labels remain distinct from optional JSON metadata values."""

import json

import pytest

from core.audit.condition_smt import DomainVocabulary


@pytest.mark.parametrize("payload", ["null", "true", "false", "1", "1.5", "[]", "{}"])
def test_nontext_predicate_label_is_not_invented(payload: str) -> None:
    record = {"auth_predicates": [{"name": "reviewed_predicate", "kind": json.loads(payload)}]}
    vocab = DomainVocabulary.from_domain_model(record)
    assert vocab.auth_predicates == frozenset()


@pytest.mark.parametrize("label", ["domain", "None", "True", "False"])
def test_literal_text_predicate_label_is_preserved(label: str) -> None:
    vocab = DomainVocabulary.from_domain_model(
        {"auth_predicates": [{"name": "reviewed_predicate", "kind": label}]},
    )
    assert vocab.auth_predicates == frozenset({("reviewed_predicate", label)})


def test_omitted_label_and_plain_name_keep_domain_default() -> None:
    vocab = DomainVocabulary.from_domain_model(
        {"auth_predicates": [{"name": "first_predicate"}, "second_predicate"]},
    )
    assert vocab.auth_predicates == frozenset(
        {("first_predicate", "domain"), ("second_predicate", "domain")},
    )


def test_prior_entry_remains_excluded() -> None:
    vocab = DomainVocabulary.from_domain_model(
        {"auth_predicates": [{"name": "reviewed_predicate", "kind": "domain", "provenance": "llm_prior"}]},
    )
    assert vocab.auth_predicates == frozenset()


@pytest.mark.parametrize("label", ["domain\n", "domain label", "", "domain!"])
def test_predicate_label_requires_entire_identifier(label: str) -> None:
    vocab = DomainVocabulary.from_domain_model(
        {"auth_predicates": [{"name": "reviewed_predicate", "kind": label}]},
    )
    assert vocab.auth_predicates == frozenset()
