"""Malformed pair kind metadata does not discard valid vocabulary neighbors."""

import pytest

from core.audit.condition_smt import DomainVocabulary


@pytest.mark.parametrize("kind", [None, 0, False, [], {}])
def test_nontext_kind_is_unrecognized_without_losing_valid_pair(kind: object) -> None:
    record = {"paired_operations": [
        {"acquire": "take_lock", "release": "drop_lock", "kind": "mutex"},
        {"acquire": "take_item", "release": "drop_item", "kind": kind},
    ]}
    result = DomainVocabulary._from_domain_model_only(record)
    assert result.lock_pairs == frozenset({("take_lock", "drop_lock")})
    assert result.lock_acquires == frozenset({"take_lock"})
    assert result.allocators == frozenset()


@pytest.mark.parametrize("kind", ["", "unknown", "Future_Kind"])
def test_unknown_text_kind_keeps_original_empty_result(kind: str) -> None:
    result = DomainVocabulary._from_domain_model_only({"paired_operations": [
        {"acquire": "take_item", "release": "drop_item", "kind": kind},
    ]})
    assert not result.has_content


@pytest.mark.parametrize("kind,acquire_field,release_field", [
    ("alloc", "allocators", "deallocators"),
    ("ALLOC", "allocators", "deallocators"),
    ("mutex", "lock_acquires", "lock_releases"),
    ("refcount", "refcount_gets", "refcount_puts"),
    ("callback", "callback_registers", "callback_cancels"),
])
def test_recognized_string_kinds_keep_original_names(
    kind: str, acquire_field: str, release_field: str,
) -> None:
    result = DomainVocabulary._from_domain_model_only({"paired_operations": [
        {"acquire": "take_item", "release": "drop_item", "kind": kind},
    ]})
    assert getattr(result, acquire_field) == frozenset({"take_item"})
    assert getattr(result, release_field) == frozenset({"drop_item"})


def test_prior_only_entry_keeps_original_provenance_refusal() -> None:
    result = DomainVocabulary._from_domain_model_only({"paired_operations": [
        {"acquire": "take_item", "release": "drop_item", "kind": None,
         "provenance": "llm_prior"},
    ]})
    assert not result.has_content
