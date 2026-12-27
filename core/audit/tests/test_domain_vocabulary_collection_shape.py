"""Optional vocabulary collections keep their record boundaries."""

import pytest

from core.audit.condition_smt import DomainVocabulary


KEYS = ["paired_operations", "security_fields", "security_attributes",
        "sensitive_fields", "nullable_returns", "auth_predicates"]


def _base_model() -> dict[str, object]:
    return {
        "paired_operations": [{"acquire": "take_lock", "release": "drop_lock", "kind": "mutex"}],
        "security_fields": ["reviewed_field"],
        "nullable_returns": ["get_item"],
        "auth_predicates": ["authorize_item"],
    }


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("value", [None, 7, "reviewed_field", {"unused": "reviewed_field"}])
def test_malformed_collection_does_not_replace_valid_neighbors(key: str, value: object) -> None:
    record = _base_model()
    record[key] = value
    vocab = DomainVocabulary._from_domain_model_only(record)
    assert vocab.lock_pairs == (frozenset() if key == "paired_operations"
                               else frozenset({("take_lock", "drop_lock")}))
    assert vocab.security_fields == (frozenset() if key == "security_fields"
                                    else frozenset({"reviewed_field"}))
    assert vocab.nullable_returns == (frozenset() if key == "nullable_returns"
                                     else frozenset({"get_item"}))
    assert vocab.auth_predicates == (frozenset() if key == "auth_predicates"
                                    else frozenset({("authorize_item", "domain")}))


@pytest.mark.parametrize("key", KEYS)
@pytest.mark.parametrize("as_tuple", [False, True])
def test_valid_array_and_legacy_tuple_keep_original_entries(key: str, as_tuple: bool) -> None:
    record = _base_model()
    entries = ([{"acquire": "take_lock", "release": "drop_lock", "kind": "mutex"}]
               if key == "paired_operations" else
               ["get_item"] if key == "nullable_returns" else
               ["authorize_item"] if key == "auth_predicates" else ["reviewed_field"])
    record[key] = tuple(entries) if as_tuple else entries
    expected = DomainVocabulary._from_domain_model_only(_base_model())
    assert DomainVocabulary._from_domain_model_only(record) == expected
