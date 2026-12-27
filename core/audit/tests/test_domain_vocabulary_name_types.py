"""Vocabulary identifiers originate in text, not scalar string coercion."""

import pytest

from core.audit.condition_smt import DomainVocabulary


TARGETS = ["pair_acquire", "pair_release", "security_fields", "security_attributes",
           "sensitive_fields", "nullable_returns", "auth_predicates"]


def _with_name(target: str, raw: object) -> dict[str, object]:
    good_pair = {"acquire": "take_lock", "release": "drop_lock", "kind": "mutex"}
    record: dict[str, object] = {
        "paired_operations": [good_pair], "security_fields": ["reviewed_field"],
        "nullable_returns": ["get_item"], "auth_predicates": ["authorize_item"],
    }
    if target in ("pair_acquire", "pair_release"):
        bad_pair: dict[str, object] = {"acquire": "take_item", "release": "drop_item", "kind": "alloc"}
        bad_pair["acquire" if target == "pair_acquire" else "release"] = raw
        record["paired_operations"] = [good_pair, bad_pair]
    else:
        good = "get_item" if target == "nullable_returns" else (
            "authorize_item" if target == "auth_predicates" else "reviewed_field")
        record[target] = [good, {"name": raw}]
    return record


def _assert_names(vocab: DomainVocabulary, target: str, expected: str | None) -> None:
    assert vocab.lock_pairs == frozenset({("take_lock", "drop_lock")})
    assert vocab.allocators == (frozenset({expected if target == "pair_acquire" else "take_item"})
                                if expected and target.startswith("pair_") else frozenset())
    assert vocab.deallocators == (frozenset({expected if target == "pair_release" else "drop_item"})
                                  if expected and target.startswith("pair_") else frozenset())
    fields = {"reviewed_field"}
    returns = {"get_item"}
    auth = {("authorize_item", "domain")}
    if expected:
        if target in ("security_fields", "security_attributes", "sensitive_fields"):
            fields.add(expected)
        elif target == "nullable_returns":
            returns.add(expected)
        elif target == "auth_predicates":
            auth.add((expected, "domain"))
    assert vocab.security_fields == frozenset(fields)
    assert vocab.nullable_returns == frozenset(returns)
    assert vocab.auth_predicates == frozenset(auth)


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("raw", [True, 42, None])
def test_nontext_names_are_not_invented_identifiers(target: str, raw: object) -> None:
    _assert_names(DomainVocabulary._from_domain_model_only(_with_name(target, raw)), target, None)


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("raw,expected", [("True", "True"), ("accepted_name(int value)", "accepted_name")])
def test_actual_text_names_keep_original_normalization(target: str, raw: str, expected: str) -> None:
    _assert_names(DomainVocabulary._from_domain_model_only(_with_name(target, raw)), target, expected)
