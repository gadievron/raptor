"""Vocabulary pack labels retain their JSON text type."""

import pytest

from core.audit.condition_smt import DomainVocabulary
from core.audit.vocab_packs import _MalformedPack, _build_vocabulary


@pytest.mark.parametrize("label", [None, True, False, 0, 1, [], {}])
def test_nontext_predicate_label_is_malformed(label: object) -> None:
    with pytest.raises(_MalformedPack):
        _build_vocabulary({"auth_predicates": {"authorize_item": label}}, DomainVocabulary)


@pytest.mark.parametrize("label", ["domain", "permission", "True", "False", "None", "", "permission check"])
def test_existing_text_labels_are_preserved(label: str) -> None:
    vocab = _build_vocabulary(
        {"auth_predicates": {"authorize_item": label}}, DomainVocabulary,
    )
    assert vocab.auth_predicates == frozenset({("authorize_item", label)})


def test_mixed_invalid_label_does_not_return_partial_vocabulary() -> None:
    with pytest.raises(_MalformedPack):
        _build_vocabulary({
            "auth_predicates": {"authorize_item": "domain", "unknown_item": None},
            "security_fields": ["reviewed_field"],
        }, DomainVocabulary)


@pytest.mark.parametrize("entries", [[], "authorize_item"])
def test_existing_malformed_container_remains_malformed(entries: object) -> None:
    with pytest.raises(_MalformedPack):
        _build_vocabulary({"auth_predicates": entries}, DomainVocabulary)


def test_existing_ignored_key_filter_is_preserved() -> None:
    vocab = _build_vocabulary({
        "auth_predicates": {"authorize_item": "domain", 0: None, "": None},
    }, DomainVocabulary)
    assert vocab.auth_predicates == frozenset({("authorize_item", "domain")})


class PredicateName(str):
    def __bool__(self) -> bool:
        return not str.__len__(self)


@pytest.mark.parametrize("case", ["nonempty", "empty", "invalid-label"])
def test_stored_key_controls_predicate_label_validation(case: str) -> None:
    name = PredicateName("" if case == "empty" else "is_ready")
    predicates = {"authorize_item": "domain", name: "state" if case == "nonempty" else None}
    if case == "invalid-label":
        with pytest.raises(_MalformedPack, match="auth_predicates labels must be strings"):
            _build_vocabulary({"auth_predicates": predicates}, DomainVocabulary)
        return
    vocab = _build_vocabulary({"auth_predicates": predicates}, DomainVocabulary)
    expected = {("authorize_item", "domain")}
    if case == "nonempty":
        expected.add(("is_ready", "state"))
    assert vocab.auth_predicates == frozenset(expected)
