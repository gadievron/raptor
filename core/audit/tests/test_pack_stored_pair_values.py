"""Pack pair metadata retains admitted string contents rather than display text."""

from enum import Enum

import pytest

from core.audit.condition_smt import DomainVocabulary
from core.audit.vocab_packs import _MalformedPack, _build_vocabulary


class PackText(str, Enum):
    ACQUIRE = "mutex_take"
    RELEASE = "mutex_drop"
    CHECK = "is_ready"
    LABEL = "domain"


class DisplayText(str):
    def __str__(self) -> str:
        return "display_text"


@pytest.mark.parametrize("kind", ["enum", "display", "plain"])
def test_lock_pairs_keep_stored_function_names(kind: str) -> None:
    pair = ([PackText.ACQUIRE, PackText.RELEASE] if kind == "enum" else
            [DisplayText("mutex_take"), DisplayText("mutex_drop")] if kind == "display" else
            ["mutex_take", "mutex_drop"])
    raw = {"lock_pairs": [pair]}
    actual = _build_vocabulary(raw, DomainVocabulary)
    assert actual.lock_pairs == frozenset({("mutex_take", "mutex_drop")})
    assert actual.lock_acquires == frozenset({"mutex_take"})
    assert actual.lock_releases == frozenset({"mutex_drop"})
    assert raw["lock_pairs"][0] is pair


@pytest.mark.parametrize("kind", ["enum", "display", "plain"])
def test_named_labels_keep_stored_text(kind: str) -> None:
    name, label = ((PackText.CHECK, PackText.LABEL) if kind == "enum" else
                   (DisplayText("is_ready"), DisplayText("domain")) if kind == "display" else
                   ("is_ready", "domain"))
    actual = _build_vocabulary({"auth_predicates": {name: label}}, DomainVocabulary)
    assert actual.auth_predicates == frozenset({("is_ready", "domain")})


@pytest.mark.parametrize("raw", [
    {"lock_pairs": [["mutex_take", True]]},
    {"auth_predicates": {"is_ready": True}},
])
def test_original_nontext_rejection_remains(raw: dict) -> None:
    with pytest.raises(_MalformedPack):
        _build_vocabulary(raw, DomainVocabulary)


def test_original_empty_label_remains_admitted() -> None:
    actual = _build_vocabulary({"auth_predicates": {"is_ready": ""}}, DomainVocabulary)
    assert actual.auth_predicates == frozenset({("is_ready", "")})


def test_untouched_name_list_keeps_admitted_object() -> None:
    name = DisplayText("buffer_create")
    actual = _build_vocabulary({"allocators": [name]}, DomainVocabulary)
    assert actual.allocators == frozenset({"buffer_create"})
    assert next(iter(actual.allocators)) is name
