"""Vocabulary identifier validation uses stored text, including string enums."""

from enum import Enum

import pytest

from core.audit.condition_smt import DomainVocabulary, _vocab_name


class FunctionName(str, Enum):
    ALLOCATE = "buffer_create"
    RELEASE = "buffer_destroy"
    SIGNATURE = "buffer_create(size_t n)"


class DisplayName(str):
    def __str__(self) -> str:
        return "display_name"


@pytest.mark.parametrize(("raw", "expected"), [
    (FunctionName.ALLOCATE, "buffer_create"),
    (FunctionName.SIGNATURE, "buffer_create"),
    (DisplayName("buffer_create"), "buffer_create"),
    (DisplayName("buffer_create(size_t n)"), "buffer_create"),
    ("buffer_create", "buffer_create"),
    (" buffer_create(size_t n) ", "buffer_create"),
    ("not a name", None),
    ("", None),
])
def test_stored_text_keeps_existing_identifier_rules(raw: str, expected: str | None) -> None:
    assert _vocab_name(raw) == expected


def test_invalid_stored_name_is_rejected_and_described(caplog: pytest.LogCaptureFixture) -> None:
    assert _vocab_name(DisplayName("not a name")) is None
    assert "'not a name'" in caplog.text
    assert "display_name" not in caplog.text


def test_existing_pair_caller_keeps_actual_function_names() -> None:
    pair = {"kind": "alloc", "acquire": FunctionName.ALLOCATE,
            "release": FunctionName.RELEASE, "provenance": "verbatim"}
    model = {"paired_operations": [pair]}
    vocabulary = DomainVocabulary.from_domain_model(model)
    assert vocabulary.allocators == frozenset({"buffer_create"})
    assert vocabulary.deallocators == frozenset({"buffer_destroy"})
    assert model["paired_operations"][0] is pair
    assert pair["acquire"] is FunctionName.ALLOCATE
