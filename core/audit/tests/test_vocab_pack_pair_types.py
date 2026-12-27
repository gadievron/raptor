"""Data-only lock-pair admission in vocabulary packs."""

import pytest

from core.audit.condition_smt import DomainVocabulary
from core.audit.vocab_packs import _MalformedPack, _build_vocabulary


@pytest.mark.parametrize("value", [None, True, False, 0, 1, [], {}])
@pytest.mark.parametrize("position", [0, 1])
def test_nontext_endpoint_is_malformed(value: object, position: int) -> None:
    pair: list[object] = ["lock", "unlock"]
    pair[position] = value
    with pytest.raises(_MalformedPack, match="lock_pairs"):
        _build_vocabulary({"lock_pairs": [pair]}, DomainVocabulary)


@pytest.mark.parametrize("pair", [["lock", "unlock"], ("lock", "unlock"), ["", "unlock"], ["True", "None"]])
def test_text_pair_and_derived_names_are_preserved(pair: list[str] | tuple[str, str]) -> None:
    vocab = _build_vocabulary({"lock_pairs": [pair]}, DomainVocabulary)
    assert vocab.lock_pairs == frozenset({tuple(pair)})
    assert vocab.lock_acquires == frozenset({pair[0]})
    assert vocab.lock_releases == frozenset({pair[1]})


def test_mixed_invalid_pair_does_not_return_partial_vocabulary() -> None:
    with pytest.raises(_MalformedPack, match="lock_pairs"):
        _build_vocabulary({"lock_pairs": [["lock", "unlock"], [None, "other"]]}, DomainVocabulary)


def test_existing_row_shape_filter_is_preserved() -> None:
    vocab = _build_vocabulary({"lock_pairs": [None, "ab", [], ["one"], ["a", "b", "c"], ["lock", "unlock"]]}, DomainVocabulary)
    assert vocab.lock_pairs == frozenset({("lock", "unlock")})
