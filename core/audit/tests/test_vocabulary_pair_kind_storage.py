"""Paired-operation kinds use the stored contents of admitted text."""

from enum import Enum

import pytest

from core.audit.condition_smt import DomainVocabulary


class PairKind(str, Enum):
    ALLOC = "alloc"


class DisplayKind(str):
    def lower(self) -> str:
        return "display-only"


@pytest.mark.parametrize(("kind", "admitted"), [
    ("alloc", True),
    ("AlLoC", True),
    (PairKind.ALLOC, True),
    (DisplayKind("alloc"), True),
    ("display-only", False),
    (None, False),
    (1, False),
])
def test_pair_kind_uses_stored_text(kind: object, admitted: bool) -> None:
    result = DomainVocabulary.from_domain_model({"paired_operations": [{
        "kind": kind, "acquire": "reserve", "release": "release",
    }]})
    assert result.allocators == (frozenset({"reserve"}) if admitted else frozenset())
    assert result.deallocators == (frozenset({"release"}) if admitted else frozenset())
    assert result.lock_pairs == frozenset()
