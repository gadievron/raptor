"""Declared peer identities cannot manufacture a relation quorum."""

import pytest

from core.audit.differential._metamorphic import (
    MetamorphicVerdict, VERDICT_RELATION_VIOLATED, validate_relation_on_family,
)
from core.audit.differential._types import MemberObservation, OBS_ACCEPT, VERDICT_INCONCLUSIVE


def _observation(member, file="family.py"):
    return MemberObservation(member=member, file=file, kind=OBS_ACCEPT, value="1")


@pytest.mark.parametrize("mode", ["duplicate", "different_member", "different_file", "empty"])
def test_relation_family_rejects_invalid_declared_identity(mode):
    pairs = [(_observation("one"), _observation("one")),
             (_observation("two"), _observation("two"))]
    if mode == "duplicate":
        pairs[1] = pairs[0]
    elif mode == "different_member":
        pairs[1] = (_observation("two"), _observation("other"))
    elif mode == "different_file":
        pairs[1] = (_observation("two"), _observation("two", "other.py"))
    else:
        pairs[1] = (_observation(""), _observation(""))
    original = MetamorphicVerdict(VERDICT_RELATION_VIOLATED, "difference", "equivalent", True)
    result = validate_relation_on_family(original, pairs, quorum=2)
    assert result.verdict == VERDICT_INCONCLUSIVE
    assert not result.family_validated
    assert result.controls_passed
    assert len(result.observations) == 4


def test_relation_family_accepts_same_name_in_distinct_files():
    pairs = [(_observation("peer", file), _observation("peer", file))
             for file in ("one.py", "two.py")]
    original = MetamorphicVerdict(VERDICT_RELATION_VIOLATED, "difference", "equivalent", True)
    result = validate_relation_on_family(original, pairs, quorum=2)
    assert result.verdict == VERDICT_RELATION_VIOLATED
    assert result.family_validated
