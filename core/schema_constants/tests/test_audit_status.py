"""AuditStatus vocabulary — JSON round-trip and pinned derived sets.

The audit status vocabulary used to be stringly-typed and re-declared
as ad-hoc literal sets across ``core/audit`` with drifting membership.
``AuditStatus`` is now the single source of truth; these tests pin the
member values (so JSON round-trips stay byte-identical with the plain
strings journals and schemas already carry) and the derived shared
sets' exact memberships (so an accidental membership change is loud —
same doctrine as the MEMORY_CORRUPTION_TYPES import-time drift assert).
"""

from __future__ import annotations

import json

from core.schema_constants import (
    AUDIT_STATUSES,
    AuditStatus,
    POSITIVE_STATUSES,
    READY_STATUSES,
)


def test_members_round_trip_as_plain_strings_in_json() -> None:
    for member in AuditStatus:
        assert json.dumps(member.value) == f'"{member.value}"'
        # str-subclass: dumping the member itself yields the same bytes
        # as dumping the raw string — no Enum wrapper leaks into JSON.
        assert json.dumps(member) == json.dumps(member.value)
        assert json.loads(json.dumps(member)) == member.value


def test_members_compare_equal_to_their_strings() -> None:
    assert AuditStatus.CLEAN == "clean"
    assert AuditStatus("suspicious") is AuditStatus.SUSPICIOUS


def test_vocabulary_pinned_exactly() -> None:
    assert AUDIT_STATUSES == frozenset(
        ("clean", "suspicious", "finding", "dormant", "dark", "error")
    )


def test_shared_sets_pinned_exactly() -> None:
    assert POSITIVE_STATUSES == frozenset(("finding", "suspicious"))
    assert READY_STATUSES == frozenset(("clean", "finding", "suspicious"))


def test_shared_sets_nest_inside_vocabulary() -> None:
    assert POSITIVE_STATUSES < READY_STATUSES < AUDIT_STATUSES
