"""Single home for UTC ISO-8601 timestamp minting and compat parsing.

Before consolidation, nine named helpers (plus ~100 inline call sites)
each re-decided the stamp format, and the two axes drifted:

* precision — microseconds vs whole seconds. Microseconds are load-
  bearing where sequential appends must sort strictly monotonically
  (the coverage journal, understand-graph snapshots); whole seconds
  are a deliberate choice for operator-facing "seen at" fields.
* suffix — ``+00:00`` (what :meth:`datetime.isoformat` emits for UTC)
  vs ``Z``. The repo-prevailing suffix is ``+00:00``; ``Z`` survives
  only where an external charset contract demands it (the engagement
  ledger's token-validated policy slots have no ``+`` in their
  charset).

The suffix split is a live lexicographic hazard: ``"Z"`` (0x5A) sorts
above ``"+"`` (0x2B) and also above every digit, so a Z-suffixed stamp
compares greater than ANY +00:00-suffixed stamp of the same second —
mixed-suffix stamps must never be ordered as raw strings. Use
:func:`parse_utc_iso` and compare datetimes when stamps from more than
one store (or historical Z-suffixed stamps) can meet.
"""

from __future__ import annotations

from datetime import datetime, timezone

#: The two supported precisions. "us" (microseconds) is the default —
#: it is what bare ``isoformat()`` emits and what append-ordering
#: consumers rely on; "s" is the opt-in for operator-facing fields.
_VALID_PRECISIONS = ("us", "s")

#: The two supported suffixes. "+00:00" is the repo-prevailing default;
#: "Z" is opt-in for charset-constrained consumers only.
_VALID_SUFFIXES = ("+00:00", "Z")


def utc_now_iso(*, precision: str = "us", suffix: str = "+00:00") -> str:
    """Mint a UTC ISO-8601 timestamp.

    ``precision="us"`` keeps the six microsecond digits (strictly
    monotonic ordering for tight sequential appends); ``precision="s"``
    truncates to whole seconds. ``suffix`` picks the UTC designator —
    keep the ``+00:00`` default unless the consumer's charset forbids
    ``+`` (see the module docstring for the lexicographic hazard).
    """
    if precision not in _VALID_PRECISIONS:
        raise ValueError(f"precision must be one of {_VALID_PRECISIONS}")
    if suffix not in _VALID_SUFFIXES:
        raise ValueError(f"suffix must be one of {_VALID_SUFFIXES}")
    # timespec (never bare isoformat()): bare isoformat omits the
    # fractional part when microsecond == 0, and a fraction-less stamp
    # sorts ABOVE every fractional stamp of the same second ("Z"/"+"
    # both > "."), so fixed-width microseconds are part of the
    # ordering contract.
    stamp = datetime.now(timezone.utc).isoformat(
        timespec="microseconds" if precision == "us" else "seconds",
    )
    if suffix == "Z":
        stamp = stamp.replace("+00:00", "Z")
    return stamp


def parse_utc_iso(stamp: str) -> datetime:
    """Compat parser for every stamp shape this repo has minted.

    Accepts ``Z`` or ``+00:00`` suffixes, with or without microsecond
    digits; naive stamps (no designator) are assumed UTC. Returns an
    aware UTC datetime. Raises ``ValueError`` on unparseable input —
    callers reading stamps from on-disk state decide their own
    tolerance.

    Compare the datetimes this returns, never the raw strings: mixed
    Z / +00:00 stamps mis-order lexicographically.
    """
    parsed = datetime.fromisoformat(stamp)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


__all__ = ["parse_utc_iso", "utc_now_iso"]
