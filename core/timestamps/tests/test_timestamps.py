"""UTC timestamp minting is single-homed in ``core.timestamps``.

Pins the mint's byte shapes, the compat parser, the Z-vs-+00:00
lexicographic-ordering hazard that motivated consolidation, and — as a
drift census — that every previously hand-rolled named helper now
delegates to the shared mint.
"""

from __future__ import annotations

import inspect
import re
from datetime import datetime, timezone

import pytest

from core.timestamps import parse_utc_iso, utc_now_iso

_US_PLUS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}\+00:00$")
_S_PLUS = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00$")
_US_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$")
_S_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class TestMintShapes:
    def test_default_is_microseconds_plus_offset(self):
        assert _US_PLUS.match(utc_now_iso())

    def test_seconds_precision(self):
        assert _S_PLUS.match(utc_now_iso(precision="s"))

    def test_zulu_suffix(self):
        assert _US_Z.match(utc_now_iso(suffix="Z"))
        assert _S_Z.match(utc_now_iso(precision="s", suffix="Z"))

    def test_microseconds_are_fixed_width(self, monkeypatch):
        """Even a microsecond==0 instant keeps six fractional digits —
        a fraction-less stamp would sort above every fractional stamp
        of its second ("Z" and "+" both > ".")."""
        import core.timestamps as ts

        frozen = datetime(2026, 5, 8, 12, 0, 0, 0, tzinfo=timezone.utc)

        class _FrozenDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return frozen

        monkeypatch.setattr(ts, "datetime", _FrozenDateTime)
        assert ts.utc_now_iso() == "2026-05-08T12:00:00.000000+00:00"
        assert ts.utc_now_iso(suffix="Z") == "2026-05-08T12:00:00.000000Z"

    def test_invalid_arguments_are_refused(self):
        with pytest.raises(ValueError):
            utc_now_iso(precision="ms")
        with pytest.raises(ValueError):
            utc_now_iso(suffix="UTC")


class TestParseCompat:
    """Every stamp shape the repo has historically minted parses."""

    @pytest.mark.parametrize("stamp", [
        "2026-05-08T12:34:56.123456+00:00",
        "2026-05-08T12:34:56+00:00",
        "2026-05-08T12:34:56.123456Z",
        "2026-05-08T12:34:56Z",
        "2026-05-08T12:34:56",  # naive: assumed UTC
    ])
    def test_historical_shapes_parse_utc(self, stamp):
        parsed = parse_utc_iso(stamp)
        assert parsed.tzinfo is not None
        assert parsed.utcoffset().total_seconds() == 0
        assert (parsed.year, parsed.hour, parsed.second) == (2026, 12, 56)

    def test_garbage_raises(self):
        with pytest.raises(ValueError):
            parse_utc_iso("not-a-timestamp")

    def test_mint_round_trips(self):
        for kwargs in ({}, {"precision": "s"}, {"suffix": "Z"},
                       {"precision": "s", "suffix": "Z"}):
            stamp = utc_now_iso(**kwargs)
            assert parse_utc_iso(stamp).tzinfo is not None


class TestLexicographicHazard:
    """The drift this module exists to end: a Z-suffixed stamp sorts
    above ANY +00:00-suffixed stamp, even one minted later."""

    def test_raw_string_order_is_wrong_across_suffixes(self):
        # Same second: "Z" (0x5A) > "+" (0x2B) and > "." (0x2E), so the
        # earlier Z stamp string-sorts above both the later plain stamp
        # and the later microsecond stamp of its own second.
        earlier_z = "2026-05-08T12:00:00Z"
        later_plus = "2026-05-08T12:00:00+00:00"
        later_us = "2026-05-08T12:00:00.999999+00:00"
        assert earlier_z > later_plus
        assert earlier_z > later_us
        # The compat parser restores true order.
        assert parse_utc_iso(earlier_z) < parse_utc_iso(later_us)
        assert parse_utc_iso(earlier_z) == parse_utc_iso(later_plus)

    def test_same_instant_differs_as_strings_equal_parsed(self):
        z = "2026-05-08T12:00:00Z"
        plus = "2026-05-08T12:00:00+00:00"
        assert z != plus
        assert parse_utc_iso(z) == parse_utc_iso(plus)


class TestHelperDelegationCensus:
    """The nine previously hand-rolled named helpers must delegate to
    the shared mint — a helper that re-grows its own strftime/isoformat
    body re-opens the format drift."""

    def _helpers(self):
        from core.analysis import binary_build_ledger
        from core.coverage import journal, store
        from core.engagement import supervise
        from core.llm.scorecard import scorecard
        from core.sandbox import calibrate, observe_context_merge, seatbelt_audit
        from core.understand_graph import schema

        return [
            scorecard._now_iso,
            store._now_iso,
            journal.now_iso,
            binary_build_ledger._utc_now,
            seatbelt_audit._now_iso,
            calibrate._now_iso,
            observe_context_merge._now_iso,
            schema.utc_now_iso,
            supervise._now,
        ]

    def test_all_named_helpers_delegate(self):
        for helper in self._helpers():
            src = inspect.getsource(helper)
            assert "utc_now_iso" in src, helper
            assert "strftime" not in src, helper
            assert ".isoformat(" not in src, helper

    def test_contract_holders_keep_their_formats(self):
        from core.coverage import journal
        from core.engagement import supervise

        # Journal: microseconds + Z — raw-string latest-wins merging
        # over Z-suffixed historical entries.
        assert _US_Z.match(journal.now_iso())
        # Engagement ledger: seconds + Z — token charset has no "+".
        stamp = supervise._now()
        assert _S_Z.match(stamp)
        assert "+" not in stamp
