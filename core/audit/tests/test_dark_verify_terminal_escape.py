"""Tests that terminal escape sequences in witness output are sanitised.

OSC 52 (clipboard exfiltration), C1 8-bit controls, DCS/APC/PM, and
overlong UTF-8 encodings must never reach DarkVerifyResult fields that
may be displayed on an operator's terminal or logged.
"""

from __future__ import annotations

import json

import pytest

from core.audit.dark_verify._execute import _classify_json_output as classify
from core.audit.dark_verify._types import DarkWitnessSpec


def _spec(**kw) -> DarkWitnessSpec:
    defaults = {
        "finding_key": "test-key",
        "file": "src/app.py",
        "function": "vuln",
    }
    defaults.update(kw)
    return DarkWitnessSpec(**defaults)


# -- OSC 52 clipboard exfiltration ------------------------------------------

class TestOSC52:
    """The classic attack: a hostile target prints ESC]52;c;<base64>BEL to
    write to the operator's clipboard."""

    OSC52 = "\x1b]52;c;c2VjcmV0\x07"

    def test_unparseable_output_escapes_osc52(self):
        stdout = f"garbage {self.OSC52} more garbage"
        r = classify(_spec(), stdout, "python")
        assert r.verdict == "inconclusive"
        assert "\x1b" not in r.match_detail
        assert "\x07" not in r.match_detail
        assert "\\x1b" in r.match_detail

    def test_returned_value_escapes_osc52(self):
        payload = json.dumps({
            "status": "returned",
            "value": f"result {self.OSC52} here",
        })
        r = classify(_spec(expected_return="result"), payload, "python")
        assert "\x1b" not in r.actual_return
        assert "\x07" not in r.actual_return

    def test_exception_message_escapes_osc52(self):
        payload = json.dumps({
            "status": "exception",
            "type": "ValueError",
            "message": f"bad {self.OSC52} input",
        })
        r = classify(_spec(expected_exception="ValueError"), payload, "python")
        assert "\x1b" not in r.actual_exception
        assert "\x07" not in r.actual_exception


# -- C1 8-bit controls ------------------------------------------------------

class TestC1Controls:
    """Single-byte C1 controls: \\x9b (CSI), \\x9d (OSC), \\x90 (DCS),
    \\x9e (PM), \\x9f (APC). Many terminals accept these without ESC."""

    @pytest.mark.parametrize("c1,name", [
        ("\x9b", "CSI"),
        ("\x9d", "OSC"),
        ("\x90", "DCS"),
        ("\x9e", "PM"),
        ("\x9f", "APC"),
    ])
    def test_c1_controls_in_returned_value(self, c1, name):
        payload = json.dumps({
            "status": "returned",
            "value": f"before{c1}31mred",
        })
        r = classify(_spec(expected_return="safe"), payload, "python")
        assert c1 not in r.actual_return, f"{name} byte passed through"

    @pytest.mark.parametrize("c1,name", [
        ("\x9b", "CSI"),
        ("\x9d", "OSC"),
    ])
    def test_c1_controls_in_exception_message(self, c1, name):
        payload = json.dumps({
            "status": "exception",
            "type": "Error",
            "message": f"msg{c1}evil",
        })
        r = classify(_spec(expected_exception="Error"), payload, "python")
        assert c1 not in r.actual_exception, f"{name} in actual_exception"

    def test_full_c1_range_in_unparseable_output(self):
        c1_all = "".join(chr(b) for b in range(0x80, 0xA0))
        r = classify(_spec(), c1_all, "python")
        for b in range(0x80, 0xA0):
            assert chr(b) not in r.match_detail, (
                f"U+{b:04X} passed through to match_detail"
            )


# -- Split delivery ----------------------------------------------------------

class TestSplitDelivery:
    """Filtering is per-character (escape_nonprintable on the ESC byte),
    not pattern-based, so split delivery is irrelevant — but verify that
    an isolated ESC byte is still neutralised even without its payload."""

    def test_bare_esc_byte_escaped(self):
        payload = json.dumps({
            "status": "returned",
            "value": "half\x1b",
        })
        r = classify(_spec(expected_return="safe"), payload, "python")
        assert "\x1b" not in r.actual_return
        assert "\\x1b" in r.actual_return

    def test_continuation_without_esc_safe(self):
        """The ]52;c;data\x07 continuation alone contains no non-printable
        except BEL, which is also escaped."""
        payload = json.dumps({
            "status": "returned",
            "value": "]52;c;data\x07",
        })
        r = classify(_spec(expected_return="safe"), payload, "python")
        assert "\x07" not in r.actual_return


# -- UTF-8 overlong encoding -------------------------------------------------

class TestOverlongUTF8:
    """Overlong UTF-8 encoding of ESC (\\xc0\\x9b) must not reconstruct
    an ESC character after decoding. Python's UTF-8 codec rejects
    overlongs, producing U+FFFD under errors='replace'."""

    def test_overlong_esc_does_not_reconstruct(self):
        raw = b'{"status":"returned","value":"safe\\xc0\\x9b]52;c;pwned"}'
        decoded = raw.decode("utf-8", errors="replace")
        payload = decoded
        r = classify(_spec(expected_return="safe"), payload, "python")
        assert "\x1b" not in r.actual_return


# -- Known-safe passthrough --------------------------------------------------

class TestSafePassthrough:
    """Normal printable output must not be mangled."""

    def test_clean_return_value_unchanged(self):
        payload = json.dumps({
            "status": "returned",
            "value": "42",
        })
        r = classify(_spec(expected_return="safe"), payload, "python")
        assert r.actual_return == "42"
        assert "\x1b" not in r.actual_return

    def test_clean_exception_unchanged(self):
        payload = json.dumps({
            "status": "exception",
            "type": "ValueError",
            "message": "bad input",
        })
        r = classify(
            _spec(expected_exception="ValueError"), payload, "python",
        )
        assert r.verdict == "confirmed"
        assert r.actual_exception == "ValueError: bad input"
