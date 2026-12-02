"""The wire profile: attribution is configured, evidence is minted.

Pinned here:

* **UA resolution** — per-run value → project setting → tuning.json →
  built-in default; ``default``/``auto`` select modes, anything else is
  a manual UA; validation failures raise loudly (a typo'd operator
  value must surface, never silently fall back).
* **Validation gates** — manual UA printable-ASCII/bounded; tag
  charset excludes comment delimiters (it is spliced inside the UA
  comment in default mode).
* **Tag rendering** — append, never replace, in all three modes.
* **auto derivation** — Playwright banner parse (tail-anchored regex,
  clamped), pinned-data-file fallback, built-in last resort.
* **headers()** — default/manual send ONLY the UA (byte-compatible
  with the historic client); auto is Chrome-shaped per context;
  Accept-Encoding is NEVER set in any mode.
* **mint()** — run token + mandatory fresh per-use entropy; shapes
  carry no semantic words; username/password keep the retired
  constants' complexity class.
* **Persistence** — wire-profile.json round-trip; malformed loads are
  None (sub-stages replay, never re-mint).
"""

import json
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.run import wire_profile as wp
from core.run.wire_profile import (
    DEFAULT_USER_AGENT,
    MINT_KINDS,
    UA_MODES,
    WIRE_PROFILE_FILENAME,
    WireProfile,
    WireProfileError,
    default_wire_profile,
    load_wire_profile,
    resolve_wire_profile,
    validate_manual_ua,
    validate_tag,
    write_wire_profile,
)


def _isolated(**overrides):
    """Patch the setting sources so resolution is hermetic."""
    sources = {"project": None, "tuning": None}
    sources.update(overrides)
    return patch.multiple(
        wp,
        _project_setting=lambda key, run_dir: sources["project"].get(key)
        if isinstance(sources["project"], dict) else None,
        _tuning_setting=lambda key: sources["tuning"].get(key)
        if isinstance(sources["tuning"], dict) else None,
    )


class TestValidation(unittest.TestCase):
    def test_manual_ua_accepts_printable_ascii(self):
        self.assertEqual(validate_manual_ua("  curl/8.0  "), "curl/8.0")

    def test_manual_ua_rejects_empty_controls_nonascii_overlong(self):
        for bad in ("", "   ", "a\nb", "a\rb", "a\x1bb", "a\x00b",
                    "uaé", "x" * 257):
            with self.assertRaises(WireProfileError, msg=repr(bad)):
                validate_manual_ua(bad)

    def test_tag_accepts_the_documented_example(self):
        self.assertEqual(validate_tag(" PT 12345 "), "PT 12345")
        self.assertEqual(validate_tag("eng/44.2_x-1"), "eng/44.2_x-1")

    def test_tag_rejects_delimiters_and_bounds(self):
        # No parens/semicolons: the tag is spliced inside an existing
        # UA comment in default mode.
        for bad in ("", "a(b)", "a;b", "a,b", "x" * 65, "tél",
                    "a\nb"):
            with self.assertRaises(WireProfileError, msg=repr(bad)):
                validate_tag(bad)

    def test_fuzz_keyword_rejected_everywhere(self):
        # ffuf substitutes the FUZZ keyword anywhere it appears —
        # including -H header values — so a UA or tag carrying it
        # would be silently rewritten on every fuzzer request.
        with self.assertRaises(WireProfileError):
            validate_manual_ua("pentest-FUZZ/1.0")
        with self.assertRaises(WireProfileError):
            validate_tag("PT FUZZ 1")
        # Lowercase is not the keyword; ffuf leaves it alone.
        self.assertEqual(validate_manual_ua("fuzzcheck/1.0"),
                         "fuzzcheck/1.0")


class TestTagRendering(unittest.TestCase):
    def test_default_mode_splices_into_the_comment(self):
        with _isolated():
            p = resolve_wire_profile("default", "PT 12345")
        self.assertEqual(
            p.user_agent,
            "RAPTOR Security Scanner (Authorized Testing; PT 12345)")

    def test_manual_mode_appends_a_comment(self):
        with _isolated():
            p = resolve_wire_profile("curl/8.0", "PT 12345")
        self.assertEqual(p.user_agent, "curl/8.0 (PT 12345)")

    def test_auto_mode_appends_verbatim(self):
        with _isolated(), \
                patch.object(wp, "_auto_user_agent",
                             return_value="Mozilla/5.0 X"):
            p = resolve_wire_profile("auto", "PT 12345")
        self.assertEqual(p.user_agent, "Mozilla/5.0 X PT 12345")

    def test_no_tag_leaves_the_base_untouched(self):
        with _isolated():
            p = resolve_wire_profile("default")
        self.assertEqual(p.user_agent, DEFAULT_USER_AGENT)
        self.assertEqual(p.tag, "")

    def test_tag_is_recorded_in_every_mode(self):
        with _isolated():
            for ua in ("default", "curl/8.0"):
                p = resolve_wire_profile(ua, "PT 1")
                self.assertEqual(p.tag, "PT 1")


class TestResolutionPrecedence(unittest.TestCase):
    def test_builtin_default(self):
        with _isolated():
            p = resolve_wire_profile()
        self.assertEqual(p.ua_mode, "default")
        self.assertEqual(p.user_agent, DEFAULT_USER_AGENT)

    def test_tuning_beats_builtin(self):
        with _isolated(tuning={"user_agent": "tuned/1.0",
                               "ua_tag": "T 1"}):
            p = resolve_wire_profile()
        self.assertEqual(p.ua_mode, "manual")
        self.assertEqual(p.user_agent, "tuned/1.0 (T 1)")

    def test_project_beats_tuning(self):
        with _isolated(project={"user-agent": "proj/1.0",
                                "ua-tag": "P 1"},
                       tuning={"user_agent": "tuned/1.0",
                               "ua_tag": "T 1"}):
            p = resolve_wire_profile()
        self.assertEqual(p.user_agent, "proj/1.0 (P 1)")

    def test_flag_beats_project(self):
        with _isolated(project={"user-agent": "proj/1.0",
                                "ua-tag": "P 1"}):
            p = resolve_wire_profile("flag/1.0", "F 1")
        self.assertEqual(p.user_agent, "flag/1.0 (F 1)")

    def test_ua_and_tag_resolve_independently(self):
        # A per-run UA flag does not shadow a project-level tag.
        with _isolated(project={"ua-tag": "P 1"}):
            p = resolve_wire_profile("flag/1.0")
        self.assertEqual(p.user_agent, "flag/1.0 (P 1)")

    def test_mode_words_from_lower_layers_select_modes(self):
        with _isolated(project={"user-agent": "default"}):
            p = resolve_wire_profile()
        self.assertEqual(p.ua_mode, "default")
        with _isolated(tuning={"user_agent": "auto"}), \
                patch.object(wp, "_auto_user_agent",
                             return_value="Mozilla/5.0 X"):
            p = resolve_wire_profile()
        self.assertEqual(p.ua_mode, "auto")

    def test_invalid_operator_values_raise_loudly(self):
        # The resolution-time gate is authoritative: hand-edited JSON
        # or a typo'd flag surfaces, never silently falls back.
        with _isolated():
            with self.assertRaises(WireProfileError):
                resolve_wire_profile("bad\nua")
            with self.assertRaises(WireProfileError):
                resolve_wire_profile("default", "bad(tag)")

    def test_setting_source_failure_is_the_default(self):
        # Best-effort sources: a crashed reader resolves to no setting.
        with patch.multiple(
                wp,
                _project_setting=lambda key, run_dir: None,
                _tuning_setting=lambda key: None):
            p = resolve_wire_profile()
        self.assertEqual(p.user_agent, DEFAULT_USER_AGENT)


class TestAutoDerivation(unittest.TestCase):
    def test_measured_banner_parses(self):
        # The measured Playwright banner (not "Chromium ...").
        m = wp._VERSION_BANNER_RE.match(
            "Google Chrome for Testing 148.0.7778.96")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "148")

    def test_chromium_banner_parses_too(self):
        m = wp._VERSION_BANNER_RE.match("Chromium 139.0.7258.5")
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), "139")

    def test_hostile_banners_fall_through(self):
        for banner in ("", "no digits here", "Chrome 1.2",
                       "x" * 60 + " 148.0.0.1",
                       "Chrome 148.0.0.1\nextra line",
                       "Chrome 148.0.0.1; rm -rf /"):
            self.assertIsNone(
                wp._VERSION_BANNER_RE.match(banner), repr(banner))

    def test_playwright_major_wins(self):
        with patch.object(wp, "_playwright_chromium_major",
                          return_value=200):
            ua = wp._auto_user_agent()
        self.assertIn("Chrome/200.0.0.0", ua)

    def test_pin_fallback_when_playwright_absent(self):
        with patch.object(wp, "_playwright_chromium_major",
                          return_value=None), \
                patch.object(wp, "_read_pinned_major",
                             return_value=155):
            ua = wp._auto_user_agent()
        self.assertIn("Chrome/155.0.0.0", ua)

    def test_pin_file_read_and_clamped(self):
        with TemporaryDirectory() as d:
            pin = Path(d) / "chrome_major.json"
            pin.write_text(json.dumps({"major": 151,
                                       "refreshed": "2026-01-01"}))
            with patch.object(wp, "_PIN_PATH", pin):
                self.assertEqual(wp._read_pinned_major(), 151)
            pin.write_text(json.dumps({"major": 7}))
            with patch.object(wp, "_PIN_PATH", pin):
                self.assertEqual(wp._read_pinned_major(),
                                 wp._FALLBACK_MAJOR)
            pin.write_text("not json")
            with patch.object(wp, "_PIN_PATH", pin):
                self.assertEqual(wp._read_pinned_major(),
                                 wp._FALLBACK_MAJOR)

    def test_shipped_pin_file_is_valid(self):
        data = json.loads(wp._PIN_PATH.read_text(encoding="utf-8"))
        self.assertTrue(
            wp._MAJOR_MIN <= int(data["major"]) <= wp._MAJOR_MAX)
        self.assertIn("refreshed", data)

    def test_auto_ua_is_the_frozen_reduction_template(self):
        with patch.object(wp, "_playwright_chromium_major",
                          return_value=148):
            ua = wp._auto_user_agent()
        self.assertEqual(
            ua,
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/148.0.0.0 Safari/537.36")


class TestHeaders(unittest.TestCase):
    def _auto(self, major=148):
        return WireProfile(
            ua_mode="auto",
            user_agent=wp._CHROME_UA_TEMPLATE.format(major=major),
            tag="", run_token="abcdef0123")

    def test_default_mode_sends_only_the_ua(self):
        p = default_wire_profile()
        for context in ("document", "api"):
            self.assertEqual(p.headers(context),
                             [("User-Agent", p.user_agent)])

    def test_manual_mode_sends_only_the_ua(self):
        p = WireProfile(ua_mode="manual", user_agent="curl/8.0",
                        tag="", run_token="abcdef0123")
        self.assertEqual(p.headers(), [("User-Agent", "curl/8.0")])

    def test_auto_document_is_chrome_shaped(self):
        headers = dict(self._auto().headers("document"))
        self.assertEqual(
            headers["sec-ch-ua"],
            '"Chromium";v="148", "Google Chrome";v="148", '
            '"Not/A)Brand";v="99"')
        self.assertEqual(headers["sec-ch-ua-mobile"], "?0")
        self.assertEqual(headers["sec-ch-ua-platform"], '"Linux"')
        self.assertIn("text/html", headers["Accept"])
        self.assertEqual(headers["Sec-Fetch-Mode"], "navigate")
        self.assertEqual(headers["Upgrade-Insecure-Requests"], "1")

    def test_auto_api_is_fetch_shaped(self):
        headers = dict(self._auto().headers("api"))
        self.assertEqual(headers["Accept"], "*/*")
        self.assertNotIn("Sec-Fetch-Mode", headers)

    def test_accept_encoding_never_set(self):
        # Each stack keeps its own honest Accept-Encoding — overriding
        # it would claim decompression capability the stack may lack.
        profiles = [default_wire_profile(), self._auto(),
                    WireProfile(ua_mode="manual", user_agent="x/1",
                                tag="", run_token="abcdef0123")]
        for p in profiles:
            for context in ("document", "api"):
                names = {n.lower() for n, _ in p.headers(context)}
                self.assertNotIn("accept-encoding", names)

    def test_unknown_context_raises(self):
        with self.assertRaises(ValueError):
            default_wire_profile().headers("navigation")

    def test_sec_ch_ua_major_tracks_the_ua(self):
        headers = dict(self._auto(major=203).headers("api"))
        self.assertIn('v="203"', headers["sec-ch-ua"])

    def test_unparseable_ua_falls_back_to_the_pinned_major(self):
        # A replayed (hand-edited) auto profile may carry a UA without
        # a Chrome/ token — headers() must still produce consistent
        # Client Hints rather than raise.
        p = WireProfile(ua_mode="auto", user_agent="odd/1.0",
                        tag="", run_token="abcdef0123")
        with patch.object(wp, "_read_pinned_major", return_value=141):
            headers = dict(p.headers("api"))
        self.assertEqual(headers["sec-ch-ua"], wp._sec_ch_ua(141))
        self.assertIn('v="141"', headers["sec-ch-ua"])


class TestSecChUaGrease(unittest.TestCase):
    """The GREASE algorithm pinned against captured real-browser bytes.

    Chromium derives the grease brand/version AND the three-entry order
    deterministically from the major; both fixtures below are real
    captures, so a regression here means the emitted Client Hint
    contradicts what the claimed Chrome major actually sends.
    """

    def test_major_148_matches_the_captured_local_ground_truth(self):
        # Captured from the local Playwright Chromium 148 (branded
        # entry substituted: that build brands itself HeadlessChrome).
        self.assertEqual(
            wp._sec_ch_ua(148, branded="HeadlessChrome"),
            '"Chromium";v="148", "HeadlessChrome";v="148", '
            '"Not/A)Brand";v="99"')

    def test_major_140_matches_the_public_chrome_capture(self):
        self.assertEqual(
            wp._sec_ch_ua(140),
            '"Chromium";v="140", "Not=A?Brand";v="24", '
            '"Google Chrome";v="140"')

    def test_every_major_yields_three_well_formed_entries(self):
        shape = re.compile(r'\A"[A-Za-z0-9 ()\\/:;=?._-]+";v="\d+"\Z')
        for major in range(100, 160):
            value = wp._sec_ch_ua(major)
            entries = value.split(", ")
            self.assertEqual(len(entries), 3, value)
            for entry in entries:
                self.assertRegex(entry, shape)
            self.assertIn(f'"Chromium";v="{major}"', entries)
            self.assertIn(f'"Google Chrome";v="{major}"', entries)


class TestMint(unittest.TestCase):
    def setUp(self):
        self.p = default_wire_profile()

    def test_every_kind_carries_token_and_fresh_entropy(self):
        for kind in MINT_KINDS:
            v1, v2 = self.p.mint(kind), self.p.mint(kind)
            self.assertIn(self.p.run_token, v1, kind)
            self.assertNotEqual(v1, v2, kind)  # per-use entropy

    def test_shapes(self):
        token = self.p.run_token
        cases = {
            "bare": rf"\A{token}[a-z0-9]{{10}}\Z",
            "dns_label": rf"\A{token}-[a-z0-9]{{10}}\Z",
            "param_name": rf"\A{token}[a-z0-9]{{10}}\Z",
            "path_segment": rf"\A{token}-[a-z0-9]{{10}}\Z",
            "js_ident": rf"\A__{token}_[a-z0-9]{{10}}\Z",
            "username": rf"\A{token}_[a-z0-9]{{10}}\Z",
            "password": rf"\A{token}_[a-z0-9]{{10}}A1!\Z",
        }
        self.assertEqual(set(cases), set(MINT_KINDS))
        for kind, pattern in cases.items():
            self.assertRegex(self.p.mint(kind), pattern)

    def test_password_keeps_the_complexity_class(self):
        # Upper/lower/digit/symbol: target-side password-format
        # validators must behave as they did with the retired
        # constants.
        value = self.p.mint("password")
        self.assertTrue(any(c.isupper() for c in value))
        self.assertTrue(any(c.islower() for c in value))
        self.assertTrue(any(c.isdigit() for c in value))
        self.assertTrue(any(not c.isalnum() for c in value))

    def test_no_semantic_words(self):
        # "canary"/"probe"/"raptor" in a minted value is a signature.
        for kind in MINT_KINDS:
            value = self.p.mint(kind).lower()
            for word in ("canary", "probe", "raptor", "baseline",
                         "test"):
                self.assertNotIn(word, value)

    def test_dns_label_is_rfc_shaped(self):
        label = self.p.mint("dns_label")
        self.assertRegex(label, r"\A[a-z][a-z0-9-]{0,62}\Z")
        self.assertFalse(label.endswith("-"))

    def test_js_ident_is_a_valid_identifier(self):
        self.assertTrue(self.p.mint("js_ident").isidentifier())

    def test_unknown_kind_raises(self):
        with self.assertRaises(ValueError):
            self.p.mint("header_name")

    def test_run_token_shape(self):
        self.assertRegex(self.p.run_token, r"\A[a-z][a-z0-9]{9}\Z")

    def test_distinct_profiles_distinct_tokens(self):
        tokens = {default_wire_profile().run_token for _ in range(8)}
        self.assertGreater(len(tokens), 1)


class TestPersistence(unittest.TestCase):
    def test_round_trip(self):
        with TemporaryDirectory() as d, _isolated():
            p = resolve_wire_profile("curl/8.0", "PT 1")
            path = write_wire_profile(p, Path(d))
            self.assertEqual(path.name, WIRE_PROFILE_FILENAME)
            data = json.loads(path.read_text())
            self.assertIn("minted_at", data)
            self.assertEqual(load_wire_profile(Path(d)), p)

    def test_absent_and_malformed_are_none(self):
        with TemporaryDirectory() as d:
            self.assertIsNone(load_wire_profile(Path(d)))
            target = Path(d) / WIRE_PROFILE_FILENAME
            target.write_text("not json")
            self.assertIsNone(load_wire_profile(Path(d)))
            target.write_text(json.dumps({"ua_mode": "bogus",
                                          "user_agent": "x",
                                          "run_token": "t"}))
            self.assertIsNone(load_wire_profile(Path(d)))
            target.write_text(json.dumps({"ua_mode": "default"}))
            self.assertIsNone(load_wire_profile(Path(d)))


class TestDefaults(unittest.TestCase):
    def test_default_profile_is_byte_compatible(self):
        # Library/test construction paths keep the historic client UA.
        p = default_wire_profile()
        self.assertEqual(p.user_agent,
                         "RAPTOR Security Scanner (Authorized Testing)")
        self.assertEqual(p.ua_mode, "default")
        self.assertEqual(p.tag, "")

    def test_mode_vocabulary(self):
        self.assertEqual(UA_MODES, ("default", "auto", "manual"))

    def test_tag_charset_regex_is_comment_safe(self):
        # The gate itself must exclude the comment delimiters the
        # default-mode splice relies on.
        pattern = wp._TAG_RE.pattern
        for ch in "();":
            self.assertIsNone(wp._TAG_RE.match(f"a{ch}b"), ch)
        self.assertTrue(re.match(pattern, "A z0.9_/-"))


if __name__ == "__main__":
    unittest.main()
