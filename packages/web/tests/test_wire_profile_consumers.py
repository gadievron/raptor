"""Every target-facing surface presents the run's ONE wire profile.

The scan previously split its attribution: the requests session
announced the scanner banner while ffuf, nuclei, the browser engine,
and the off-client TLS downgrade probe each leaked their own product
strings. Pinned here, per consumer:

* WebClient — session headers come from the profile; programmatic
  construction without one is byte-compatible with the historic UA.
* WebScanner — persists wire-profile.json at construction, stamps the
  profile onto the main AND principal clients, records it in the
  report, and passes the UA to ffuf/nuclei/browser constructions.
* FfufRunner — merges the UA into config headers; an operator-supplied
  User-Agent header wins case-insensitively.
* ExternalValidatorRunner — same merge for the nuclei headers file.
* BrowserEngine — accepts the UA for its Playwright context.
* OOB listener — omits the Server header (the stock
  "BaseHTTP/x Python/3.x" banner fingerprints the callback endpoint).
* TLS downgrade probe — its fresh session carries the client's
  profile; check-contract doubles without one fall back cleanly.
"""

import json
import unittest
import urllib.request
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from core.run.wire_profile import (
    DEFAULT_USER_AGENT,
    WIRE_PROFILE_FILENAME,
    WireProfile,
    default_wire_profile,
)
from packages.web.client import WebClient
from packages.web.external_validators import (
    ExternalValidatorRunner,
    NucleiConfig,
)
from packages.web.ffuf import FfufConfig, FfufRunner

_PROFILE = WireProfile(ua_mode="manual", user_agent="scoped/1.0 (PT 1)",
                       tag="PT 1", run_token="abcdef0123")


class TestWebClient(unittest.TestCase):
    def test_default_construction_is_byte_compatible(self):
        client = WebClient("http://example.com")
        self.assertEqual(client.session.headers["User-Agent"],
                         DEFAULT_USER_AGENT)
        self.assertEqual(client.wire_profile.ua_mode, "default")

    def test_profile_drives_the_session_headers(self):
        client = WebClient("http://example.com", wire_profile=_PROFILE)
        self.assertEqual(client.session.headers["User-Agent"],
                         "scoped/1.0 (PT 1)")
        self.assertIs(client.wire_profile, _PROFILE)

    def test_auto_profile_headers_land_on_the_session(self):
        auto = WireProfile(
            ua_mode="auto",
            user_agent="Mozilla/5.0 (X11; Linux x86_64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/148.0.0.0 Safari/537.36",
            tag="", run_token="abcdef0123")
        client = WebClient("http://example.com", wire_profile=auto)
        self.assertEqual(client.session.headers["sec-ch-ua-mobile"], "?0")
        # Accept-Encoding stays requests' own honest value.
        self.assertIn("gzip", client.session.headers["Accept-Encoding"])


class TestFfufMerge(unittest.TestCase):
    def _runner(self, ua="scoped/1.0"):
        return FfufRunner("http://example.com", Path("."),
                          user_agent=ua)

    def test_ua_prepended_when_absent(self):
        with TemporaryDirectory() as d:
            wordlist = Path(d) / "w.txt"
            wordlist.write_text("admin\n")
            config = FfufConfig(wordlist=wordlist,
                                headers=("X-One: 1",))
            merged = self._runner()._with_wire_ua(config)
        self.assertEqual(merged.headers,
                         ("User-Agent: scoped/1.0", "X-One: 1"))

    def test_operator_ua_wins_case_insensitively(self):
        with TemporaryDirectory() as d:
            wordlist = Path(d) / "w.txt"
            wordlist.write_text("admin\n")
            config = FfufConfig(wordlist=wordlist,
                                headers=("user-agent: mine/2.0",))
            merged = self._runner()._with_wire_ua(config)
        self.assertEqual(merged.headers, ("user-agent: mine/2.0",))

    def test_no_profile_ua_is_a_no_op(self):
        with TemporaryDirectory() as d:
            wordlist = Path(d) / "w.txt"
            wordlist.write_text("admin\n")
            config = FfufConfig(wordlist=wordlist)
            merged = self._runner(ua=None)._with_wire_ua(config)
        self.assertEqual(merged.headers, ())

    def test_merged_header_passes_config_validation(self):
        with TemporaryDirectory() as d:
            wordlist = Path(d) / "w.txt"
            wordlist.write_text("admin\n")
            config = self._runner(
                ua=_PROFILE.user_agent)._with_wire_ua(
                    FfufConfig(wordlist=wordlist))
            FfufRunner._validate_config(config)


class TestNucleiMerge(unittest.TestCase):
    def _runner(self, config=None, ua="scoped/1.0"):
        policy = object()
        return ExternalValidatorRunner(
            base_url="http://example.com", out_dir=Path("."),
            policy=policy, nuclei_config=config, user_agent=ua)

    def test_ua_prepended_when_absent(self):
        runner = self._runner(NucleiConfig(headers=("X-One: 1",)))
        self.assertEqual(runner.nuclei_config.headers,
                         ("User-Agent: scoped/1.0", "X-One: 1"))

    def test_operator_ua_wins_case_insensitively(self):
        runner = self._runner(NucleiConfig(
            headers=("USER-AGENT: mine/2.0",)))
        self.assertEqual(runner.nuclei_config.headers,
                         ("USER-AGENT: mine/2.0",))

    def test_no_profile_ua_is_a_no_op(self):
        runner = self._runner(NucleiConfig(), ua=None)
        self.assertEqual(runner.nuclei_config.headers, ())


class TestBrowserEngine(unittest.TestCase):
    def test_user_agent_is_stored_for_the_context(self):
        from packages.web.browser import BrowserEngine
        engine = BrowserEngine("http://example.com",
                               user_agent="scoped/1.0")
        self.assertEqual(engine._user_agent, "scoped/1.0")
        self.assertIsNone(
            BrowserEngine("http://example.com")._user_agent)


class TestOobBanner(unittest.TestCase):
    def test_server_header_is_omitted(self):
        from packages.web.oob import OobListener
        listener = OobListener(bind_host="127.0.0.1", port=0)
        listener.start()
        self.addCleanup(listener.stop)
        url = f"http://127.0.0.1:{listener.port}/x"
        with urllib.request.urlopen(url, timeout=10) as resp:  # noqa: S310 — loopback test listener
            self.assertIsNone(resp.headers.get("Server"))
            self.assertEqual(resp.read(), b"ok")


class TestTlsProbePresentation(unittest.TestCase):
    def test_probe_session_carries_the_client_profile(self):
        from packages.web.checks.tls import HttpsRedirectCheck
        client = WebClient("https://93.184.216.34",
                           wire_profile=_PROFILE)
        seen: dict[str, str] = {}

        import requests

        def _capture(session, *args, **kwargs):
            seen.update(session.headers)
            raise requests.ConnectionError("refused")

        with patch.object(requests.Session, "get", _capture):
            HttpsRedirectCheck().run(client, "https://93.184.216.34")
        self.assertEqual(seen.get("User-Agent"), "scoped/1.0 (PT 1)")

    def test_profileless_double_falls_back_to_default(self):
        from packages.web.checks.tls import HttpsRedirectCheck

        class _Double:
            transport_errors = 0

        seen: dict[str, str] = {}

        import requests

        def _capture(session, *args, **kwargs):
            seen.update(session.headers)
            raise requests.ConnectionError("refused")

        with patch.object(requests.Session, "get", _capture):
            HttpsRedirectCheck().run(_Double(), "https://t.example")
        self.assertEqual(seen.get("User-Agent"), DEFAULT_USER_AGENT)


class TestWebScanner(unittest.TestCase):
    def _scanner(self, tmpdir, **kwargs):
        from packages.web.scanner import WebScanner
        with patch("packages.web.scanner.WebClient"), \
                patch("packages.web.scanner.WebCrawler"):
            return WebScanner("http://example.com", None, Path(tmpdir),
                              **kwargs)

    def test_profile_persisted_at_construction(self):
        with TemporaryDirectory() as d:
            scanner = self._scanner(d, wire_profile=_PROFILE)
            data = json.loads(
                (Path(d) / WIRE_PROFILE_FILENAME).read_text())
        self.assertEqual(data["user_agent"], "scoped/1.0 (PT 1)")
        self.assertEqual(data["run_token"], _PROFILE.run_token)
        self.assertIn("minted_at", data)
        self.assertIs(scanner.wire_profile, _PROFILE)

    def test_programmatic_construction_mints_a_default(self):
        with TemporaryDirectory() as d:
            scanner = self._scanner(d)
        self.assertEqual(scanner.wire_profile.ua_mode, "default")
        self.assertEqual(scanner.wire_profile.user_agent,
                         DEFAULT_USER_AGENT)

    def test_clients_get_stamped(self):
        with TemporaryDirectory() as d:
            scanner = self._scanner(d, wire_profile=_PROFILE)
            real = WebClient("http://example.com")
            scanner._apply_wire_profile(real)
        self.assertIs(real.wire_profile, _PROFILE)
        self.assertEqual(real.session.headers["User-Agent"],
                         "scoped/1.0 (PT 1)")

    def test_principal_client_carries_the_profile(self):
        with TemporaryDirectory() as d:
            scanner = self._scanner(d, wire_profile=_PROFILE)
            client = scanner._make_principal_client()
        self.assertEqual(client.session.headers["User-Agent"],
                         "scoped/1.0 (PT 1)")

    def test_default_profile_session_matches_historic_ua(self):
        # End-to-end byte-compat: an unconfigured scan's main session
        # presents exactly the historic hardcoded value.
        client = WebClient("http://example.com",
                           wire_profile=default_wire_profile())
        self.assertEqual(client.session.headers["User-Agent"],
                         "RAPTOR Security Scanner (Authorized Testing)")


if __name__ == "__main__":
    unittest.main()
