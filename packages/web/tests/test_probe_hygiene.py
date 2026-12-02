"""Probe-value hygiene: hostname-exact redirect detection, HTML
filtering regexp tolerance, and the minted probe-host shape."""

from __future__ import annotations

import unittest
from urllib.parse import urlparse
from unittest.mock import MagicMock

from packages.web.checks.oauth import OAuthOpenRedirectCheck


def _redirect_response(location: str) -> MagicMock:
    resp = MagicMock()
    resp.status_code = 302
    resp.headers = {"Location": location}
    resp.text = ""
    return resp


class TestOauthRedirectHostnameExact(unittest.TestCase):
    def _run(self, location_for_host):
        # The probe host is minted per run() call, so the simulated
        # server derives its redirect from the redirect_uri it was
        # actually sent — exactly what a live endpoint would do.
        client = MagicMock()

        def _get(path, params=None, **kwargs):
            host = urlparse((params or {}).get("redirect_uri", "")).hostname
            return _redirect_response(location_for_host(host or ""))

        client.get.side_effect = _get
        results = OAuthOpenRedirectCheck().run(
            client, "https://t.example",
            discovery={"urls": ["https://t.example/oauth/authorize?x=1"]},
        )
        return [r for r in results if not r.passed]

    def test_actual_redirect_to_probe_host_is_flagged(self):
        self.assertTrue(self._run(
            lambda host: f"https://{host}/callback?code=1"))

    def test_probe_host_reflected_in_query_is_not_flagged(self):
        """Substring matching fired on mere reflection; hostname-exact
        must not."""
        self.assertFalse(self._run(
            lambda host: f"https://t.example/login?next=https%3A%2F%2F{host}%2Fcb",
        ))
        self.assertFalse(self._run(
            lambda host: f"https://t.example/login?next={host}",
        ))

    def test_prefix_and_suffix_host_tricks_are_not_flagged(self):
        self.assertFalse(self._run(
            lambda host: f"https://{host}.attacker.example/"))
        self.assertFalse(self._run(lambda host: f"https://x{host}/"))

    def test_scheme_relative_redirect_to_probe_host_is_flagged(self):
        self.assertTrue(self._run(lambda host: f"//{host}/callback"))

    def test_state_parameter_is_minted(self):
        seen: list[str] = []
        client = MagicMock()

        def _get(path, params=None, **kwargs):
            seen.append((params or {}).get("state", ""))
            return _redirect_response("https://t.example/ok")

        client.get.side_effect = _get
        OAuthOpenRedirectCheck().run(
            client, "https://t.example",
            discovery={"urls": ["https://t.example/oauth/authorize?x=1"]},
        )
        self.assertTrue(seen)
        for state in seen:
            self.assertNotIn("raptor", state.lower())
            self.assertRegex(state, r"\A[a-z][a-z0-9]+\Z")


class TestInlineScriptEndTag(unittest.TestCase):
    def test_whitespace_before_gt_still_terminates(self):
        """A `</script >` end tag must terminate the inline block, or
        everything after it (including attacker-shaped markup) is
        swallowed into the script text."""
        from packages.web.discovery.js_routes import extract_js_routes

        client = MagicMock()
        resp = MagicMock()
        resp.status_code = 200
        resp.text = (
            "<script>fetch('/api/one')</script >"
            "<script type='text/javascript'>fetch('/api/two')</script\t>"
            # Per the HTML spec, junk after the end-tag name is ignored
            # by browsers — the tag still terminates the script.
            "<script>fetch('/api/three')</script\t\n bar>"
            "<script>fetch('/api/four')</script>"
        )
        resp.content = resp.text.encode()
        client.get.return_value = resp

        urls = extract_js_routes(client, "https://t.example")
        self.assertIn("https://t.example/api/one", urls)
        self.assertIn("https://t.example/api/two", urls)
        self.assertIn("https://t.example/api/three", urls)
        self.assertIn("https://t.example/api/four", urls)


class TestProbeHostSingleSource(unittest.TestCase):
    def test_minted_hosts_stay_on_the_reserved_domain(self):
        from types import SimpleNamespace

        from core.run.wire_profile import default_wire_profile
        from packages.web.checks.base import PROBE_DOMAIN, minted_probe_host

        client = SimpleNamespace(wire_profile=default_wire_profile())
        host_a = minted_probe_host(client)
        host_b = minted_probe_host(client)
        self.assertEqual(PROBE_DOMAIN, "example.com")
        self.assertTrue(host_a.endswith("." + PROBE_DOMAIN))
        self.assertIn(client.wire_profile.run_token, host_a)
        self.assertNotEqual(host_a, host_b)  # per-use entropy

    def test_profileless_double_still_gets_a_valid_host(self):
        from packages.web.checks.base import PROBE_DOMAIN, minted_probe_host

        host = minted_probe_host(MagicMock())
        self.assertTrue(host.endswith("." + PROBE_DOMAIN))
        self.assertNotIn("MagicMock", host)


if __name__ == "__main__":
    unittest.main()


class TestSmugglingVariants(unittest.TestCase):
    """Probe shapes + per-variant signals, exchange stubbed (no wire)."""

    def _run(self, exchanges):
        from types import SimpleNamespace

        from core.run.wire_profile import default_wire_profile
        from packages.web.checks.cache import RequestSmugglingCheck

        check = RequestSmugglingCheck()
        calls = []

        def fake_exchange(host, port, use_tls, request_text):
            calls.append(request_text)
            return exchanges[len(calls) - 1]

        check._raw_exchange = fake_exchange
        self._profile = default_wire_profile()
        client = SimpleNamespace(wire_profile=self._profile)
        results = check.run(client, "https://t.example")
        return results, calls

    def test_all_three_variants_probe_with_correct_framing(self):
        results, calls = self._run([(None, 0.0, False)] * 3)
        self.assertEqual(results, [])
        self.assertEqual(len(calls), 3)
        clte, tecl, clzero = calls
        self.assertIn("Content-Length: 6", clte)
        self.assertIn("Transfer-Encoding: chunked", clte)
        self.assertIn("Content-Length: 3", tecl)
        self.assertIn("SMUGGLED", tecl)
        self.assertNotIn("Transfer-Encoding", clzero)
        # The OUTER requests carry the run's UA; the EMBEDDED CL.0
        # prefix stays header-minimal with a minted probe path.
        for outer in (clte, tecl, clzero):
            self.assertIn(
                "User-Agent: ", outer.split("\r\n\r\n", 1)[0])
        prefix = clzero.split("\r\n\r\n", 1)[1]
        self.assertTrue(
            prefix.startswith(f"GET /{self._profile.run_token}-"))
        self.assertNotIn("User-Agent", prefix)
        # CL.0's declared length must exactly cover its embedded prefix.
        import re
        declared = int(re.search(r"Content-Length: (\d+)", clzero).group(1))
        self.assertEqual(declared, len(prefix))

    def test_tecl_stall_flags_with_variant_named(self):
        results, _ = self._run([
            ("HTTP/1.1 200 OK\r\n\r\nok", 0.1, False),  # CL.TE clean
            ("", 5.0, False),  # TE.CL: server sat on the ambiguous framing
        ])
        self.assertEqual(len(results), 1)
        self.assertIn("TE.CL", results[0].evidence)
        self.assertEqual(results[0].confidence, "low")

    def test_fast_400_rejection_is_not_a_signal(self):
        # An immediate 400 for a CL+TE request is the RECOMMENDED
        # rejection of the ambiguity — flagging it marked every
        # hardened proxy as a smuggling prerequisite.
        results, _ = self._run([
            ("HTTP/1.1 400 Bad Request\r\n\r\n", 0.1, False),
            ("HTTP/1.1 400 Bad Request\r\n\r\n", 0.1, False),
            ("HTTP/1.1 200 OK\r\n\r\nok", 0.1, False),
        ])
        self.assertEqual(results, [])

    def test_digits_in_headers_or_body_are_not_a_status_line(self):
        # 'Content-Length: 2400' and echoed request lines must never
        # satisfy the signals: only real response status lines count.
        results, _ = self._run([
            ("HTTP/1.1 200 OK\r\nContent-Length: 2400\r\n\r\nx", 0.05, False),
            ("HTTP/1.1 200 OK\r\nContent-Length: 2400\r\n\r\nx", 0.05, False),
            # Error page quoting the request line: one status line only.
            ("HTTP/1.1 200 OK\r\n\r\nbad: GET /echoed-request-line HTTP/1.1", 0.1, False),
        ])
        self.assertEqual(results, [])

    def test_clzero_double_response_flags(self):
        results, _ = self._run([
            ("HTTP/1.1 200 OK\r\n\r\nok", 0.1, False),
            ("HTTP/1.1 200 OK\r\n\r\nok", 0.1, False),
            ("HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 404 Not Found\r\n\r\n", 0.3, False),
        ])
        self.assertEqual(len(results), 1)
        self.assertIn("CL.0", results[0].evidence)
        self.assertIn("second request", results[0].evidence)

    def test_slow_400_is_not_a_signal(self):
        results, _ = self._run([
            ("HTTP/1.1 400 Bad Request\r\n\r\n", 3.0, False),
            ("HTTP/1.1 200 OK\r\n\r\nok", 0.1, False),
            ("HTTP/1.1 200 OK\r\n\r\nok", 0.1, False),
        ])
        self.assertEqual(results, [])


class TestSurfaceCoverageArtifact(unittest.TestCase):
    def test_coverage_web_json_written_from_request_history(self):
        import json
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from packages.web.models import WebFinding
        from packages.web.scanner import WebScanner

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("packages.web.scanner.WebClient"), patch(
                "packages.web.scanner.WebCrawler"
            ):
                scanner = WebScanner("https://t.example", None, Path(tmpdir))
            scanner.client.request_history = [
                {"method": "GET", "url": "https://t.example/a?x=1",
                 "status_code": 200},
                {"method": "GET", "url": "https://t.example/a?x=2",
                 "status_code": 200},
                {"method": "POST", "url": "https://t.example/login",
                 "status_code": 302},
                {"method": "GET", "url": "https://t.example/missing",
                 "status_code": 404},
            ]
            finding = WebFinding(
                id="WEB-0001", title="t", severity="high",
                confidence="high", status="confirmed",
                url="https://t.example/a", evidence="e", description="d",
                recommendation="r", vuln_type="sqli",
                asvs_category="V5", check_id="V5.2.1",
            )

            scanner._write_surface_coverage([finding])

            record = json.loads(
                (Path(tmpdir) / "coverage-web.json").read_text(),
            )
            self.assertEqual(record["requests_in_window"], 4)
            self.assertEqual(record["distinct_paths_probed"], 3)
            self.assertEqual(record["by_method"], {"GET": 3, "POST": 1})
            self.assertEqual(
                record["by_status_class"],
                {"2xx": 2, "3xx": 1, "4xx": 1},
            )
            self.assertEqual(record["finding_paths"], ["/a"])
            self.assertIn("no knowable", record["note"])


class TestContextMapRendererContract(unittest.TestCase):
    def test_web_map_carries_the_fields_diagram_labels_from(self):
        """/diagram labels entry points from id/path/method and sinks
        from sink_details id/operation — without them the web map
        rendered as '?' and 'unknown' nodes."""
        import tempfile
        from pathlib import Path
        from unittest.mock import patch

        from packages.web.discovery import DiscoveryResult

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("packages.web.scanner.WebClient"), patch(
                "packages.web.scanner.WebCrawler"
            ):
                from packages.web.scanner import WebScanner

                scanner = WebScanner("https://t.example", None, Path(tmpdir))
            cmap = scanner._build_web_context_map({
                "discovered_urls": ["https://t.example/search?q=1"],
                "discovered_forms": [{
                    "action": "https://t.example/login", "method": "POST",
                    "inputs": {"user": {"type": "text"}},
                }],
                "discovered_parameters": ["q"],
            }, DiscoveryResult())

        for ep in cmap["entry_points"]:
            self.assertTrue(ep["id"].startswith("EP-"))
            self.assertTrue(ep["path"])
            self.assertIn(ep["method"], ("GET", "POST"))
        self.assertEqual(
            [s["id"] for s in cmap["sink_details"]], ["SINK-001"],
        )
        self.assertIn("parameter 'q'", cmap["sink_details"][0]["operation"])

        from packages.diagram.context_map import generate

        mermaid = generate(cmap)
        self.assertIn('EP-001["GET https://t.example/search', mermaid)
        self.assertIn("parameter 'q'", mermaid)
        self.assertNotIn('"?', mermaid)
        self.assertNotIn("unknown", mermaid)


class TestFormMethodChokepoint(unittest.TestCase):
    """The crawled form's method attribute is hostile HTML (bs4
    entity-decodes `&#10;` into a live newline) and rides into fuzz
    requests and PoC artifacts — normalise it at the discovery
    chokepoint."""

    def _parse(self, form_html: str) -> dict:
        import pytest

        bs4 = pytest.importorskip("bs4")
        from unittest.mock import MagicMock as _Mock

        from packages.web.crawler import WebCrawler

        soup = bs4.BeautifulSoup(form_html, "html.parser")
        crawler = WebCrawler(_Mock(), max_depth=1, max_pages=1)
        return crawler._parse_form(soup.find("form"), "http://t.example/")

    def test_entity_decoded_newline_method_defaults_to_get(self):
        form = self._parse(
            '<form action="/x" method="post&#10;x-injected: y">'
            '<input name="a"></form>'
        )
        self.assertEqual(form["method"], "GET")

    def test_legitimate_methods_survive_case_normalised(self):
        self.assertEqual(
            self._parse('<form method="post"><input name="a"></form>')["method"],
            "POST",
        )
        self.assertEqual(
            self._parse('<form><input name="a"></form>')["method"],
            "GET",
        )
