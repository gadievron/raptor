"""Scanner wiring for the browser phases (no real Chromium needed)."""

from __future__ import annotations

import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest.mock import MagicMock, patch

from packages.web.browser import RenderedPage, XssExecutionProof
from packages.web.models import WebFinding


def _finding(**kwargs) -> WebFinding:
    defaults = dict(
        id="WEB-0001", title="XSS", severity="high", confidence="medium",
        status="needs_review", url="https://t.example/echo?q=1",
        evidence="reflected", description="", recommendation="",
        vuln_type="xss", asvs_category="V5", check_id="V5.3.1",
        target_url="https://t.example/echo",
        affected_parameters=["q"],
    )
    defaults.update(kwargs)
    return WebFinding(**defaults)


class TestBrowserPhases(unittest.TestCase):
    def _scanner(self, tmpdir: str):
        from packages.web.scanner import WebScanner

        with patch("packages.web.scanner.WebClient"), patch(
            "packages.web.scanner.WebCrawler"
        ):
            scanner = WebScanner(
                "https://t.example", None, Path(tmpdir), browser=True,
            )
        scanner.execution_policy = MagicMock()
        return scanner

    @contextmanager
    def _engine(self, scanner, engine):
        fake = MagicMock()
        fake.__enter__ = MagicMock(return_value=engine)
        fake.__exit__ = MagicMock(return_value=None)
        with patch.object(scanner, "_browser_engine", return_value=fake), \
                patch("packages.web.browser.browser_available",
                      return_value=True):
            yield

    def test_rendered_crawl_merges_additively(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            scanner = self._scanner(tmpdir)
            engine = MagicMock(unloaded_pages={})
            engine.blocked_requests = 2
            engine.rendered_crawl.return_value = [RenderedPage(
                url="https://t.example/",
                links=["https://t.example/js-only",
                       "https://t.example/known"],
                forms=[{
                    "action": "https://t.example/js-form",
                    "method": "POST",
                    "inputs": {"jsfield": {"type": "text"}},
                }],
            )]
            crawl_data = {
                "discovered_urls": ["https://t.example/known"],
                "discovered_forms": [],
                "discovered_parameters": ["old"],
            }
            with self._engine(scanner, engine):
                scanner._phase_browser_crawl(crawl_data)

            self.assertIn(
                "https://t.example/js-only", crawl_data["discovered_urls"],
            )
            self.assertEqual(
                crawl_data["discovered_urls"].count("https://t.example/known"),
                1,
            )
            self.assertEqual(len(crawl_data["discovered_forms"]), 1)
            self.assertEqual(
                crawl_data["discovered_parameters"], ["old", "jsfield"],
            )
            self.assertIn("browser_crawl", scanner._phases_completed)

    def test_execution_proof_upgrades_xss_finding(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            scanner = self._scanner(tmpdir)
            finding = _finding()
            engine = MagicMock(unloaded_pages={})
            proof = XssExecutionProof(
                url=finding.target_url, parameter="q",
                payload="<img …>", tokens=["tok"],
                screenshot=f"{tmpdir}/xss.png",
            )
            # First call: the finding probe. Later calls: fragment
            # probes over crawled pages — no DOM sinks.
            engine.prove_xss.side_effect = [proof] + [None] * 20
            with self._engine(scanner, engine):
                new = scanner._phase_browser_xss(
                    [finding], {"discovered_urls": []},
                )

            self.assertEqual(new, [])
            self.assertEqual(finding.status, "confirmed")
            self.assertEqual(finding.confidence, "high")
            self.assertEqual(finding.oracle_signal, "xss_executed_in_dom")
            self.assertIn("Execution proof", finding.evidence)
            self.assertIn("xss.png", finding.evidence)

    def test_fragment_sink_becomes_new_dom_finding(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            scanner = self._scanner(tmpdir)
            engine = MagicMock(unloaded_pages={})
            proof = XssExecutionProof(
                url="https://t.example/app", parameter="#fragment",
                payload="<img …>", tokens=["tok"],
            )
            engine.prove_xss.side_effect = [None, proof]
            with self._engine(scanner, engine):
                new = scanner._phase_browser_xss(
                    [], {"discovered_urls": ["https://t.example/app"]},
                )

            self.assertEqual(len(new), 1)
            self.assertEqual(new[0].attack_vector, "dom_fragment")
            self.assertEqual(new[0].status, "confirmed")
            self.assertEqual(new[0].cwe_id, "CWE-79")

    def test_a_page_that_could_not_be_loaded_is_not_covered(self):
        for reason in ("connect ECONNREFUSED 192.0.2.1:443", RuntimeError("the browser ended")):
            with self.subTest(reason=reason), tempfile.TemporaryDirectory() as tmpdir:
                scanner = self._scanner(tmpdir)
                engine = MagicMock(unloaded_pages={"https://t.example/a": reason}, blocked_requests=0)
                engine.rendered_crawl.return_value = []
                engine.prove_xss.return_value = None
                if isinstance(reason, Exception):
                    engine.rendered_crawl.side_effect = engine.prove_xss.side_effect = reason
                with self._engine(scanner, engine):
                    scanner._phase_browser_crawl({"discovered_urls": []})
                    scanner._phase_browser_xss([], {"discovered_urls": []})
                self.assertEqual(scanner._phases_completed, [])
                self.assertEqual([gap["phase"] for gap in scanner._phases_incomplete], ["browser_crawl", "browser_xss"])
                for gap in scanner._phases_incomplete:
                    self.assertIn(str(reason), gap["reason"])

    def test_a_name_that_leads_to_a_refused_address_reaches_no_browser(self):
        from packages.web.client import WebClient

        with tempfile.TemporaryDirectory() as tmpdir:
            scanner = self._scanner(tmpdir)
            scanner.client = WebClient("https://t.example")
            answer = [(2, 1, 6, "", ("192.168.1.5", 443))]
            with patch("packages.web.browser.browser_available", return_value=True), \
                    patch("packages.web.browser.BrowserEngine") as engine, \
                    patch("packages.web.client.socket.getaddrinfo", return_value=answer):
                scanner._phase_browser_crawl({"discovered_urls": []})
            engine.assert_not_called()
            self.assertIn("192.168.1.5", scanner._phases_incomplete[0]["reason"])

    def test_the_browser_gets_the_checked_addresses(self):
        from packages.web.client import WebClient

        answer = [(2, 1, 6, "", ("8.8.8.8", 443)), (10, 1, 6, "", ("2001:4860:4860::8888", 443, 0, 0))]
        with patch("packages.web.client.socket.getaddrinfo", return_value=answer):
            for checked in (True, False):
                client = WebClient("https://t.example", block_private_ips=checked)
                self.assertEqual(client.checked_addresses("https://t.example"), ("8.8.8.8", "2001:4860:4860::8888"))
        self.assertEqual(WebClient("https://8.8.8.8").checked_addresses("https://8.8.8.8"), ())

    def test_policy_denial_skips_browser_phases(self):
        from packages.web.execution_policy import WebPolicyError

        with tempfile.TemporaryDirectory() as tmpdir:
            scanner = self._scanner(tmpdir)
            scanner.execution_policy.authorize.side_effect = WebPolicyError(
                "passive only",
            )
            crawl_data: dict = {"discovered_urls": []}
            scanner._phase_browser_crawl(crawl_data)
            new = scanner._phase_browser_xss([_finding()], crawl_data)

            self.assertEqual(new, [])
            self.assertNotIn("browser_crawl", scanner._phases_completed)
            self.assertNotIn("browser_xss", scanner._phases_completed)

    def test_browser_off_by_default(self):
        from packages.web.scanner import WebScanner

        with tempfile.TemporaryDirectory() as tmpdir:
            with patch("packages.web.scanner.WebClient"), patch(
                "packages.web.scanner.WebCrawler"
            ):
                scanner = WebScanner("https://t.example", None, Path(tmpdir))
            self.assertFalse(scanner.use_browser)


class TestUnloadedPages(unittest.TestCase):
    """The engine's own record, with a browser that only passes on what the gate does."""

    def _unloaded(self, answer, goto_error="net::ERR_FAILED", *, part_only=False):
        from types import SimpleNamespace

        from packages.web.browser import BrowserEngine

        engine = BrowserEngine("https://t.example")
        route = MagicMock()
        route.request.url, route.request.method = "https://t.example/a", "GET"
        route.request.headers = {}
        route.request.frame.parent_frame = MagicMock() if part_only else None
        page = MagicMock()

        def goto(_url, **_options):
            engine._route_gate(route)
            raise RuntimeError(f"Page.goto: {goto_error} at https://t.example/a\nCall log:\n  - more")
        page.goto.side_effect = goto
        engine._context = SimpleNamespace(
            new_page=lambda: page, cookies=lambda _url: [], request=SimpleNamespace(fetch=answer))
        self.assertIsNone(engine.render("https://t.example/a"))
        self.assertIsNone(engine.prove_xss("https://t.example/a", "q"))
        return engine.unloaded_pages

    def _refused(self, *_args, **_options):
        raise RuntimeError("APIRequestContext.fetch: connect ECONNREFUSED 192.0.2.1:443\nCall log:\n  - more")

    def test_the_reason_is_the_first_line_of_the_failure(self):
        self.assertEqual(self._unloaded(self._refused), {"https://t.example/a": "connect ECONNREFUSED 192.0.2.1:443"})

    def test_a_failed_part_does_not_explain_the_page(self):
        self.assertEqual(self._unloaded(self._refused, "Timeout 10000ms exceeded.", part_only=True),
                         {"https://t.example/a": "Timeout 10000ms exceeded. at https://t.example/a"})

    def test_what_is_no_page_of_the_target_is_not_missing(self):
        elsewhere = MagicMock(status=302, headers={"location": "https://login.example/"})
        self.assertEqual(self._unloaded(lambda *_args, **_options: elsewhere), {})
        file = MagicMock(status=200, headers={})
        self.assertEqual(self._unloaded(lambda *_args, **_options: file, "Download is starting"), {})


if __name__ == "__main__":
    unittest.main()
