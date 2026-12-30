"""Real Chromium shows a page only if the certificate of its server is in order."""

import pytest

pytest.importorskip("bs4")

from packages.web.browser import BrowserEngine, browser_available  # noqa: E402
from packages.web.tests.test_ca_file import pki, server  # noqa: E402, F401

pytestmark = [pytest.mark.slow, pytest.mark.integration, pytest.mark.linux_native, pytest.mark.darwin_native]


@pytest.fixture(scope="module", autouse=True)
def installed_browser():
    with pytest.MonkeyPatch.context() as patch:
        for name in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy"):
            patch.delenv(name, raising=False)
        if not browser_available():
            pytest.skip("playwright/chromium or required outer containment not available")
        yield


@pytest.mark.parametrize("certificate", ["right", "expired", "elsewhere", "ours"])
@pytest.mark.parametrize("check", [True, False])
def test_an_unknown_authority_a_past_date_and_another_name_are_refused(server, certificate, check):  # noqa: F811
    target = server(certificate)
    with BrowserEngine(target.url, verify_certificates=check, extra_headers={"X-Origin-Verify": "a" * 64}) as engine:
        page = engine.render(f"{target.url}/")
        assert (page is None, target.hits == []) == (check, check)
        assert [("certificate" in reason or "altnames" in reason) for reason in engine.unloaded_pages.values()] == (
            [True] if check else [])
