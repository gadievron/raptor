"""ASVS V9 -- TLS and transport security checks.

Error-handling contract: probe swallows are TRANSPORT-ONLY
(``requests.RequestException`` — the downgrade probe rides its own
requests Session, so failures are counted via ``note_transport_error``
for the scanner's degradation accounting). Parse errors, logic bugs,
and finding construction must never be swallowed: the scanner records a
crashed check into the scan summary, whereas a broad per-probe swallow
turned a confirmed finding into a silent clean pass.
"""

from __future__ import annotations

from typing import TYPE_CHECKING
from urllib.parse import urlparse, urlunparse

from packages.web.checks.base import Check, CheckCategory, registry

if TYPE_CHECKING:
    pass


@registry.register(CheckCategory.TLS, "V9.1.1", "HTTP not redirected to HTTPS")
class HttpsRedirectCheck(Check):
    def run(self, client, target_url, session=None, discovery=None):
        parsed = urlparse(target_url)
        if parsed.scheme == "https":
            # Check if HTTP version redirects
            http_url = urlunparse(parsed._replace(scheme="http"))
            # Use a fresh session to avoid auth cookies interfering;
            # this deliberately bypasses WebClient (the http://
            # downgrade origin is outside its scope), so a transport
            # failure must be counted here for the degraded-coverage
            # accounting.
            import ipaddress
            from urllib.parse import urlparse as _urlparse

            import requests

            from packages.web.checks.base import note_transport_error
            # Mirror WebClient's rule: loopback/private targets must
            # not route through a corporate proxy (requests honours
            # proxy env; NO_PROXY rarely covers loopback) — the
            # deliberate off-client http-downgrade probe otherwise
            # silently lost coverage on proxied hosts scanning local
            # fixtures.
            _host = (_urlparse(http_url).hostname or "").lower()
            _local = _host == "localhost"
            if not _local:
                try:
                    _local = ipaddress.ip_address(_host).is_loopback \
                        or ipaddress.ip_address(_host).is_private
                except ValueError:
                    pass
            _session = requests.Session()
            _session.trust_env = not _local
            # Off-client probe, same presentation: the fresh session
            # otherwise leaks requests' own UA mid-scan, splitting the
            # run's wire identity on exactly one request. getattr:
            # check-contract test doubles don't carry a profile.
            _wire = getattr(client, "wire_profile", None)
            if _wire is None:
                from core.run.wire_profile import default_wire_profile
                _wire = default_wire_profile()
            _session.headers.update(dict(_wire.headers("document")))
            try:
                try:
                    resp = _session.get(
                        http_url,
                        allow_redirects=False,
                        timeout=10,
                        verify=False,
                    )
                except requests.RequestException:
                    # Transport-only swallow: counted above so the
                    # scanner reports degraded coverage, not a clean
                    # pass. Anything raised by the response analysis
                    # or finding construction below PROPAGATES.
                    note_transport_error(client)
                    return []
            finally:
                # One leaked connection pool per check run adds up
                # over a long scan.
                _session.close()
            if resp.status_code not in (301, 302, 307, 308):
                return [self._result(
                    passed=False, url=http_url,
                    evidence=f"HTTP {http_url} returned {resp.status_code} (no redirect to HTTPS)",
                    detail=(
                        "The HTTP version of the site does not redirect to HTTPS. Users who "
                        "visit via HTTP are exposed to network eavesdropping and MITM attacks. "
                        "Combined with a missing HSTS header, this is a persistent downgrade risk."
                    ),
                    recommendation=(
                        "Configure the web server to issue 301 (permanent) redirects from HTTP "
                        "to HTTPS for all paths. Also set an HSTS header with a long max-age."
                    ),
                    severity="high", asvs_ref="ASVS 5.0 V9.1.1",
                )]
            location = resp.headers.get("Location", "")
            if location and urlparse(location).scheme != "https":
                return [self._result(
                    passed=False, url=http_url,
                    evidence=f"Redirect target is not HTTPS: Location: {location}",
                    detail="HTTP redirects to another HTTP URL rather than HTTPS.",
                    recommendation="Ensure all redirects from HTTP point to the HTTPS equivalent.",
                    severity="high", asvs_ref="ASVS 5.0 V9.1.1",
                )]
            return []
        else:
            # Target itself is HTTP
            return [self._result(
                passed=False, url=target_url,
                evidence=f"Target URL scheme: {parsed.scheme}",
                detail=(
                    "The target application is being scanned over plain HTTP. All traffic is "
                    "transmitted in cleartext, exposing credentials, session tokens, and data to "
                    "network eavesdropping."
                ),
                recommendation=(
                    "Deploy TLS and redirect all HTTP traffic to HTTPS. Obtain a certificate "
                    "from Let's Encrypt (free) or a commercial CA."
                ),
                severity="critical", asvs_ref="ASVS 5.0 V9.1.1",
            )]


@registry.register(CheckCategory.TLS, "V9.1.2", "Mixed content served over HTTPS")
class MixedContentCheck(Check):
    def run(self, client, target_url, session=None, discovery=None):
        from urllib.parse import urlparse
        if urlparse(target_url).scheme != "https":
            return []

        try:
            resp = client.get("/")
            html = resp.text
        except Exception:
            return []

        import re
        mixed = re.findall(
            r'''(?:src|href|action)\s*=\s*['"]http://([^'"]+)['"]''',
            html, re.I
        )
        if mixed:
            examples = mixed[:3]
            return [self._result(
                passed=False, url=target_url,
                evidence=f"Mixed content URLs: {', '.join(f'http://{u}' for u in examples)}",
                detail=(
                    f"The HTTPS page loads {len(mixed)} resource(s) over HTTP. Browsers block "
                    "active mixed content (scripts, iframes) and warn on passive (images). "
                    "Active mixed content allows network attackers to inject malicious scripts."
                ),
                recommendation=(
                    "Update all resource URLs to use HTTPS. Use protocol-relative URLs (//...) "
                    "or HTTPS-absolute URLs. Enable CSP 'upgrade-insecure-requests' as a safety net."
                ),
                severity="medium", asvs_ref="ASVS 5.0 V9.1.2",
            )]
        return []
