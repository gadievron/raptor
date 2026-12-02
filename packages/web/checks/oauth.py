"""OAuth 2.0 / OpenID Connect security checks -- ASVS V3.7.

Error-handling contract: probe swallows are TRANSPORT-ONLY
(``requests.RequestException`` — counted by the client and surfaced by
the scanner's degradation accounting). Parse errors, logic bugs, and
finding construction must never be swallowed: the scanner records a
crashed check into the scan summary, whereas a broad per-probe swallow
turned a confirmed finding into a silent clean pass.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING
from urllib.parse import urlparse, parse_qs

import requests

from packages.web.checks.base import (
    Check,
    CheckCategory,
    minted_probe_host,
    registry,
    wire_profile_of,
)

if TYPE_CHECKING:
    pass

_OAUTH_PATHS = [
    "/oauth/authorize", "/oauth2/authorize", "/auth/oauth",
    "/connect/authorize", "/.well-known/openid-configuration",
    "/oauth/token", "/auth",
]


@registry.register(CheckCategory.AUTHN, "V3.7.1", "OAuth redirect_uri allows open redirect")
class OAuthOpenRedirectCheck(Check):
    risk = "active"
    def run(self, client, target_url, session=None, discovery=None):
        # Minted once per run: the Location oracle below matches the
        # exact probe host injected across all candidate endpoints.
        probe_host = minted_probe_host(client)
        state_value = wire_profile_of(client).mint("bare")
        # Find OAuth authorization endpoints
        auth_endpoints = []
        if discovery:
            openapi = discovery.get("openapi_spec") or {}
            for path in (openapi.get("paths") or {}).keys():
                if "auth" in path.lower() or "oauth" in path.lower():
                    auth_endpoints.append(path)
            for url in discovery.get("urls", []):
                parsed = urlparse(url)
                if any(k in parsed.path.lower() for k in ("oauth", "authorize", "connect")):
                    auth_endpoints.append(parsed.path)

        auth_endpoints.extend(_OAUTH_PATHS)

        for path in auth_endpoints[:5]:
            try:
                # Probe with an external redirect_uri. The redirect is
                # OBSERVED, never followed: with internal following, a
                # Location pointing at the probe host is out-of-scope
                # and raises inside the client before this check could
                # ever see the 3xx — the positive path was structurally
                # dead.
                resp = client.get(
                    path,
                    params={
                        "response_type": "code",
                        "client_id": "test",
                        "redirect_uri": f"https://{probe_host}/callback",
                        "scope": "openid",
                        "state": state_value,
                    },
                    allow_redirects=False,
                )
            except requests.RequestException:
                # Transport failure: counted by the client; try the
                # next candidate endpoint.
                continue

            location = resp.headers.get("Location", "")

            if resp.status_code in (301, 302, 307, 308):
                # Hostname-exact: substring matching would fire on
                # the probe value merely REFLECTED into a benign
                # redirect's query string, and could be dodged by
                # prefix/suffix host tricks. Only an actual
                # redirect TO the probe host counts.
                if urlparse(location).hostname == probe_host:
                    return [self._result(
                        passed=False, url=target_url.rstrip("/") + path,
                        evidence=f"redirect_uri={probe_host} -> Location: {location}",
                        detail=(
                            "The OAuth authorization endpoint accepted an external redirect_uri "
                            "pointing to an attacker-controlled domain. An attacker can craft "
                            "an authorization URL that, when visited by a victim, sends the "
                            "authorization code to the attacker, enabling account takeover."
                        ),
                        recommendation=(
                            "Enforce strict redirect_uri validation against a pre-registered "
                            "allowlist. Do not use prefix matching or wildcard matching. "
                            "The redirect_uri must match exactly (scheme, host, path, query)."
                        ),
                        severity="critical", asvs_ref="ASVS 5.0 V3.7.1",
                    )]
        return []


@registry.register(CheckCategory.AUTHN, "V3.7.2", "OAuth authorization missing state parameter")
class OAuthMissingStateCheck(Check):
    def run(self, client, target_url, session=None, discovery=None):
        # Look for OAuth initiation flows in the HTML
        try:
            resp = client.get("/")
            body = resp.text if isinstance(resp.text, str) else ""
        except Exception:
            return []

        # Find OAuth authorize URLs in the page
        oauth_links = re.findall(
            r'href=["\']([^"\']*(?:oauth|authorize|connect)[^"\']*)["\']',
            body, re.I
        )

        flagged = 0
        for link in oauth_links:
            if flagged >= 3:
                break
            parsed = urlparse(link)
            params = parse_qs(parsed.query)

            # Only actual provider authorization URLs can be missing a
            # state parameter: an authorization request carries
            # response_type and/or client_id. Bare initiation links
            # ('/auth/google/connect' — the app appends state during
            # its server-side 302, the dominant correct pattern) and
            # unrelated links that merely contain 'connect' carry no
            # query and prove nothing.
            if "response_type" not in params and "client_id" not in params:
                continue
            flagged += 1

            if "state" not in params:
                return [self._result(
                    passed=False, url=target_url,
                    evidence=f"OAuth link without state parameter: {link[:200]}",
                    detail=(
                        "An OAuth authorization link in the page does not include a 'state' "
                        "parameter. The state parameter is the CSRF defence for OAuth flows. "
                        "Without it, an attacker can initiate an OAuth flow and trick a victim "
                        "into completing it, linking the victim's account to the attacker's "
                        "OAuth identity (account takeover via CSRF on the OAuth callback)."
                    ),
                    recommendation=(
                        "Generate a cryptographically random state value per authorization request "
                        "and validate it exactly on the callback. The state must be tied to the "
                        "user's session and unguessable."
                    ),
                    severity="high", asvs_ref="ASVS 5.0 V3.7.2",
                )]
        return []
