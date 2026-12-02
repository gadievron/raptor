"""ASVS V2 -- Authentication checks (passive and low-impact active probes).

Error-handling contract: probe swallows are TRANSPORT-ONLY
(``requests.RequestException`` — counted by the client and surfaced by
the scanner's degradation accounting). Parse errors, logic bugs, and
finding construction must never be swallowed: the scanner records a
crashed check into the scan summary, whereas a broad per-probe swallow
turned a confirmed finding into a silent clean pass.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import requests

from packages.web.checks.base import (
    Check,
    CheckCategory,
    registry,
    wire_profile_of,
)

if TYPE_CHECKING:
    pass

_KNOWN_USERNAMES = ["admin", "administrator", "user", "test", "guest"]


@registry.register(CheckCategory.AUTHN, "V2.2.1", "Account enumeration via login response differences")
class AccountEnumerationCheck(Check):
    risk = "active"
    """Check if the login endpoint leaks whether a username exists.

    Makes at most 2 login attempts with obviously invalid credentials.
    Compares response length, status code, and body text.
    """

    def run(self, client, target_url, session=None, discovery=None):
        login_path = _find_login_path(client, discovery)
        if not login_path:
            return []

        # Minted per run: the nonexistent username is unguessable, and
        # the SAME wrong password rides both attempts so the only
        # variable between the responses is username validity.
        profile = wire_profile_of(client)
        ghost_user = profile.mint("username")
        wrong_password = profile.mint("password")
        try:
            # Probe with a likely-nonexistent user vs a common username
            r1 = client.post(
                login_path,
                data={
                    "username": ghost_user,
                    "password": wrong_password,
                },
            )
            r2 = client.post(
                login_path,
                data={"username": "admin", "password": wrong_password},
            )
        except requests.RequestException:
            # Transport failure: counted by the client; the scanner
            # reports the check as degraded coverage, not a clean pass.
            return []

        # Status code difference
        if r1.status_code != r2.status_code:
            return [self._result(
                passed=False, url=target_url.rstrip("/") + login_path,
                evidence=(
                    f"Nonexistent user: HTTP {r1.status_code} ({len(r1.content)} bytes); "
                    f"'admin': HTTP {r2.status_code} ({len(r2.content)} bytes)"
                ),
                detail=(
                    "The login endpoint returns different HTTP status codes for valid vs invalid "
                    "usernames. An attacker can enumerate valid accounts by comparing responses."
                ),
                recommendation=(
                    "Return an identical generic error for all failed login attempts regardless of "
                    "whether the username exists: 'Invalid username or password.'"
                ),
                severity="medium", asvs_ref="ASVS 5.0 V2.2.1",
            )]

        # Response body length difference (>50 bytes variance is suspicious)
        len_diff = abs(len(r1.content) - len(r2.content))
        if len_diff > 50:
            return [self._result(
                passed=False, url=target_url.rstrip("/") + login_path,
                evidence=(
                    f"Nonexistent user: {len(r1.content)} bytes; "
                    f"'admin': {len(r2.content)} bytes (difference: {len_diff} bytes)"
                ),
                detail=(
                    "The login endpoint returns significantly different response sizes for valid vs "
                    "invalid usernames. Even with a generic error message, response size differences "
                    "allow username enumeration."
                ),
                recommendation=(
                    "Pad responses or use a constant-time response path to ensure identical response "
                    "sizes regardless of username validity."
                ),
                severity="low", asvs_ref="ASVS 5.0 V2.2.1",
            )]

        return []


@registry.register(CheckCategory.AUTHN, "V2.2.2", "Brute-force protection absent")
class BruteForceProtectionCheck(Check):
    risk = "intrusive"
    """Check if the login endpoint rate-limits repeated failures.

    Makes at most 6 login POSTs (5 rate-limit probes + 1 final
    captcha/lockout-text probe). Does NOT perform an actual
    dictionary attack.
    """

    def run(self, client, target_url, session=None, discovery=None):
        login_path = _find_login_path(client, discovery)
        if not login_path:
            return []

        profile = wire_profile_of(client)
        responses = []
        for _ in range(5):
            try:
                resp = client.post(
                    login_path,
                    data={
                        "username": "admin",
                        # Fresh mint per attempt: distinct failing
                        # passwords, same complexity class as before.
                        "password": profile.mint("password"),
                    },
                )
                responses.append(resp.status_code)
            except requests.RequestException:
                # Transport failure mid-sequence: stop probing; the
                # client counts it for the degradation summary.
                break

        if len(responses) < 3:
            return []

        # 401 is the NORMAL invalid-credentials answer, never lockout
        # evidence — treating it as such made every login endpoint that
        # answers 401 per bad password structurally unflaggable.
        # 429/423 are explicit throttle/lock statuses; 403 counts only
        # when it APPEARS after repeated attempts (an escalation), not
        # when the endpoint answers 403 from the first request.
        hard_lockout_codes = {429, 423}
        has_lockout = any(code in hard_lockout_codes for code in responses)
        if not has_lockout and 403 not in responses[:2]:
            has_lockout = any(code == 403 for code in responses[2:])
        if all(code == 403 for code in responses):
            # Constant 403 (CSRF rejection / WAF): the probes never
            # reached credential validation, so no verdict either way.
            return []

        # Also check for captcha/lockout text in last response
        try:
            last = client.post(
                login_path,
                data={"username": "admin", "password": profile.mint("password")},
            )
        except requests.RequestException:
            last = None
        lockout_text = last is not None and any(
            kw in last.text.lower()
            for kw in ("locked", "captcha", "too many", "rate limit", "blocked")
        )

        if not has_lockout and not lockout_text:
            return [self._result(
                passed=False, url=target_url.rstrip("/") + login_path,
                evidence=(
                    f"5 consecutive failed logins returned: {responses}. "
                    "No lockout, CAPTCHA, or rate-limit response detected."
                ),
                detail=(
                    "The login endpoint does not appear to implement brute-force protection. "
                    "An attacker can attempt unlimited password guesses without triggering "
                    "any lockout or rate-limiting mechanism."
                ),
                recommendation=(
                    "Implement account lockout after N consecutive failures (with unlock mechanism), "
                    "or CAPTCHA after N failures, or exponential back-off delays. "
                    "Also consider IP-based rate limiting as a complementary control."
                ),
                severity="high", asvs_ref="ASVS 5.0 V2.2.2",
            )]
        return []


@registry.register(CheckCategory.AUTHN, "V2.1.1", "Weak default credentials accepted")
class DefaultCredentialsCheck(Check):
    risk = "active"
    """Try a small set of well-known default credentials.

    Deliberately conservative -- at most 3 attempts against common combos.
    """

    _DEFAULTS = [
        ("admin", "admin"),
        ("admin", "password"),
        ("admin", ""),
    ]

    def run(self, client, target_url, session=None, discovery=None):
        login_path = _find_login_path(client, discovery)
        if not login_path:
            return []

        for username, password in self._DEFAULTS:
            pre_cookies = dict(client.get_cookies() or {})
            try:
                resp = client.post(
                    login_path,
                    data={"username": username, "password": password},
                )
            except requests.RequestException:
                # Transport-only swallow. A parse error or a raise in
                # finding construction below must PROPAGATE — the
                # scanner records a crashed check; swallowing it here
                # turned a CONFIRMED critical default-credential login
                # into a silent clean pass.
                continue
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(resp.content, "html.parser")
            still_on_login = bool(soup.find("input", {"type": "password"}))
            if still_on_login or resp.status_code not in (200, 302):
                continue

            # "No password field on the final page" is not login
            # proof (a failed login that redirects to any form-less
            # page passes it). A critical claim needs positive
            # session evidence: the server granted/changed a session
            # cookie AND the login page no longer offers the form.
            post_cookies = dict(client.get_cookies() or {})
            session_granted = any(
                pre_cookies.get(name) != value
                for name, value in post_cookies.items()
            )
            if not session_granted:
                continue
            try:
                verify = client.get(login_path)
            except requests.RequestException:
                continue
            verify_soup = BeautifulSoup(verify.content, "html.parser")
            if verify_soup.find("input", {"type": "password"}):
                continue

            return [self._result(
                    passed=False, url=target_url.rstrip("/") + login_path,
                    evidence=(
                        f"Login succeeded with username='{username}' "
                        f"password='{password}' (session cookie granted; "
                        "login form no longer offered)"
                    ),
                    detail=(
                        f"Default credentials '{username}'/'{password}' were accepted. "
                        "This allows immediate, unauthenticated access to the application."
                    ),
                    recommendation=(
                        "Remove or change all default credentials before deploying to production. "
                        "Force a password change on first login for any default accounts."
                    ),
                    severity="critical", asvs_ref="ASVS 5.0 V2.1.1",
                )]
        return []


def _find_login_path(client, discovery: dict | None) -> str | None:
    """Return a likely login path from discovery data or by probing common paths."""
    if discovery:
        for form in discovery.get("forms", []):
            action = form.get("action", "")
            if any(kw in action.lower() for kw in ("login", "signin", "auth", "session")):
                from urllib.parse import urlparse
                return urlparse(action).path or "/"
        for url in discovery.get("urls", []):
            from urllib.parse import urlparse
            path = urlparse(url).path
            if any(kw in path.lower() for kw in ("/login", "/signin", "/auth")):
                return path

    candidates = ["/login", "/signin", "/auth/login", "/user/login",
                  "/account/login", "/api/login", "/api/auth/login"]
    for path in candidates:
        try:
            resp = client.get(path)
        except requests.RequestException:
            # Transport failure on one candidate: try the next; the
            # client counts it for the degradation summary. Parse
            # errors propagate to the scanner's crashed-check record.
            continue
        if resp.status_code in (200, 302):
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(resp.content, "html.parser")
            if soup.find("input", {"type": "password"}):
                return path
    return None
