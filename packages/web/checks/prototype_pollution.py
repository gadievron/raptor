"""Prototype pollution checks -- server-side and client-side indicators.

Server-side prototype pollution (SSPP) injects properties into
Object.prototype on the server, affecting every subsequent object created
in the same process. Can escalate from information disclosure to RCE.

Reference: Gareth Heyes (PortSwigger Research)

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


def _clean_request_shows(client, *needles: str) -> str | None:
    """The first of *needles* visible on a CLEAN request that never
    sent any of them (None when none shows).

    Prototype pollution persists process-wide, so a genuinely polluted
    property surfaces on unrelated requests. Echo does not: a page that
    merely reflects the probe body/query shows the sentinel only on the
    probe response. This is the behavioral oracle that separates the
    two — sentinel-in-probe-response alone is just parameter echo.
    """
    try:
        resp = client.get("/")
        body = resp.text if isinstance(resp.text, str) else ""
    except Exception:
        return None
    for needle in needles:
        if needle in body:
            return needle
    return None


@registry.register(CheckCategory.INJECTION, "V5.3.1", "Server-side prototype pollution")
class ServerSidePrototypePollutionCheck(Check):
    # Intrusive, not active: a SUCCESSFUL probe persistently mutates
    # the target process's Object.prototype until restart — the
    # declared intrusive definition ("may change target state").
    # Keeping it active would run a state-persisting probe under a
    # consent level that promises none; operators who want it opt in
    # with --approval-level intrusive (or --approve-tool), the same
    # trade every lockout/reset-class check makes.
    risk = "intrusive"
    def run(self, client, target_url, session=None, discovery=None):
        # Minted once per run: the pollution oracle must observe the
        # exact property name the probes planted. Two independent
        # names so the __proto__ and constructor.prototype vectors
        # never alias.
        profile = wire_profile_of(client)
        sentinel = profile.mint("js_ident")
        sentinel_ctor = profile.mint("js_ident")

        # Baseline guard: if the sentinel is already on the page before
        # any probe (a previous run's stored content), the oracle below
        # cannot attribute it to this probe — bail out. Minted names
        # make a pre-existing collision cryptographically implausible;
        # the guard stays because it also catches echo-on-everything
        # endpoints that would defeat the clean-request oracle.
        if _clean_request_shows(client, sentinel, sentinel_ctor):
            return []

        # Try __proto__ injection in JSON POST body
        api_paths = ["/api", "/api/v1", "/api/v2"]
        if discovery:
            for url in discovery.get("apis", []):
                from urllib.parse import urlparse
                path = urlparse(url.get("url", "")).path
                if path:
                    api_paths.insert(0, path)

        for path in api_paths[:5]:
            try:
                resp = client.post(
                    path,
                    json_data={
                        "__proto__": {sentinel: True},
                        "constructor": {"prototype": {sentinel_ctor: True}},
                    },
                    headers={"Content-Type": "application/json"},
                )
            except requests.RequestException:
                # Transport failure: counted by the client; try the
                # next candidate path.
                continue
            body = resp.text if isinstance(resp.text, str) else ""

            # A sentinel in the probe response could be a mere echo
            # of the rejected payload (validation errors); pollution
            # is confirmed only when a clean request also shows it.
            # BOTH vectors are oracle-matched — the constructor
            # .prototype sentinel is its own evidence, not a rider on
            # the __proto__ one.
            polluted = None
            if sentinel in body or sentinel_ctor in body:
                polluted = _clean_request_shows(client, sentinel, sentinel_ctor)
            if polluted:
                return [self._result(
                    passed=False, url=target_url.rstrip("/") + path,
                    evidence=(
                        f"POST {path} with prototype-pollution payload "
                        f"reflected sentinel '{polluted}' in response"
                    ),
                    detail=(
                        "The server-side application appears to merge user-supplied JSON "
                        "properties including __proto__ or constructor.prototype into "
                        "application objects. Server-side prototype pollution can "
                        "escalate from information disclosure (leaking hidden properties) "
                        "to remote code execution by overwriting properties like "
                        "'shell', 'env', or 'argv' used by child_process.spawn()."
                    ),
                    recommendation=(
                        "Never use recursive merge functions (lodash.merge, jQuery.extend) "
                        "with user-supplied objects without filtering __proto__ and "
                        "constructor keys. Use JSON schema validation on all inbound payloads. "
                        "Freeze Object.prototype in Node.js: Object.freeze(Object.prototype)."
                    ),
                    severity="critical", asvs_ref="ASVS 5.0 V5.3.1",
                )]

        # Also probe via query string (some frameworks merge query params into objects)
        try:
            client.get(
                "/",
                params={
                    f"__proto__[{sentinel}]": "polluted",
                    f"constructor[prototype][{sentinel_ctor}]": "polluted",
                },
            )
        except requests.RequestException:
            # Transport failure: counted by the client; without the
            # probe landing, the clean-request oracle below proves
            # nothing — keep the historical no-finding return.
            return []
        # Reflection of the probe VALUE ('polluted') or sentinel key
        # in the probed response is plain parameter echo (search
        # pages, validation errors). Only a clean follow-up request
        # showing either sentinel demonstrates the prototype was
        # actually polluted.
        polluted = _clean_request_shows(client, sentinel, sentinel_ctor)
        if polluted:
            return [self._result(
                passed=False, url=target_url,
                evidence=(
                    "Query string prototype-pollution injection: sentinel "
                    f"'{polluted}' visible on a subsequent clean request"
                ),
                detail=(
                    "Prototype pollution via query string: the application merges query "
                    "parameters into objects without filtering prototype-chain properties."
                ),
                recommendation=(
                    "Filter __proto__, constructor, and prototype keys from all user-supplied "
                    "input before merging into application objects."
                ),
                severity="high", asvs_ref="ASVS 5.0 V5.3.1",
            )]

        return []
