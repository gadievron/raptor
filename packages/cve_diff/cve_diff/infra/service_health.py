"""Service health probes for the cve-diff pipeline.

The framework (``HealthResult``/``as_row``/``timed_get``/
``render_table``/``has_critical_failure``) lives in
:mod:`core.http.service_health`; this module owns only the cve-diff
probe set and its critical-name registry. The sibling probe set is
``cve_env/infra/service_health.py`` (same substrate, different
probes).

For each external service the pipeline depends on, a fast (≤ 10s)
probe that:
  - Confirms the service is reachable
  - Measures round-trip latency
  - Reads any rate-limit headers if the service exposes them
  - Returns a structured ``HealthResult`` for tabular display

Used by:
  - ``cve-diff health`` CLI command (manual run)
  - ``cve-diff bench --health-check`` pre-flight (optional)

Probes are deliberately small/cheap so they can run as a pre-flight
without delaying the main work. Each probe returns within ``timeout_s``
(default 10s) regardless of network state — a hung service surfaces as
``ok=False, detail="timeout"`` rather than blocking.
"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import time
from typing import TYPE_CHECKING

from core.http import HttpError
from core.http.service_health import (
    HealthResult,
    get_client,
    has_critical_failure as _has_critical_failure,
    render_table as _render_table,
    run_probes,
    timed_get,
)

if TYPE_CHECKING:
    from core.http import Response
    from core.http.urllib_backend import UrllibClient

_TIMEOUT_S = 10


def _client() -> UrllibClient:
    """Shared cached core.http client under the health probes' user
    agent (constructor snapshots the operator proxy env — probes must
    answer for the network path real fetches use; see
    :func:`core.http.service_health.get_client`)."""
    return get_client("cve-diff-health/0.1")


def _timed_get(
    url: str, headers: dict[str, str] | None = None
) -> tuple[float, Response | None, str]:
    """Single-shot timed GET through this module's client (the test
    patch point). Shape and policy — ``(latency_ms, response, error)``,
    ``retries=0``, ``raise_on_status=False`` — are
    :func:`core.http.service_health.timed_get`'s."""
    return timed_get(_client(), url, headers)


def _health_model() -> str:
    """Current default Anthropic model from the shared model registry."""
    try:
        from core.llm.model_data import PROVIDER_DEFAULT_MODELS
        return PROVIDER_DEFAULT_MODELS.get("anthropic", "claude-sonnet-4-6")
    except Exception:
        return "claude-sonnet-4-6"


def probe_anthropic() -> HealthResult:
    """Anthropic: 1-token message to prove reachability.

    Skips when no auth is available — accepts either ``ANTHROPIC_API_KEY``
    or the dispatcher route (``RAPTOR_LLM_SOCKET`` set) as a valid
    auth path, matching the resolution in :mod:`cve_diff.llm.auth`.
    Other providers (Gemini, OpenAI, ...) are not probed here yet —
    when an operator runs cve-diff with ``--model gemini-2.5-pro``
    and no Anthropic auth, the agent loop's resolver picks Gemini
    cleanly; this health probe is informational, not gating.
    """
    from core.llm.litellm_migration import COMMAND, migration_required
    if migration_required() is not None:
        return HealthResult(
            "Anthropic API", False, 0,
            detail=f"an old LiteLLM config has to be checked or migrated: {COMMAND}")
    # When the operator's configured primary model routes to another
    # provider entirely (models.json / env autodetect — see
    # cve_diff.llm.auth.default_model_id), Anthropic is NOT on this
    # run's critical path: report the probe as informational-ok rather
    # than failing the health check for a credential the run won't use.
    default_m = ""
    try:
        from core.security.llm_family import provider_of

        from cve_diff.llm.auth import default_model_id
        default_m = default_model_id()
        default_provider = provider_of(default_m) or "anthropic"
    except Exception:  # noqa: BLE001 — resolution trouble → historical behaviour
        default_provider = "anthropic"
    if default_provider not in ("anthropic", "claudecode"):
        return HealthResult(
            "Anthropic API", True, 0,
            detail=(
                f"skipped — default model {default_m} routes to "
                f"{default_provider}; that provider is exercised at "
                f"first pipeline call"
            ),
        )

    api_key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    # Both first-party spellings authenticate the SDK route (member
    # sites of core.security.credential_env.ANTHROPIC_FIRST_PARTY_AUTH_VARS;
    # CLAUDE_CODE_OAUTH_TOKEN is excluded — the SDK does not read it).
    # A bearer-token-only operator must not see a false "not set".
    auth_token = os.environ.get("ANTHROPIC_AUTH_TOKEN", "").strip()
    via_dispatcher = bool(os.environ.get("RAPTOR_LLM_SOCKET"))
    if not api_key and not auth_token and not via_dispatcher:
        # Phrasing keeps the historical "ANTHROPIC_API_KEY not set"
        # substring so existing test fixtures + scripts grepping for
        # it still match; the credential-isolation hint is appended
        # so operators with a dispatcher know the alternative.
        return HealthResult(
            "Anthropic API", False, 0,
            detail=(
                "ANTHROPIC_API_KEY not set (or run with "
                "RAPTOR_LLM_SOCKET for credential-isolation dispatcher)"
            ),
        )
    if not api_key and auth_token:
        # Bearer-token auth uses a different header scheme than the
        # x-api-key ping below; report configured-but-unprobed rather
        # than a false "not set".
        return HealthResult(
            "Anthropic API", True, 0,
            detail="auth via ANTHROPIC_AUTH_TOKEN (bearer; not pinged)",
        )
    if not api_key:
        # Dispatcher route — the API call would succeed via
        # dispatcher-injected headers, but we can't probe upstream
        # from this layer without setting up an httpx UDS client.
        # Surface as healthy + dispatcher-noted so operators see
        # auth is wired up.
        return HealthResult(
            "Anthropic API", True, 0,
            detail="auth via credential-isolation dispatcher",
        )
    start = time.monotonic()
    body = json.dumps({"model": _health_model(), "max_tokens": 1,
                       "messages": [{"role": "user", "content": "x"}]}).encode()
    try:
        _client().request(
            "POST", "https://api.anthropic.com/v1/messages",
            body=body,
            headers={
                "x-api-key": api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            timeout=_TIMEOUT_S, retries=0,
        )
    except HttpError as exc:
        latency = (time.monotonic() - start) * 1000.0
        status = exc.status or 0
        if status == 401:
            return HealthResult("Anthropic API", False, latency, detail="auth (401)")
        if status == 529:
            return HealthResult("Anthropic API", False, latency, detail="overloaded (529)")
        if status == 429:
            return HealthResult("Anthropic API", False, latency,
                                detail="rate-limited (429)",
                                rate_limit=str(exc.retry_after or ""))
        return HealthResult("Anthropic API", False, latency,
                            detail=f"network: {str(exc)[:80]}")
    latency = (time.monotonic() - start) * 1000.0
    return HealthResult("Anthropic API", True, latency, detail="ok (1-token ping)")


def probe_nvd() -> HealthResult:
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    latency, resp, err = _timed_get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2016-5195",
        headers=headers,
    )
    if err:
        return HealthResult("NVD API", False, latency, detail=f"network: {err}")
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult("NVD API", False, latency, detail=f"http {code}")
    rl = "with API key (50 req/30s)" if api_key else "no API key (5 req/30s — slow)"
    return HealthResult("NVD API", True, latency, detail="ok", rate_limit=rl)


def probe_osv() -> HealthResult:
    latency, resp, err = _timed_get(
        "https://api.osv.dev/v1/vulns/CVE-2016-5195"
    )
    if err:
        return HealthResult("OSV API", False, latency, detail=f"network: {err}")
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult("OSV API", False, latency, detail=f"http {code}")
    return HealthResult("OSV API", True, latency, detail="ok")


def probe_github() -> HealthResult:
    # SIBLINGS (a fix here usually applies there):
    # cve_env/tools/github_fetch.py::resolve_github_token and
    # cve_env/infra/service_health.py::_resolve_github_token_for_probe —
    # all three fork `gh auth token` with a sanitised env.
    # `gh auth token` returns non-zero with an empty stdout when the user
    # isn't logged in (no exception raised). The previous code only fell
    # back to $GITHUB_TOKEN on exec failure (TimeoutExpired/FileNotFoundError),
    # so a logged-out gh would shadow a perfectly good env-var token and
    # the probe would report "(unauth)" despite credentials being present.
    # Fall back whenever gh's stdout is empty for any reason.
    token = ""
    try:
        # `env=` to a stripped environment so the gh subprocess
        # doesn't inherit the parent's full env. Pre-fix the bare
        # subprocess carried LD_PRELOAD / LD_LIBRARY_PATH /
        # PYTHONPATH / etc. through to the gh binary — gh is a Go
        # binary that respects GODEBUG and a few other env vars,
        # AND the dynamic loader's pre-load vars apply regardless of
        # gh being statically linked or not (the loader inspects
        # the env BEFORE any binary code runs). Pass GITHUB_TOKEN
        # explicitly through the safe env so gh can find the
        # operator's token.
        from core.config import RaptorConfig
        gh_env = RaptorConfig.get_safe_env()
        if "GITHUB_TOKEN" in os.environ:
            gh_env["GITHUB_TOKEN"] = os.environ["GITHUB_TOKEN"]
        out = subprocess.run(
            ["gh", "auth", "token"],
            capture_output=True, text=True,
            timeout=2.0, env=gh_env,
        )
        token = (out.stdout or "").strip()
    except (subprocess.TimeoutExpired, FileNotFoundError):
        pass
    if not token:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
    headers = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    latency, resp, err = _timed_get(
        "https://api.github.com/rate_limit",
        headers=headers,
    )
    if err:
        return HealthResult("GitHub API", False, latency, detail=f"network: {err}")
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult("GitHub API", False, latency, detail=f"http {code}")
    try:
        body = resp.json()
    except HttpError:
        body = None  # non-JSON body — rate-limit hint degrades to "?"
    data = body if isinstance(body, dict) else {}
    core = (data.get("resources") or {}).get("core") or {}
    remaining = core.get("remaining", "?")
    limit = core.get("limit", "?")
    rl = f"{remaining}/{limit} core remaining" + (" (authed)" if token else " (unauth)")
    return HealthResult("GitHub API", True, latency, detail="ok", rate_limit=rl)


def probe_debian() -> HealthResult:
    latency, resp, err = _timed_get(
        "https://security-tracker.debian.org/tracker/CVE-2016-5195",
    )
    if err:
        return HealthResult("Debian tracker", False, latency, detail=f"network: {err}")
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult("Debian tracker", False, latency, detail=f"http {code}")
    return HealthResult("Debian tracker", True, latency, detail="ok")


def probe_ubuntu() -> HealthResult:
    latency, resp, err = _timed_get(
        "https://ubuntu.com/security/cves.json?q=CVE-2016-5195",
    )
    if err:
        return HealthResult("Ubuntu tracker", False, latency, detail=f"network: {err}")
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult("Ubuntu tracker", False, latency, detail=f"http {code}")
    return HealthResult("Ubuntu tracker", True, latency, detail="ok")


def probe_redhat() -> HealthResult:
    latency, resp, err = _timed_get(
        "https://access.redhat.com/hydra/rest/securitydata/cve/CVE-2016-5195.json",
    )
    if err:
        return HealthResult("Red Hat tracker", False, latency, detail=f"network: {err}")
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult("Red Hat tracker", False, latency, detail=f"http {code}")
    return HealthResult("Red Hat tracker", True, latency, detail="ok")


def probe_dns() -> HealthResult:
    """A canary for 'is the network up at all?'"""
    start = time.monotonic()
    try:
        socket.gethostbyname("api.osv.dev")
    except socket.gaierror as exc:
        return HealthResult("DNS resolution", False,
                            (time.monotonic() - start) * 1000.0,
                            detail=f"resolve failure: {exc}")
    return HealthResult("DNS resolution", True,
                        (time.monotonic() - start) * 1000.0,
                        detail="ok")


# Order matters: DNS first (everything else fails if DNS fails), then
# critical-path services (Anthropic, OSV, GitHub), then the
# nice-to-haves (NVD, distros).
PROBES = (
    probe_dns,
    probe_anthropic,
    probe_osv,
    probe_github,
    probe_nvd,
    probe_debian,
    probe_ubuntu,
    probe_redhat,
)

# Services that are CRITICAL — bench can't run productively without them.
CRITICAL_NAMES = frozenset({"DNS resolution", "Anthropic API", "OSV API", "GitHub API"})


def run_all() -> list[HealthResult]:
    """Run every probe sequentially. Returns results in display order."""
    return run_probes(PROBES)


def render_table(results: list[HealthResult]) -> str:
    """Format results as a fixed-width table (shared renderer over the
    cve-diff critical set; includes the NVD/OSV grounding-pair notes)."""
    return _render_table(results, critical_names=CRITICAL_NAMES)


def has_critical_failure(results: list[HealthResult]) -> bool:
    """True on any per-name critical outage; the substrate also treats
    the NVD+OSV pair being down as critical (here OSV alone is already
    critical, so the pair rule adds no extra trips for this probe set)."""
    return _has_critical_failure(results, critical_names=CRITICAL_NAMES)
