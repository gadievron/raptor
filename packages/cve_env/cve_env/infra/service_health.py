"""Service-health probes for the cve-env doctor.

The framework (``HealthResult``/``as_row``/``timed_get``/
``render_table``/``has_critical_failure``) lives in
:mod:`core.http.service_health`; this module owns only the cve-env
probe set and its critical-name registry. The sibling probe set is
``cve_diff/infra/service_health.py`` (same substrate, different
probes).

For each external service the bench depends on, a fast (≤10s) probe that:

* Confirms the service is reachable
* Measures round-trip latency
* Reads any rate-limit headers if the service exposes them
* Returns a structured ``HealthResult`` for tabular display

Used by:

* ``cve-env doctor`` CLI command — manual health check at any time;
  bench preflights consume :func:`has_critical_failure` the same way
  (fail-fast on critical service outage, warn on non-critical).

Probes are deliberately small/cheap so they can run as a pre-flight without
delaying the main work. Each probe returns within the substrate's
``DEFAULT_TIMEOUT_S`` (10s) regardless of network state — a hung service
surfaces as ``ok=False, detail="timeout"`` rather than blocking.

Notes:

* No ``probe_anthropic`` (cve-env uses Claude Code session auth, not API key).
* ``probe_docker_hub`` + ``probe_quay`` + ``probe_ghcr`` + ``probe_mcr``
  cover the alt registries cve-env's ``image_resolve`` probes.
* Reads existing ``docker login`` state from ``~/.docker/config.json``.
"""

from __future__ import annotations

import os
import socket
import time
from pathlib import Path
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
from core.json import load_json

if TYPE_CHECKING:
    from core.http import Response
    from core.http.urllib_backend import UrllibClient

_DOCKER_TIMEOUT_S = 30.0  # docker manifest inspect is slow even cache-warm


def _client() -> UrllibClient:
    """Shared cached core.http client under the doctor's user agent
    (constructor snapshots the operator proxy env — probes must answer
    for the network path real fetches use; see
    :func:`core.http.service_health.get_client`)."""
    return get_client("cve-env-doctor/0.1")


def _timed_get(
    url: str, headers: dict[str, str] | None = None
) -> tuple[float, Response | None, str]:
    """Single-shot timed GET through this module's client (the test
    patch point). Shape and policy — ``(latency_ms, response, error)``,
    ``retries=0``, ``raise_on_status=False`` — are
    :func:`core.http.service_health.timed_get`'s."""
    return timed_get(_client(), url, headers)


def probe_dns() -> HealthResult:
    """Canary: 'is the network up at all?'"""
    start = time.monotonic()
    try:
        socket.gethostbyname("api.osv.dev")
    except socket.gaierror as exc:
        return HealthResult(
            "DNS resolution",
            ok=False,
            latency_ms=(time.monotonic() - start) * 1000.0,
            detail=f"resolve failure: {exc}",
        )
    return HealthResult(
        "DNS resolution",
        ok=True,
        latency_ms=(time.monotonic() - start) * 1000.0,
        detail="ok",
    )


def probe_nvd() -> HealthResult:
    """NVD: empirically returns 429 with Cloudflare 1015 after ~8 anon bursts.

    With ``NVD_API_KEY`` env var → ``apiKey`` header → 50 req/30s tier.
    """
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    headers = {"apiKey": api_key} if api_key else {}
    latency, resp, err = _timed_get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2014-0160",
        headers=headers,
    )
    if err:
        return HealthResult(
            "NVD API", ok=False, latency_ms=latency, detail=f"network: {err}"
        )
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        rl_note = ""
        if resp is not None and resp.status_code == 429:
            rl_note = (
                "no API key — rate-limited (5 req/30s)"
                if not api_key
                else "rate-limited even with API key"
            )
        return HealthResult(
            "NVD API",
            ok=False,
            latency_ms=latency,
            detail=f"http {code}",
            rate_limit=rl_note,
        )
    rl = "with API key (50 req/30s)" if api_key else "no API key (5 req/30s — slow)"
    return HealthResult(
        "NVD API", ok=True, latency_ms=latency, detail="ok", rate_limit=rl
    )


def probe_osv() -> HealthResult:
    """OSV.dev: free, no auth, used as fallback when NVD throttles."""
    latency, resp, err = _timed_get("https://api.osv.dev/v1/vulns/CVE-2014-0160")
    if err:
        return HealthResult(
            "OSV API", ok=False, latency_ms=latency, detail=f"network: {err}"
        )
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult(
            "OSV API", ok=False, latency_ms=latency, detail=f"http {code}"
        )
    return HealthResult("OSV API", ok=True, latency_ms=latency, detail="ok")


def _resolve_github_token_for_probe() -> str:
    """Inline copy of resolve_github_token's logic — but we don't import it
    here to avoid pulling tools/* into the infra layer.

    SIBLINGS (a fix here usually applies there):
    ``cve_env/tools/github_fetch.py::resolve_github_token`` and
    ``cve_diff/infra/service_health.py::probe_github`` — all three fork
    ``gh auth token`` and must do it with a sanitised env (an inherited
    HTTPS_PROXY / loader pre-load var must not steer the token lookup).
    """
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token:
        return token
    # Uses run_with_timeout, which folds (FileNotFoundError,
    # TimeoutExpired, OSError) into outcome.returncode=None on transport
    # failure → "". The rc==0 path returns the token.
    from cve_env.utils.run import run_with_timeout
    from cve_env.utils.safe_env import safe_subprocess_env

    outcome = run_with_timeout(
        ["gh", "auth", "token"], timeout=2.0, env=safe_subprocess_env(),
    )
    if outcome.returncode == 0:
        return outcome.stdout.strip()
    return ""


def probe_github() -> HealthResult:
    """GitHub: reads x-ratelimit-* headers from the /rate_limit endpoint
    so we know the actual remaining/limit, not just whether we have a token."""
    token = _resolve_github_token_for_probe()
    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    latency, resp, err = _timed_get(
        "https://api.github.com/rate_limit", headers=headers
    )
    if err:
        return HealthResult(
            "GitHub API", ok=False, latency_ms=latency, detail=f"network: {err}"
        )
    if resp is None or resp.status_code != 200:
        code = resp.status_code if resp else "?"
        return HealthResult(
            "GitHub API", ok=False, latency_ms=latency, detail=f"http {code}"
        )
    try:
        data = resp.json()
    except (ValueError, HttpError):
        return HealthResult(
            "GitHub API", ok=True, latency_ms=latency, detail="ok (non-JSON)"
        )
    core = (data.get("resources") or {}).get("core") or {}
    remaining = core.get("remaining", "?")
    limit = core.get("limit", "?")
    auth_label = "authed" if token else "unauth"
    rl = f"{remaining}/{limit} core ({auth_label})"
    return HealthResult(
        "GitHub API", ok=True, latency_ms=latency, detail="ok", rate_limit=rl
    )


def _docker_authed() -> bool:
    """True iff ``~/.docker/config.json`` has any saved auth entries."""
    cfg = Path.home() / ".docker" / "config.json"
    if not cfg.is_file():
        return False
    # Local docker CLI config — warn-and-None on missing/corrupt/
    # oversize; the isinstance guard below turns None into False.
    data = load_json(cfg, max_bytes=8 * 1024 * 1024)
    auths = data.get("auths") if isinstance(data, dict) else None
    if not isinstance(auths, dict):
        return False
    # An entry counts only if it actually has an auth/identitytoken value.
    return any(
        isinstance(v, dict) and (v.get("auth") or v.get("identitytoken"))
        for v in auths.values()
    )


def _probe_docker_registry(name: str, ref: str, anon_note: str) -> HealthResult:
    """Generic ``docker manifest inspect`` probe for a registry."""
    # Uses run_with_timeout, which unifies FileNotFoundError ("docker CLI
    # not on PATH") and TimeoutExpired ("timeout after Ns") into
    # RunOutcome; the canonical "command_not_found:" stderr prefix
    # distinguishes the missing-binary case from a timeout.
    from core.container.proc import PROXY_ENV_VARS

    from cve_env.utils.run import run_with_timeout

    start = time.monotonic()
    # keep_env=PROXY_ENV_VARS: the real resolve path (core.container.
    # registry) passes the operator proxy vars through — without them the
    # probe fails as a transport error on proxy-only hosts while actual
    # pulls succeed, turning doctor/bench-preflight into a false critical.
    outcome = run_with_timeout(
        ["docker", "manifest", "inspect", ref],
        timeout=_DOCKER_TIMEOUT_S,
        keep_env=PROXY_ENV_VARS,
    )
    latency = (time.monotonic() - start) * 1000.0
    if outcome.returncode is None and outcome.stderr.startswith("command_not_found:"):
        return HealthResult(
            name,
            ok=False,
            latency_ms=latency,
            detail="docker CLI not on PATH",
        )
    if outcome.timed_out:
        return HealthResult(
            name,
            ok=False,
            latency_ms=latency,
            detail=f"timeout after {_DOCKER_TIMEOUT_S}s",
        )
    if outcome.returncode != 0:
        stderr = (outcome.stderr or "").strip()[:80]
        rl_note = ""
        sl = stderr.lower()
        if "toomanyrequests" in sl or "rate limit" in sl:
            rl_note = "rate-limited"
        return HealthResult(
            name, ok=False, latency_ms=latency, detail=stderr, rate_limit=rl_note
        )
    return HealthResult(
        name, ok=True, latency_ms=latency, detail="ok", rate_limit=anon_note
    )


def probe_docker_hub() -> HealthResult:
    if _docker_authed():
        return _probe_docker_registry(
            "Docker Hub", "alpine:3.19", "authed (200 pulls/6h or unlimited paid)"
        )
    return _probe_docker_registry("Docker Hub", "alpine:3.19", "anon (100 pulls/6h)")


def probe_quay() -> HealthResult:
    return _probe_docker_registry(
        "quay.io", "quay.io/centos/centos:stream9", "anon (unmetered for public)"
    )


def probe_ghcr() -> HealthResult:
    return _probe_docker_registry(
        "ghcr.io", "ghcr.io/linuxserver/nginx:latest", "anon (PAT raises limit)"
    )


def probe_mcr() -> HealthResult:
    return _probe_docker_registry(
        "mcr.microsoft.com",
        "mcr.microsoft.com/dotnet/runtime:8.0",
        "anon (no auth needed)",
    )


# Order matters: DNS first (everything else fails if DNS fails), then
# critical-path services, then nice-to-haves.
PROBES = (
    probe_dns,
    probe_nvd,
    probe_osv,
    probe_github,
    probe_docker_hub,
    probe_quay,
    probe_ghcr,
    probe_mcr,
)

# Services that are CRITICAL — bench can't run productively without them.
# OSV matters because it's the NVD fallback. Either of NVD/OSV being up is
# enough for grounding a CVE; but if BOTH fail, the bench will give_up
# immediately. We track them individually so the doctor can show which is healthy.
CRITICAL_NAMES = frozenset({"DNS resolution", "GitHub API", "Docker Hub"})


def run_all() -> list[HealthResult]:
    """Run every probe sequentially. Returns results in display order."""
    return run_probes(PROBES)


def render_table(results: list[HealthResult]) -> str:
    """Format results as a fixed-width table (shared renderer over the
    cve-env critical set; includes the NVD/OSV grounding-pair notes)."""
    return _render_table(results, critical_names=CRITICAL_NAMES)


def has_critical_failure(results: list[HealthResult]) -> bool:
    """True when a per-name critical service is down, OR when BOTH CVE
    grounding sources (NVD and OSV) are down — either alone is enough for
    grounding, but with neither the bench gives up on every CVE, so the
    pair is critical even though no single name is."""
    return _has_critical_failure(results, critical_names=CRITICAL_NAMES)
