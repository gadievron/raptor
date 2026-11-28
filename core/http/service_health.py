"""Shared substrate for service-health probe sets.

``cve_diff/infra/service_health.py`` and
``cve_env/infra/service_health.py`` each carried a full copy of this
framework (result row, timed GET, table rendering, critical-failure
policy) and the copies drifted structurally — different ``_timed_get``
return shapes, different client caching, ``slots`` on one dataclass
only, and the NVD/OSV grounding-pair rule present on one side.
Single home now.

Division of labour:

* A probe-set module owns its probe functions, their order (DNS first
  — everything else fails if DNS fails), and which service names are
  critical for its workload (``critical_names``).
* This substrate owns the result row shape and its terminal-relay
  sanitisation, the single-shot HTTP timing wrapper, the client
  cache, table rendering, and the NVD/OSV grounding-pair policy
  (presence-aware, so probe sets that never probe the pair are
  unaffected).
"""

from __future__ import annotations

import functools
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from core.http import HttpError
from core.security.log_sanitisation import sanitise_for_terminal

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable

    from core.http import Response
    from core.http.urllib_backend import UrllibClient

#: Default per-probe budget. 10s: long enough that a slow-but-alive
#: service behind the operator proxy still answers (a throttled 429 /
#: error page can take seconds); short enough that a full probe sweep
#: stays a pre-flight, not a run phase of its own.
DEFAULT_TIMEOUT_S = 10.0

#: Either of these suffices to ground a CVE, so neither name need be
#: individually critical — but the PAIR being down is fatal for a
#: CVE-grounded workload (no grounding source at all). The rules below
#: are presence-aware: result lists that probed neither name are
#: unaffected.
GROUNDING_PAIR = ("NVD API", "OSV API")


@dataclass(frozen=True, slots=True)
class HealthResult:
    name: str
    ok: bool
    latency_ms: float
    detail: str = ""
    rate_limit: str = ""  # human-readable hint if available

    def as_row(self) -> str:
        status = "✓" if self.ok else "✗"
        latency = f"{self.latency_ms:>6.0f} ms" if self.latency_ms < 99999 else "  --"
        # ``detail`` / ``rate_limit`` carry live-network error text
        # (HttpError bodies, response header hints): a proxied or
        # MITM'd endpoint can put ANSI/OSC bytes there, and this row
        # reaches the operator TTY through the registered CLI writers.
        # Escape + bound at the render (the old bare [:60] slice
        # bounded length but relayed escape bytes verbatim).
        detail = sanitise_for_terminal(self.detail, max_len=60)
        rl = (f" [{sanitise_for_terminal(self.rate_limit, max_len=40)}]"
              if self.rate_limit else "")
        return f"  {status}  {self.name:<22} {latency}  {detail}{rl}"


@functools.lru_cache(maxsize=None)
def get_client(user_agent: str) -> UrllibClient:
    """Lazy, cached core.http client for a probe set's user agent.

    The constructor snapshots the operator proxy env — probes must
    answer for the network path real fetches use (a pre-integration
    requests-based path disabled proxies, so on proxy-only hosts every
    HTTP probe failed while the actual tools could have worked).
    Unbounded cache by design: one entry per probe-set user-agent
    string, a handful process-wide.
    """
    from core.http.urllib_backend import UrllibClient

    return UrllibClient(user_agent=user_agent)


def timed_get(
    client: Any,
    url: str,
    headers: dict[str, str] | None = None,
    *,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> tuple[float, Response | None, str]:
    """Single-shot timed GET: returns ``(latency_ms, response, error)``.

    Exactly one of response/error is filled. The response is a
    :class:`core.http.Response` (``status_code`` / ``json()``
    requests-compat surface). ``retries=0`` — a probe measures the
    service as it is right now, not after backoff — and
    ``raise_on_status=False`` so HTTP-level failures come back as a
    response with a status, distinct from transport errors. The error
    string is bounded (it feeds a table cell, not a log file).
    """
    start = time.monotonic()
    try:
        resp = client.request(
            "GET",
            url,
            headers=headers or None,
            timeout=int(timeout_s),
            total_timeout=int(timeout_s),
            retries=0,
            raise_on_status=False,
        )
        return ((time.monotonic() - start) * 1000.0, resp, "")
    except HttpError as exc:
        return ((time.monotonic() - start) * 1000.0, None, str(exc)[:120])


def run_probes(probes: Iterable[Callable[[], HealthResult]]) -> list[HealthResult]:
    """Run every probe sequentially. Returns results in display order."""
    return [probe() for probe in probes]


def _grounding_state(results: list[HealthResult]) -> tuple[bool, bool, bool, bool]:
    """``(nvd_seen, osv_seen, nvd_ok, osv_ok)`` for the grounding pair."""
    nvd_name, osv_name = GROUNDING_PAIR
    nvd_rows = [r for r in results if r.name == nvd_name]
    osv_rows = [r for r in results if r.name == osv_name]
    return (
        bool(nvd_rows),
        bool(osv_rows),
        any(r.ok for r in nvd_rows),
        any(r.ok for r in osv_rows),
    )


def render_table(
    results: list[HealthResult], *, critical_names: frozenset[str]
) -> str:
    """Format results as a fixed-width table for terminal display."""
    lines = ["", "Service health probes:", ""]
    lines.extend(r.as_row() for r in results)
    lines.append("")
    failing_critical = [
        r.name for r in results if not r.ok and r.name in critical_names
    ]
    nvd_seen, osv_seen, nvd_ok, osv_ok = _grounding_state(results)
    if failing_critical:
        lines.append(
            f"⚠ {len(failing_critical)} CRITICAL service(s) unhealthy: "
            f"{', '.join(failing_critical)}. Bench will likely fail."
        )
    if nvd_seen and osv_seen and not nvd_ok and not osv_ok:
        lines.append(
            "⚠ Both NVD and OSV are unhealthy. Agent has no working "
            "CVE-grounding source."
        )
    elif nvd_seen and not nvd_ok and osv_ok:
        lines.append(
            "ⓘ NVD throttled/unavailable — OSV fallback will pick up the slack."
        )
    if not failing_critical and all(r.ok for r in results):
        lines.append("All probes passed.")
    elif not failing_critical:
        lines.append(
            "Non-critical services degraded; bench can still run with "
            "reduced data sources."
        )
    return "\n".join(lines)


def has_critical_failure(
    results: list[HealthResult], *, critical_names: frozenset[str]
) -> bool:
    """True when a per-name critical service is down, OR when BOTH CVE
    grounding sources (NVD and OSV) were probed and are down — either
    alone is enough for grounding, but with neither the workload gives
    up on every CVE, so the pair is critical even when no single name
    is."""
    if any(not r.ok and r.name in critical_names for r in results):
        return True
    nvd_seen, osv_seen, nvd_ok, osv_ok = _grounding_state(results)
    return nvd_seen and osv_seen and not nvd_ok and not osv_ok


__all__ = [
    "DEFAULT_TIMEOUT_S",
    "GROUNDING_PAIR",
    "HealthResult",
    "get_client",
    "has_critical_failure",
    "render_table",
    "run_probes",
    "timed_get",
]
