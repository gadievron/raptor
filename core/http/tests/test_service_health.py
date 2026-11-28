"""Unit tests for the shared service-health substrate
(:mod:`core.http.service_health`) — the single home of the framework
the cve_diff / cve_env probe sets ride. Probe-specific behavior is
tested in those packages; here we pin the substrate's own contracts.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from core.http import HttpError, Response
from core.http.service_health import (
    HealthResult,
    get_client,
    has_critical_failure,
    render_table,
    run_probes,
    timed_get,
)

_CRITICAL = frozenset({"DNS resolution", "GitHub API"})


def _resp(status: int = 200, body: bytes = b"{}") -> Response:
    return Response(status=status, headers={}, body=body, url="https://x.example/")


class _FakeClient:
    """Scripted client double: one queued Response or exception per
    ``request`` call; records call kwargs."""

    def __init__(self, script: list[Any]) -> None:
        self.script = list(script)
        self.calls: list[dict[str, Any]] = []

    def request(self, method: str, url: str, **kw: Any) -> Response:
        self.calls.append({"method": method, "url": url, **kw})
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


# ── HealthResult.as_row ───────────────────────────────────────────────


def test_as_row_renders_status_latency_detail() -> None:
    row = HealthResult("OSV API", ok=True, latency_ms=320.5, detail="ok",
                       rate_limit="60/h").as_row()
    assert "✓" in row
    assert "OSV API" in row
    assert "321 ms" in row or "320 ms" in row  # rounding-tolerant
    assert "60/h" in row


def test_as_row_renders_failure() -> None:
    row = HealthResult("GitHub API", ok=False, latency_ms=10.0,
                       detail="http 503").as_row()
    assert "✗" in row
    assert "http 503" in row


def test_as_row_escapes_hostile_error_text() -> None:
    """``detail`` / ``rate_limit`` carry live-network error text — a
    proxied/MITM'd endpoint can put ANSI/OSC bytes there, and the row
    reaches the operator TTY. Escaped + bounded at the render."""
    row = HealthResult(
        "NVD API", ok=False, latency_ms=12.0,
        detail="\x1b]0;pwned\x07network: err\x1b[31m",
        rate_limit="x\x1b[0m" + "y" * 200,
    ).as_row()
    assert "\x1b" not in row
    assert "\x07" not in row
    assert "network" in row
    assert len(row) < 400


def test_health_result_is_frozen_with_slots() -> None:
    r = HealthResult("Foo", ok=True, latency_ms=1.0)
    with pytest.raises(AttributeError):
        r.ok = False  # type: ignore[misc]
    assert not hasattr(r, "__dict__")


# ── timed_get ─────────────────────────────────────────────────────────


def test_timed_get_success_returns_response_and_no_error() -> None:
    client = _FakeClient([_resp(200, body=json.dumps({"ok": True}).encode())])
    latency, resp, err = timed_get(client, "https://x.example/")
    assert err == ""
    assert resp is not None and resp.status_code == 200
    assert resp.json() == {"ok": True}
    assert latency >= 0


def test_timed_get_http_status_comes_back_as_response_not_error() -> None:
    """raise_on_status=False: an HTTP-level failure is a response with
    a status, distinct from a transport error."""
    client = _FakeClient([_resp(429)])
    _latency, resp, err = timed_get(client, "https://x.example/")
    assert err == ""
    assert resp is not None and resp.status_code == 429


def test_timed_get_transport_error_returns_bounded_error_string() -> None:
    client = _FakeClient([HttpError("connection refused " + "x" * 300)])
    _latency, resp, err = timed_get(client, "https://x.example/")
    assert resp is None
    assert "connection refused" in err
    assert len(err) <= 120  # table-cell bound


def test_timed_get_is_single_shot_and_non_raising() -> None:
    """A probe measures the service as it is right now: the client's
    transient-retry machinery must be off and status errors must not
    raise."""
    client = _FakeClient([_resp(200)])
    timed_get(client, "https://x.example/", {"apiKey": "k"})
    call = client.calls[0]
    assert call["retries"] == 0
    assert call["raise_on_status"] is False
    assert call["headers"] == {"apiKey": "k"}
    assert call["timeout"] == 10
    assert call["total_timeout"] == 10


# ── get_client ────────────────────────────────────────────────────────


def test_get_client_caches_per_user_agent() -> None:
    from core.http.urllib_backend import UrllibClient

    a1 = get_client("substrate-test-ua-a/0")
    a2 = get_client("substrate-test-ua-a/0")
    b = get_client("substrate-test-ua-b/0")
    assert isinstance(a1, UrllibClient)
    assert a1 is a2
    assert b is not a1


# ── run_probes ────────────────────────────────────────────────────────


def test_run_probes_preserves_display_order() -> None:
    probes = [
        lambda: HealthResult("first", ok=True, latency_ms=1.0),
        lambda: HealthResult("second", ok=False, latency_ms=2.0),
    ]
    results = run_probes(probes)
    assert [r.name for r in results] == ["first", "second"]


# ── render_table ──────────────────────────────────────────────────────


def test_render_table_all_ok() -> None:
    table = render_table(
        [
            HealthResult("DNS resolution", ok=True, latency_ms=1.0),
            HealthResult("NVD API", ok=True, latency_ms=1.0),
            HealthResult("OSV API", ok=True, latency_ms=1.0),
        ],
        critical_names=_CRITICAL,
    )
    assert "All probes passed." in table
    assert "CRITICAL" not in table


def test_render_table_flags_critical_failures() -> None:
    table = render_table(
        [
            HealthResult("DNS resolution", ok=False, latency_ms=1.0),
            HealthResult("OSV API", ok=True, latency_ms=1.0),
        ],
        critical_names=_CRITICAL,
    )
    assert "1 CRITICAL service(s) unhealthy: DNS resolution" in table
    assert "All probes passed." not in table


def test_render_table_noncritical_degraded_footer() -> None:
    table = render_table(
        [
            HealthResult("DNS resolution", ok=True, latency_ms=1.0),
            HealthResult("OSV API", ok=True, latency_ms=1.0),
            HealthResult("Debian tracker", ok=False, latency_ms=1.0),
        ],
        critical_names=_CRITICAL,
    )
    assert "Non-critical services degraded" in table
    assert "CRITICAL" not in table


def test_render_table_grounding_pair_both_down_warns() -> None:
    table = render_table(
        [
            HealthResult("NVD API", ok=False, latency_ms=1.0),
            HealthResult("OSV API", ok=False, latency_ms=1.0),
        ],
        critical_names=_CRITICAL,
    )
    assert "Both NVD and OSV are unhealthy" in table


def test_render_table_nvd_down_osv_up_notes_fallback() -> None:
    table = render_table(
        [
            HealthResult("NVD API", ok=False, latency_ms=1.0),
            HealthResult("OSV API", ok=True, latency_ms=1.0),
        ],
        critical_names=_CRITICAL,
    )
    assert "OSV fallback" in table
    assert "Both NVD and OSV" not in table


def test_render_table_grounding_warnings_are_presence_aware() -> None:
    """A probe set that never probes the NVD/OSV pair must not be
    warned about it (the old copies warned on absence)."""
    table = render_table(
        [HealthResult("DNS resolution", ok=True, latency_ms=1.0)],
        critical_names=_CRITICAL,
    )
    assert "NVD" not in table
    assert "All probes passed." in table


# ── has_critical_failure ──────────────────────────────────────────────


def test_has_critical_failure_per_name() -> None:
    assert has_critical_failure(
        [HealthResult("GitHub API", ok=False, latency_ms=1.0)],
        critical_names=_CRITICAL,
    )
    assert not has_critical_failure(
        [HealthResult("Debian tracker", ok=False, latency_ms=1.0)],
        critical_names=_CRITICAL,
    )
    assert not has_critical_failure([], critical_names=_CRITICAL)


def test_has_critical_failure_grounding_pair_rule() -> None:
    both_down = [
        HealthResult("NVD API", ok=False, latency_ms=1.0),
        HealthResult("OSV API", ok=False, latency_ms=1.0),
    ]
    assert has_critical_failure(both_down, critical_names=_CRITICAL)
    one_up = [
        HealthResult("NVD API", ok=False, latency_ms=1.0),
        HealthResult("OSV API", ok=True, latency_ms=1.0),
    ]
    assert not has_critical_failure(one_up, critical_names=_CRITICAL)


def test_has_critical_failure_pair_rule_is_presence_aware() -> None:
    """NVD down with OSV never probed is NOT the pair outage — only a
    probed-and-down pair trips the rule."""
    assert not has_critical_failure(
        [HealthResult("NVD API", ok=False, latency_ms=1.0)],
        critical_names=_CRITICAL,
    )
