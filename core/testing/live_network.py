"""Direct-egress reachability probe for live-network integration tests.

The root conftest's hermetic egress fixture scrubs the operator's proxy
variables from every test environment, so tests that genuinely hit the
network reach their backend only over DIRECT egress. On proxy-only
hosts that connect cannot succeed, and without a guard the affected
tests either fail loudly after the HTTP stack's multi-minute retry
budget or — worse — pass vacuously when the asserted outcome is
indistinguishable from a network failure. This probe lets such tests
skip immediately with an actionable reason instead.

Two-direction rationale:

* do NOT soften this into an xfail or an auto-pass — CI runners have
  direct egress, so the live contracts still run (and still gate)
  where they are measurable;
* do NOT route the probe through proxy variables — the test's own
  HTTP stack runs post-scrub, so a proxied probe would claim a
  reachability the test does not have.
"""

from __future__ import annotations

import socket


def direct_egress_skip_reason(
    host: str, port: int = 443, *, timeout_s: float = 5.0,
) -> str | None:
    """Reason to skip a live-network test, or ``None`` when *host* is
    directly reachable.

    A single bounded TCP connect (default 5s) — cheap enough to run
    per-test, and it caps the no-network cost at seconds where the
    HTTP retry loops would burn minutes before surfacing ``Errno 101``.
    DNS failures (``socket.gaierror``) are ``OSError`` subclasses and
    take the same skip path.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout_s):
            return None
    except OSError as exc:
        return (
            f"live-network test needs direct egress to {host}:{port} "
            f"(the hermetic env scrub removes operator proxy routing) "
            f"but the connect failed: {exc!r}. Run from a host with "
            f"direct egress to exercise the live contract."
        )
