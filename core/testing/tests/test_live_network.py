"""``direct_egress_skip_reason``: reachable → None, unreachable → reason.

Pins both directions of the live-network guard so a future edit can
neither turn the probe into an always-skip (which would silently gate
the live contracts off CI's direct-egress runners) nor an always-pass
(which would hand proxied hosts back the multi-minute retry burns and
the vacuous-pass hazard the guard exists to remove).
"""

from __future__ import annotations

import socket

from core.testing.live_network import direct_egress_skip_reason


def test_reachable_host_returns_none() -> None:
    with socket.create_server(("127.0.0.1", 0)) as server:
        host, port = server.getsockname()
        assert direct_egress_skip_reason(host, port, timeout_s=2.0) is None


def test_unreachable_port_returns_actionable_reason() -> None:
    # Bind-then-close: the port is guaranteed assignable yet refuses
    # the probe's connect immediately (no timeout wait on loopback).
    server = socket.create_server(("127.0.0.1", 0))
    host, port = server.getsockname()
    server.close()
    reason = direct_egress_skip_reason(host, port, timeout_s=2.0)
    assert reason is not None
    assert f"{host}:{port}" in reason
    assert "direct egress" in reason
