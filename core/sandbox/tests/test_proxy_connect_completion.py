"""Client and upstream completion failures produce truthful HTTP and event results."""

import asyncio
import json

import pytest

from core.sandbox import proxy as proxy_mod, egress_summary
from core.testing.module_bindings import mock_module_attribute
from core.sandbox.tests.test_proxy_connection_ownership import proxy as proxy, run, sockets


BAD_RESPONSES = [
    (b"HTTP/1.1 200 OK\r\n", "missing-terminator"),
    (b"HTTP/1.1 200 OK\r\nX: partial", "truncated-header"),
    (b"WRONG 200 OK\r\n\r\n", "wrong-protocol"),
    (b"HTTP/1.1 200 OK\r\nX: \x00\r\n\r\n", "header-control"),
    (b"HTTP/1.1 200 OK\r\nmissing-colon\r\n\r\n", "malformed-header"),
    (b"HTTP/1.1 200 " + b"x" * 5000 + b"\r\n\r\n", "status-line-cap"),
    (b"HTTP/1.1 200 OK\r\nX: " + b"x" * 5000 + b"\r\n\r\n", "header-line-cap"),
    (b"HTTP/1.1 200 OK\r\n" + b"X: a\r\n" * 101 + b"\r\n", "header-count-cap"),
    (b"HTTP/1.1 200 OK\r\n" + (b"X: " + b"x" * 1000 + b"\r\n") * 17 + b"\r\n", "header-byte-cap"),
    (b"HTTP/1.1 407 owned\r\n\r\n", "non-success-control"),
]


@pytest.mark.parametrize("response", [pytest.param(data, id=name) for data, name in BAD_RESPONSES])
def test_invalid_upstream_response_is_502_failed_and_closed(proxy, monkeypatch, tmp_path, response):
    async def scenario():
        async with sockets() as dial:
            backend = await dial()
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            async def vetted(*args, **kwargs):
                return None, "screened"
            monkeypatch.setattr(proxy, "_vet_upstream_target", vetted)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\n\r\n")
            reader.feed_eof()
            backend[3].write(response)
            await backend[3].drain()
            backend[3].write_eof()
            async def connect(**kwargs):
                return backend[:2]
            token = proxy.register_sandbox()
            try:
                with mock_module_attribute(proxy_mod, "asyncio", "open_connection", connect):
                    await asyncio.wait_for(proxy._serve_tunnel(reader, client[1]), 2)
                status = await asyncio.wait_for(client[2].readuntil(b"\r\n"), 2)
                assert status.startswith(b"HTTP/1.1 502 ")
                assert backend[1].is_closing()
            finally:
                events = proxy.unregister_sandbox(token)
            assert [event["result"] for event in events] == ["upstream_failed"]
            return events
    events = run(proxy, scenario())
    assert proxy.snapshot()["connections_failed"] == 1
    # Actual downstream reader: bookkeeping remains a failed connection,
    # never an allowed event after a truncated/malformed response head.
    (tmp_path / proxy_mod.PROXY_EVENTS_FILENAME).write_text(
        "".join(json.dumps(event) + "\n" for event in events))
    result = egress_summary.summarise_egress(tmp_path)
    assert result["failed"] == result["total_connections"] == 1
    assert result["allowed"] == result["denied"] == 0


@pytest.mark.parametrize("partial", [b"", b"X: unfinished", b"X: a\r\n", b"X: " + b"a" * 5000 + b"\r\n"],
                         ids=["eof", "partial-header", "missing-empty-line", "overlong"])
def test_incomplete_client_headers_never_reach_upstream_selection(proxy, monkeypatch, partial):
    async def scenario():
        async with sockets() as dial:
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            selected = []
            async def forbidden(*args, **kwargs):
                selected.append(True)
                raise AssertionError("incomplete request reached target vetting")
            monkeypatch.setattr(proxy, "_vet_upstream_target", forbidden)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\n" + partial)
            reader.feed_eof()
            token = proxy.register_sandbox()
            try:
                await proxy._serve_tunnel(reader, client[1])
                status = await asyncio.wait_for(client[2].readuntil(b"\r\n"), 2)
                assert status.startswith(b"HTTP/1.1 400 ") and not selected
            finally:
                events = proxy.unregister_sandbox(token)
            assert [event["result"] for event in events] == ["bad_request"]
    run(proxy, scenario())


def test_mid_header_client_deadline_is_408_before_vetting(proxy, monkeypatch):
    monkeypatch.setattr(proxy_mod, "_PROXY_HANDSHAKE_DEADLINE_S", 0.02)
    async def scenario():
        async with sockets() as dial:
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            async def forbidden(*args, **kwargs):
                raise AssertionError("expired request reached target vetting")
            monkeypatch.setattr(proxy, "_vet_upstream_target", forbidden)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\nX: unfinished")
            await asyncio.wait_for(proxy._serve_tunnel(reader, client[1]), 2)
            status = await asyncio.wait_for(client[2].readuntil(b"\r\n"), 2)
            assert status.startswith(b"HTTP/1.1 408 ")
    run(proxy, scenario())


def test_upstream_header_timeout_is_502_with_no_success_ack(proxy, monkeypatch):
    async def scenario():
        async with sockets() as dial:
            backend = await dial()
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            proxy._upstream_handshake_timeout = 0.02
            async def vetted(*args, **kwargs):
                return None, "screened"
            monkeypatch.setattr(proxy, "_vet_upstream_target", vetted)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\n\r\n")
            backend[3].write(b"HTTP/1.1 200 OK\r\n")
            await backend[3].drain()
            async def connect(**kwargs):
                return backend[:2]
            with mock_module_attribute(proxy_mod, "asyncio", "open_connection", connect):
                await asyncio.wait_for(proxy._serve_tunnel(reader, client[1]), 1)
            status = await asyncio.wait_for(client[2].readuntil(b"\r\n"), 2)
            assert status.startswith(b"HTTP/1.1 502 ") and backend[1].is_closing()
    run(proxy, scenario())


@pytest.mark.parametrize("bad", ["nan", "NaN", "inf", "+inf", "-inf", "1e999"])
def test_nonfinite_upstream_budget_falls_back(monkeypatch, bad):
    monkeypatch.setenv(proxy_mod._UPSTREAM_HANDSHAKE_TIMEOUT_ENV, bad)
    assert proxy_mod._upstream_handshake_timeout() == proxy_mod._PROXY_READ_TIMEOUT_S


def test_complete_upstream_head_relays_the_following_payload_unchanged(proxy, monkeypatch):
    async def scenario():
        async with sockets() as dial:
            backend = await dial()
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            async def vetted(*args, **kwargs):
                return None, "screened"
            monkeypatch.setattr(proxy, "_vet_upstream_target", vetted)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\n\r\n")
            reader.feed_eof()
            payload = b"\x00\xffowned-payload\r\n"
            backend[3].write(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n" + payload)
            await backend[3].drain()
            backend[3].write_eof()
            async def connect(**kwargs):
                return backend[:2]
            token = proxy.register_sandbox()
            try:
                with mock_module_attribute(proxy_mod, "asyncio", "open_connection", connect):
                    await asyncio.wait_for(proxy._serve_tunnel(reader, client[1]), 2)
                reply = await asyncio.wait_for(client[2].read(), 2)
                assert reply == b"HTTP/1.1 200 Connection established\r\n\r\n" + payload
            finally:
                events = proxy.unregister_sandbox(token)
            assert [event["result"] for event in events] == ["allowed"]
            assert events[0]["bytes_u2c"] == len(payload)
    run(proxy, scenario())


def test_vet_upstream_target_tags_screened_vs_skipped(proxy, monkeypatch):
    """The vet verdict distinguishes an actually-screened target from
    the documented local-DNS-failure fail-open forward — which only an
    exact-pinned allowlist host earns; a wildcard-admitted host whose
    name fails local resolution is denied unvetted."""
    import socket as socket_mod
    async def scenario():
        async def unresolvable(host, port):
            raise socket_mod.gaierror(-2, "owned resolver failure")
        monkeypatch.setattr(proxy, "_cached_getaddrinfo", unresolvable)
        assert await proxy._vet_upstream_target(
            "owned.invalid", 443, exact_allowlisted=True) == (
            None, "skipped_local_dns_failure")
        # Not exact-pinned (wildcard-admitted): no fail-open.
        assert await proxy._vet_upstream_target(
            "owned.invalid", 443, exact_allowlisted=False) == (
            None, "denied_unvetted_dns")
        # ... and fail-closed is the DEFAULT shape.
        assert await proxy._vet_upstream_target("owned.invalid", 443) == (
            None, "denied_unvetted_dns")
        # Literal IPs never touch the resolver: still screened.
        assert await proxy._vet_upstream_target("10.0.0.5", 443) == (
            "10.0.0.5", "screened")
        def entry(ip):
            return (socket_mod.AF_INET, socket_mod.SOCK_STREAM, 6, "",
                    (ip, 443))
        async def public(host, port):
            return [entry("8.8.8.8")]
        monkeypatch.setattr(proxy, "_cached_getaddrinfo", public)
        assert await proxy._vet_upstream_target("owned.invalid", 443) == (
            None, "screened")
        async def mixed(host, port):
            return [entry("8.8.8.8"), entry("169.254.169.254")]
        monkeypatch.setattr(proxy, "_cached_getaddrinfo", mixed)
        assert await proxy._vet_upstream_target("owned.invalid", 443) == (
            "169.254.169.254", "screened")
    run(proxy, scenario())


@pytest.mark.parametrize("resolvable", [False, True],
                         ids=["dns-failure-fail-open", "screened"])
def test_upstream_event_carries_vet_tag_into_the_sink(proxy, monkeypatch,
                                                      resolvable):
    """The vet tag stamped at CONNECT decision time survives on the
    recorded event through the unregister copy — a consumer of the
    event sink can tell which allowed upstream tunnels were actually
    screened by gate 2."""
    import socket as socket_mod
    expected = "screened" if resolvable else "skipped_local_dns_failure"
    async def scenario():
        async with sockets() as dial:
            backend = await dial()
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            if resolvable:
                async def resolver(host, port):
                    return [(socket_mod.AF_INET, socket_mod.SOCK_STREAM,
                             6, "", ("8.8.8.8", 443))]
            else:
                async def resolver(host, port):
                    raise socket_mod.gaierror(-2, "owned resolver failure")
            monkeypatch.setattr(proxy, "_cached_getaddrinfo", resolver)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\n\r\n")
            reader.feed_eof()
            backend[3].write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await backend[3].drain()
            backend[3].write_eof()
            async def connect(**kwargs):
                return backend[:2]
            token = proxy.register_sandbox()
            try:
                with mock_module_attribute(proxy_mod, "asyncio",
                                           "open_connection", connect):
                    await asyncio.wait_for(
                        proxy._serve_tunnel(reader, client[1]), 2)
            finally:
                events = proxy.unregister_sandbox(token)
            assert [event["result"] for event in events] == ["allowed"]
            assert [event["vet"] for event in events] == [expected]
    run(proxy, scenario())


def test_exact_allowlist_pin_is_required_for_the_dns_fail_open(proxy):
    """Exactness is judged against every allowlist that gated the
    tunnel: the process-global set and, when present, the lane's."""
    proxy._allowed_hosts.add("*.corp.invalid")
    assert proxy._is_host_exactly_allowlisted("owned.invalid")
    assert proxy._is_host_exactly_allowlisted("OWNED.invalid")
    # Admitted by gate 1 via the wildcard, but not exact-pinned.
    assert proxy.is_host_allowed("anything.corp.invalid")
    assert not proxy._is_host_exactly_allowlisted("anything.corp.invalid")
    # A lane allowlist must ALSO pin the exact host.
    exact_lane = proxy_mod._Lane(
        label="t", allowed_hosts=frozenset({"owned.invalid"}))
    wildcard_lane = proxy_mod._Lane(
        label="t", allowed_hosts=frozenset({"*.invalid"}))
    assert proxy._is_host_exactly_allowlisted("owned.invalid", exact_lane)
    assert not proxy._is_host_exactly_allowlisted(
        "owned.invalid", wildcard_lane)


def test_wildcard_admitted_host_with_dns_failure_is_denied_unvetted(
        proxy, monkeypatch, tmp_path):
    """Split-horizon shape: the host passes gate 1 only through a
    wildcard entry and local resolution fails — the tunnel must be
    refused (403), recorded as a denial, and the egress summary must
    not report it as unvetted egress."""
    import socket as socket_mod
    from core.sandbox._request_head import ParsedRequestLine
    # The shared fixture's parser-jail mock (cached on the instance at
    # construction) pins the parsed host to owned.invalid — the
    # exact-pinned entry; this scenario needs a wildcard-admitted host.
    proxy._parser_jail.parse.return_value = ParsedRequestLine(
        "intranet.corp.invalid", 443)
    async def scenario():
        async with sockets() as dial:
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            proxy._allowed_hosts.add("*.corp.invalid")
            async def unresolvable(host, port):
                raise socket_mod.gaierror(-2, "owned resolver failure")
            monkeypatch.setattr(proxy, "_cached_getaddrinfo", unresolvable)
            reader = asyncio.StreamReader()
            reader.feed_data(
                b"CONNECT intranet.corp.invalid:443 HTTP/1.1\r\n\r\n")
            reader.feed_eof()
            token = proxy.register_sandbox()
            try:
                await asyncio.wait_for(
                    proxy._serve_tunnel(reader, client[1]), 2)
                status = await asyncio.wait_for(
                    client[2].readuntil(b"\r\n"), 2)
                assert status.startswith(b"HTTP/1.1 403 ")
            finally:
                events = proxy.unregister_sandbox(token)
            assert [ev["result"] for ev in events] == [
                "denied_unvetted_dns"]
            assert [ev["vet"] for ev in events] == ["denied_unvetted_dns"]
            return events
    events = run(proxy, scenario())
    (tmp_path / proxy_mod.PROXY_EVENTS_FILENAME).write_text(
        "".join(json.dumps(event) + "\n" for event in events))
    result = egress_summary.summarise_egress(tmp_path)
    assert result["denied"] == result["total_connections"] == 1
    assert result["unvetted"] == 0
    assert result["hosts"][0]["reasons"] == ["denied_unvetted_dns"]


def test_summary_counts_unvetted_fail_open_tunnels(proxy, monkeypatch,
                                                   tmp_path):
    """An exact-pinned host keeps the documented fail-open, and the
    summary surfaces how many tunnels gate 2 never screened."""
    import socket as socket_mod
    async def scenario():
        async with sockets() as dial:
            backend = await dial()
            client = await dial()
            proxy._upstream = ("127.0.0.1", 1234)
            async def unresolvable(host, port):
                raise socket_mod.gaierror(-2, "owned resolver failure")
            monkeypatch.setattr(proxy, "_cached_getaddrinfo", unresolvable)
            reader = asyncio.StreamReader()
            reader.feed_data(b"CONNECT owned.invalid:443 HTTP/1.1\r\n\r\n")
            reader.feed_eof()
            backend[3].write(b"HTTP/1.1 200 Connection established\r\n\r\n")
            await backend[3].drain()
            backend[3].write_eof()
            async def connect(**kwargs):
                return backend[:2]
            token = proxy.register_sandbox()
            try:
                with mock_module_attribute(proxy_mod, "asyncio",
                                           "open_connection", connect):
                    await asyncio.wait_for(
                        proxy._serve_tunnel(reader, client[1]), 2)
            finally:
                events = proxy.unregister_sandbox(token)
            assert [ev["result"] for ev in events] == ["allowed"]
            return events
    events = run(proxy, scenario())
    (tmp_path / proxy_mod.PROXY_EVENTS_FILENAME).write_text(
        "".join(json.dumps(event) + "\n" for event in events))
    result = egress_summary.summarise_egress(tmp_path)
    assert result["allowed"] == result["total_connections"] == 1
    assert result["unvetted"] == 1
