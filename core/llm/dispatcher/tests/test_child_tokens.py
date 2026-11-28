"""Scoped child tokens — mint / enforce / expire / revoke / spend.

The scoping extension of the worker capability-token store: CC CLI
children authenticate with a minted bearer token that is budget-capped
(USD, booked from upstream-reported usage), model-allowlisted, and
short-TTL. All tests are hermetic — the "provider" is a captive HTTP
server inside the test; no LLM, no network.
"""

from __future__ import annotations

from contextlib import ExitStack

import http.server
import json
import os
import threading
import time

from packages.web.tests.http_server import start_http_server

import httpx
import pytest

from core.llm.dispatcher.auth import CredentialStore, ProviderRule
from core.llm.dispatcher.client import (
    child_token_spend,
    enable_child_loopback,
    mint_child_token,
    reconcile_child_spend,
    revoke_child_token,
)
from core.llm.dispatcher.server import (
    _TOKEN_HEADER,
    LLMDispatcher,
    _UsageScanner,
)

# A model with a real entry in the pricing table (needed for booking).
_PRICED_MODEL = "claude-opus-4-8"


@pytest.fixture
def fake_creds():
    creds = CredentialStore.__new__(CredentialStore)
    creds._keys = {
        "anthropic": "real-secret-anthropic-key-NOT-LEAKED",
        "openai": "real-secret-openai-key",
        "gemini": None,
    }
    return creds


class _Upstream:
    """Captive provider stub. ``mode`` selects the response shape:

    * ``"json"`` — non-streamed Messages JSON with usage.
    * ``"sse"``  — SSE stream: message_start (model + input tokens),
      one delta, final message_delta with output tokens.
    * ``"abort"`` — SSE that dies after message_start (Content-Length
      overstates the body, then the connection closes) so the
      dispatcher's upstream leg raises mid-stream.
    """

    def __init__(self, mode: str = "json"):
        self.mode = mode
        self.requests: list[dict] = []
        outer = self

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a, **_kw):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                outer.requests.append({
                    "path": self.path,
                    "headers": dict(self.headers.items()),
                    "body": body,
                })
                if outer.mode == "json":
                    resp = json.dumps({
                        "id": "msg_test",
                        "model": _PRICED_MODEL,
                        "content": [{"type": "text", "text": "hi"}],
                        "usage": {
                            "input_tokens": 1000,
                            "output_tokens": 500,
                        },
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)
                    return
                start = (
                    b'event: message_start\n'
                    b'data: {"type":"message_start","message":{"model":"'
                    + _PRICED_MODEL.encode() +
                    b'","usage":{"input_tokens":1000,"output_tokens":1}}}\n\n'
                )
                delta = (
                    b'event: content_block_delta\n'
                    b'data: {"type":"content_block_delta","delta":'
                    b'{"type":"text_delta","text":"hi"}}\n\n'
                )
                final = (
                    b'event: message_delta\n'
                    b'data: {"type":"message_delta","usage":'
                    b'{"output_tokens":500}}\n\n'
                    b'event: message_stop\n'
                    b'data: {"type":"message_stop"}\n\n'
                )
                if outer.mode == "sse":
                    payload = start + delta + final
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                # abort: promise more bytes than we send, then die.
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header(
                    "Content-Length", str(len(start) + 4096),
                )
                self.end_headers()
                self.wfile.write(start)
                self.wfile.flush()
                self.connection.close()

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _H)
        with ExitStack() as cleanup:
            self._thread = start_http_server(self._server, cleanup.callback)
            self.base_url = (
                f"http://127.0.0.1:{self._server.server_address[1]}"
            )
            self._cleanup = cleanup.pop_all()

    def shutdown(self):
        self._cleanup.close()


class _GatedUpstream:
    """JSON upstream that holds every response until ``release`` is
    set — keeps a dispatched request in flight deterministically so a
    test can observe/perturb dispatcher state mid-request."""

    def __init__(self, model: str = _PRICED_MODEL):
        self.release = threading.Event()
        outer = self

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a, **_kw):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length:
                    self.rfile.read(length)
                outer.release.wait(30)
                resp = json.dumps({
                    "id": "msg_gated",
                    "model": model,
                    "content": [{"type": "text", "text": "hi"}],
                    "usage": {"input_tokens": 10, "output_tokens": 5},
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _H)
        with ExitStack() as cleanup:
            self._thread = start_http_server(self._server, cleanup.callback)
            self.base_url = (
                f"http://127.0.0.1:{self._server.server_address[1]}"
            )
            self._cleanup = cleanup.pop_all()

    def shutdown(self):
        try:
            self.release.set()
        finally:
            self._cleanup.close()


def _make_dispatcher(fake_creds, tmp_path, upstream: _Upstream):
    d = LLMDispatcher(
        run_id="child-tok", creds=fake_creds,
        audit_path=tmp_path / "audit.jsonl",
        token_ttl_s=3600, token_budget=100,
    )
    try:
        original = d._rules["anthropic"]
        d._rules["anthropic"] = ProviderRule(
            name=original.name,
            upstream_base_url=upstream.base_url,
            inject_headers=original.inject_headers,
            strip_request_headers=original.strip_request_headers,
        )
    except BaseException:
        d.shutdown()
        raise
    return d


def _worker_token(d: LLMDispatcher) -> str:
    _, fd = d.allocate_worker(label="test-worker")
    try:
        return os.read(fd, 64).decode().strip()
    finally:
        os.close(fd)


def _uds_client(d: LLMDispatcher) -> httpx.Client:
    transport = httpx.HTTPTransport(uds=str(d.socket_path))
    return httpx.Client(transport=transport, timeout=10.0)


def _tcp_client(d: LLMDispatcher) -> httpx.Client:
    port = d.enable_loopback_listener()
    return httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=10.0)


def _messages_post(client, token, model=_PRICED_MODEL, url=None,
                   max_tokens=100):
    return client.post(
        url or "http://_/anthropic/v1/messages",
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        content=json.dumps({
            "model": model, "max_tokens": max_tokens, "messages": [],
        }).encode(),
    )


def _expected_cost(in_tokens=1000, out_tokens=500):
    from core.llm.model_data import price_for
    in_rate, out_rate = price_for(_PRICED_MODEL)
    return (in_tokens * in_rate + out_tokens * out_rate) / 1e6


def _wait_spend(d: LLMDispatcher, token_id: str, timeout: float = 2.0) -> dict:
    """Booking happens on the handler thread AFTER the response bytes
    are flushed — the client can observe the response before the
    ledger lands. Poll briefly (same pattern as the audit-lag helper
    in test_dispatcher.py)."""
    deadline = time.time() + timeout
    snapshot: dict = {}
    while time.time() < deadline:
        snapshot = d.child_spend(token_id) or {}
        if snapshot.get("spent_usd"):
            return snapshot
        time.sleep(0.02)
    return snapshot


def _wait_reservation_released(
    d: LLMDispatcher, token_id: str, timeout: float = 2.0,
) -> float:
    """The budget reservation is released in the handler's ``finally``
    AFTER the forward leg returns, while booking lands inside the leg
    when the response bytes are flushed — so both the client and a
    spend poll can observe a booked request whose reservation is
    still held for one more scheduler beat. Poll like
    ``_wait_spend``; returns the last observed ``reserved_usd``."""
    deadline = time.time() + timeout
    reserved = -1.0
    while time.time() < deadline:
        with d._tokens_lock:
            rec = d._child_by_id_locked(token_id)
            reserved = rec.reserved_usd
        if reserved == 0.0:
            return reserved
        time.sleep(0.02)
    return reserved


# ---------------------------------------------------------------------------
# Mint / dispatch / booking
# ---------------------------------------------------------------------------


class TestMintAndDispatch:

    @pytest.mark.upstream_forward
    def test_child_token_round_trip_and_booking(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child(
                "cc-test", budget_usd=1.0, models=[_PRICED_MODEL],
                ttl_s=600,
            )
            with _uds_client(d) as client:
                resp = _messages_post(client, token)
            assert resp.status_code == 200
            assert resp.json()["id"] == "msg_test"
            # Real key injected, bearer child token NOT forwarded.
            sent = {
                k.lower(): v
                for k, v in upstream.requests[0]["headers"].items()
            }
            assert sent.get("x-api-key") == (
                "real-secret-anthropic-key-NOT-LEAKED"
            )
            assert token not in json.dumps(upstream.requests[0]["headers"])
            # Identity encoding forced so the usage tee can parse.
            assert sent.get("accept-encoding") == "identity"
            # Booking matches the pricing table.
            spend = _wait_spend(d, info["token_id"])
            assert spend["spent_usd"] == pytest.approx(_expected_cost())
            assert spend["last_model"] == _PRICED_MODEL
            assert spend["requests_made"] == 1

    @pytest.mark.upstream_forward
    def test_streamed_response_books_from_final_usage_frame(
        self, fake_creds, tmp_path,
    ):
        with ExitStack() as cleanup:
            upstream = _Upstream("sse")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child(
                "cc-sse", budget_usd=1.0, ttl_s=600,
            )
            with _uds_client(d) as client:
                resp = _messages_post(client, token)
            assert resp.status_code == 200
            # Streaming passthrough: the SSE body arrives unchanged.
            assert b"message_stop" in resp.content
            spend = _wait_spend(d, info["token_id"])
            # output_tokens from the FINAL message_delta frame (500),
            # not the message_start placeholder (1).
            assert spend["spent_usd"] == pytest.approx(_expected_cost())

    @pytest.mark.upstream_forward
    def test_streamed_abort_books_what_upstream_reported(
        self, fake_creds, tmp_path,
    ):
        with ExitStack() as cleanup:
            upstream = _Upstream("abort")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child(
                "cc-abort", budget_usd=1.0, ttl_s=600,
            )
            with _uds_client(d) as client:
                try:
                    _messages_post(client, token)
                except httpx.HTTPError:
                    pass  # truncated relay is expected client-side
            spend = _wait_spend(d, info["token_id"])
            # message_start landed before the abort: input tokens (and
            # the 1-token output placeholder) are booked — nothing
            # vanishes from the ledger.
            assert spend["spent_usd"] == pytest.approx(
                _expected_cost(in_tokens=1000, out_tokens=1),
            )

    def test_unpriced_model_books_zero_and_flags(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            # Upstream reports a model absent from the pricing table.
            upstream.mode = "json"
            token, info = d.allocate_child(
                "cc-unpriced", budget_usd=1.0, ttl_s=600,
            )
            # Patch the upstream's reply model by swapping the priced
            # constant at the record level: easiest is a raw request
            # whose body model is unpriced — the upstream echoes the
            # constant model, so instead patch _usage_cost via an
            # unpriced upstream: simulate by scanning directly.
            scanner = _UsageScanner()
            scanner.feed(json.dumps({
                "model": "unknown-model-xyz",
                "usage": {"input_tokens": 10, "output_tokens": 10},
            }).encode())
            rec = d._tokens[token]
            d._book_child_usage(rec, scanner, aborted=False)
            spend = d.child_spend(info["token_id"])
            assert spend["spent_usd"] == 0.0
            assert spend["unpriced_requests"] == 1


# ---------------------------------------------------------------------------
# Enforcement — allowlist, budget, shape
# ---------------------------------------------------------------------------


class TestEnforcement:

    def test_model_not_in_allowlist_rejected(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _ = d.allocate_child(
                "cc-allow", budget_usd=1.0, models=[_PRICED_MODEL],
                ttl_s=600,
            )
            with _uds_client(d) as client:
                resp = _messages_post(
                    client, token, model="claude-haiku-4-5",
                )
            assert resp.status_code == 403
            assert "not in allowlist" in resp.json()["error"]
            assert upstream.requests == []  # never forwarded

    @pytest.mark.upstream_forward
    def test_allowlist_matches_across_id_spellings(
        self, fake_creds, tmp_path,
    ):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _ = d.allocate_child(
                "cc-norm", budget_usd=1.0,
                models=[f"us.anthropic.{_PRICED_MODEL}"], ttl_s=600,
            )
            with _uds_client(d) as client:
                resp = _messages_post(
                    client, token, model=f"anthropic.{_PRICED_MODEL}",
                )
            assert resp.status_code == 200

    @pytest.mark.upstream_forward
    def test_budget_exhaustion_refuses_before_forward(
        self, fake_creds, tmp_path,
    ):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            # Budget below the cost of one call: first call is allowed
            # (spent 0 < budget), booking pushes spent past the cap,
            # second call must 402 WITHOUT touching the upstream.
            token, info = d.allocate_child(
                "cc-budget", budget_usd=_expected_cost() / 2,
                models=[_PRICED_MODEL], ttl_s=600,
            )
            with _uds_client(d) as client:
                first = _messages_post(client, token)
                assert first.status_code == 200
                n_forwarded = len(upstream.requests)
                second = _messages_post(client, token)
            assert second.status_code == 402
            err = second.json()["error"]
            assert "budget exhausted" in err
            assert "spent" in err  # actionable numbers in the message
            assert len(upstream.requests) == n_forwarded
            assert d.child_spend(info["token_id"])["status"] == "exhausted"

    def test_provider_scope_and_shape(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _ = d.allocate_child("cc-shape", budget_usd=1.0)
            with _uds_client(d) as client:
                # Provider outside the child set (openai is worker-only).
                r = client.post(
                    "http://_/openai/v1/chat/completions",
                    headers={"Authorization": f"Bearer {token}"},
                    content=b'{"model":"gpt-x"}',
                )
                assert r.status_code == 403
                # GET is not a scoped-token shape.
                r = client.get(
                    "http://_/anthropic/v1/models",
                    headers={"Authorization": f"Bearer {token}"},
                )
                assert r.status_code == 405
                # No model in body.
                r = client.post(
                    "http://_/anthropic/v1/messages",
                    headers={"Authorization": f"Bearer {token}"},
                    content=b'{"messages":[]}',
                )
                assert r.status_code == 400


# ---------------------------------------------------------------------------
# Reservation is a cap — derived ceilings, captured-amount release
# ---------------------------------------------------------------------------


class TestReservationIsACap:

    @pytest.mark.upstream_forward
    def test_huge_declared_max_tokens_refused_at_admission(
        self, fake_creds, tmp_path,
    ):
        """A priced request whose declared ``max_tokens`` puts its
        worst-case cost over the remaining budget must be refused
        BEFORE the forward leg — pre-fix the flat $0.25 reservation
        admitted it and the upstream could book any amount."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child(
                "cc-cap", budget_usd=1.0, models=[_PRICED_MODEL],
                ttl_s=600,
            )
            with _uds_client(d) as client:
                resp = _messages_post(
                    client, token, max_tokens=10_000_000,
                )
                assert resp.status_code == 402
                assert "ceiling" in resp.json()["error"]
                assert upstream.requests == []  # never forwarded
                # Refusal is per-request, not terminal: nothing stays
                # reserved and an affordable request still dispatches.
                rec = d._tokens[token]
                assert rec.reserved_usd == 0.0
                ok = _messages_post(client, token, max_tokens=100)
                assert ok.status_code == 200

    @pytest.mark.upstream_forward
    def test_booked_spend_at_budget_refuses_next_admission(
        self, fake_creds, tmp_path,
    ):
        """Once actual booked spend reaches the budget the very next
        admission is refused — worst-case overrun is bounded by the
        in-flight set's ceilings, never by future admissions."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            # One affordable call whose actual booked cost exceeds
            # the whole budget (the stub reports 1000/500 tokens).
            token, info = d.allocate_child(
                "cc-book", budget_usd=_expected_cost() / 2,
                models=[_PRICED_MODEL], ttl_s=600,
            )
            with _uds_client(d) as client:
                first = _messages_post(client, token, max_tokens=100)
                assert first.status_code == 200
                _wait_spend(d, info["token_id"])
                n_forwarded = len(upstream.requests)
                second = _messages_post(client, token, max_tokens=100)
            assert second.status_code == 402
            assert "exhausted" in second.json()["error"]
            assert len(upstream.requests) == n_forwarded
            assert d.child_spend(info["token_id"])["status"] == "exhausted"

    @pytest.mark.upstream_forward
    def test_count_tokens_exempt_from_reservation_ceiling(
        self, fake_creds, tmp_path,
    ):
        """``/v1/messages/count_tokens`` is cost-free: it books $0 by
        construction and legitimately carries no ``max_tokens``, so it
        must never be refused by the full-output-window ceiling
        fallback. Pre-fix a small-budget token got a 402 on the free
        endpoint."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _info = d.allocate_child(
                "cc-count", budget_usd=0.01, models=[_PRICED_MODEL],
                ttl_s=600,
            )
            body = json.dumps({
                "model": _PRICED_MODEL, "messages": [],
            }).encode()
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }
            with _uds_client(d) as client:
                # Guard: a real messages call with no usable max_tokens
                # still hits the full-window ceiling on this budget.
                blocked = client.post(
                    "http://_/anthropic/v1/messages",
                    headers=headers, content=body,
                )
                assert blocked.status_code == 402
                assert "ceiling" in blocked.json()["error"]
                assert upstream.requests == []
                # The free endpoint carries the same no-max_tokens body
                # but must be admitted and forwarded.
                resp = client.post(
                    "http://_/anthropic/v1/messages/count_tokens",
                    headers=headers, content=body,
                )
                assert resp.status_code == 200
                assert upstream.requests[-1]["path"].endswith(
                    "/count_tokens",
                )
                # Nothing stays reserved after the free call settles.
                rec = d._tokens[token]
                assert rec.reserved_usd == 0.0

    def test_fragment_masquerade_cannot_claim_the_exemption(
        self, fake_creds, tmp_path,
    ):
        """A hand-crafted request target of
        ``/v1/messages#/count_tokens`` must not ride the cost-free
        exemption: the raw path string ends with ``/count_tokens``
        while the forwarding leg's URL parser drops the fragment and
        targets the PRICED ``/v1/messages`` — an admission-ceiling
        bypass. The dispatcher rejects fragment-bearing targets with
        a 400 (RFC 7230: request-targets carry no fragments) and
        nothing is forwarded or reserved. Raw socket: httpx would
        strip the fragment client-side, hiding the masquerade."""
        import socket as _socket

        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _info = d.allocate_child(
                "cc-frag", budget_usd=0.01, models=[_PRICED_MODEL],
                ttl_s=600,
            )
            body = json.dumps({
                "model": _PRICED_MODEL, "messages": [],
            }).encode()
            request = (
                b"POST /anthropic/v1/messages#/count_tokens HTTP/1.1\r\n"
                b"Host: _\r\n"
                b"Authorization: Bearer " + token.encode() + b"\r\n"
                b"Content-Type: application/json\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            with _socket.socket(
                _socket.AF_UNIX, _socket.SOCK_STREAM,
            ) as sock:
                sock.settimeout(10.0)
                sock.connect(str(d.socket_path))
                sock.sendall(request)
                raw = b""
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    raw += chunk
            status_line = raw.split(b"\r\n", 1)[0]
            assert b" 400 " in status_line, status_line
            # Never forwarded: the priced endpoint saw nothing.
            assert upstream.requests == []
            # Nothing left reserved on the token.
            rec = d._tokens[token]
            assert rec.reserved_usd == 0.0

    def test_count_tokens_still_enforces_scope_and_exhaustion(
        self, fake_creds, tmp_path,
    ):
        """The exemption skips only the reservation: model allowlist
        and hard budget exhaustion still refuse the free endpoint."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _info = d.allocate_child(
                "cc-count-scope", budget_usd=0.01,
                models=[_PRICED_MODEL], ttl_s=600,
            )
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json",
            }
            with _uds_client(d) as client:
                off_list = client.post(
                    "http://_/anthropic/v1/messages/count_tokens",
                    headers=headers,
                    content=json.dumps({
                        "model": "claude-haiku-4-5", "messages": [],
                    }).encode(),
                )
                assert off_list.status_code == 403
                # Hard exhaustion beats the exemption.
                rec = d._tokens[token]
                with d._tokens_lock:
                    rec.spent_usd = 1.0
                exhausted = client.post(
                    "http://_/anthropic/v1/messages/count_tokens",
                    headers=headers,
                    content=json.dumps({
                        "model": _PRICED_MODEL, "messages": [],
                    }).encode(),
                )
                assert exhausted.status_code == 402
                assert "exhausted" in exhausted.json()["error"]

    @pytest.mark.upstream_forward
    def test_release_returns_captured_amount_after_knob_lowered(
        self, fake_creds, tmp_path, monkeypatch,
    ):
        """The release path must return exactly what was reserved for
        THIS request — pre-fix it re-read the env knob, so lowering
        the knob mid-flight leaked the difference into
        ``reserved_usd`` permanently."""
        monkeypatch.setenv(
            "RAPTOR_LLM_DISPATCHER_CHILD_RESERVE_USD", "0.25",
        )
        # Unpriced model → the flat-knob reservation path.
        with ExitStack() as cleanup:
            upstream = _GatedUpstream(model="zz-unpriced-model-e2e")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _info = d.allocate_child(
                "cc-knob", budget_usd=1.0, ttl_s=600,
            )
            rec = d._tokens[token]
            results: dict = {}

            def _call():
                with _uds_client(d) as client:
                    results["resp"] = _messages_post(
                        client, token, model="zz-unpriced-model-e2e",
                    )

            t = threading.Thread(target=_call)
            t.start()
            deadline = time.time() + 5.0
            while time.time() < deadline and not rec.reserved_usd:
                time.sleep(0.01)
            assert rec.reserved_usd == pytest.approx(0.25)
            # Operator lowers the knob while the request is in flight.
            monkeypatch.setenv(
                "RAPTOR_LLM_DISPATCHER_CHILD_RESERVE_USD", "0.01",
            )
            upstream.release.set()
            t.join(10)
            assert results["resp"].status_code == 200
            deadline = time.time() + 2.0
            while time.time() < deadline and rec.reserved_usd:
                time.sleep(0.01)
            # Pre-fix: 0.25 reserved, 0.01 released → 0.24 leaked.
            assert rec.reserved_usd == pytest.approx(0.0)
            # No phantom reservation blocks the next request.
            with _uds_client(d) as client:
                follow_up = _messages_post(
                    client, token, model="zz-unpriced-model-e2e",
                )
            assert follow_up.status_code == 200


# ---------------------------------------------------------------------------
# Lifecycle — expiry, revocation, retention
# ---------------------------------------------------------------------------


class TestLifecycle:

    @pytest.mark.upstream_forward
    def test_expiry_enforced_and_spend_survives(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            # Generous TTL + deterministic expiry: the former 1s TTL
            # with sleep(1.1) raced the FIRST request's full HTTP
            # round trip against the real clock — under load it
            # expired mid-flight and the 200 assert false-failed.
            # Rewinding the record's deadline exercises the same
            # validation path ("now >= expires_at" -> expired 401,
            # record retained) without any live-clock window.
            token, info = d.allocate_child(
                "cc-ttl", budget_usd=1.0, ttl_s=3600,
            )
            with _uds_client(d) as client:
                first = _messages_post(client, token)
                assert first.status_code == 200
                with d._tokens_lock:
                    d._tokens[token].expires_at = time.time() - 1.0
                late = _messages_post(client, token)
            assert late.status_code == 401
            assert "expired" in late.json()["error"]
            # The record is retained: post-run reconciliation still
            # reads the spend of an expired token.
            spend = d.child_spend(info["token_id"])
            assert spend is not None
            assert spend["spent_usd"] > 0

    def test_revocation(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("cc-rev", budget_usd=1.0)
            assert d.revoke_child(info["token_id"]) is True
            with _uds_client(d) as client:
                resp = _messages_post(client, token)
            assert resp.status_code == 401
            assert "revoked" in resp.json()["error"]
            assert d.revoke_child("no-such-id") is False

    def test_mint_validation(self, fake_creds, tmp_path):
        d = LLMDispatcher(run_id="mint-val", creds=fake_creds,
                          token_ttl_s=60, token_budget=10)
        try:
            with pytest.raises(ValueError):
                d.allocate_child("bad", budget_usd=0)
            with pytest.raises(ValueError):
                d.allocate_child("bad", budget_usd=-1.0)
            with pytest.raises(ValueError):
                d.allocate_child("bad", budget_usd=1.0, ttl_s=-5)
        finally:
            d.shutdown()

    @pytest.mark.upstream_forward
    def test_child_rows_use_public_token_id_not_secret_prefix(
            self, fake_creds, tmp_path):
        """Every audit row a child request produces joins on the
        minted public token_id — pre-fix the dispatch/error/provider
        rows logged a 12-char prefix of the bearer SECRET instead, so
        the same request appeared under two identifiers and
        secret-derived material landed where a purpose-built public
        id exists."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("cc-audit", budget_usd=1.0)
            with _uds_client(d) as client:
                resp = _messages_post(client, token)
                assert resp.status_code == 200
            # The dispatch row lands on the handler thread AFTER the
            # response bytes flush — poll like _wait_spend does.
            rows: list[dict] = []
            dispatch_rows: list[dict] = []
            deadline = time.time() + 2.0
            while time.time() < deadline and not dispatch_rows:
                rows = [
                    json.loads(line)
                    for line in
                    (tmp_path / "audit.jsonl").read_text().splitlines()
                ]
                dispatch_rows = [
                    r for r in rows
                    if r.get("event") == "request.dispatch"
                ]
                if not dispatch_rows:
                    time.sleep(0.02)
            assert dispatch_rows
            assert all(
                r["token_id"] == info["token_id"] for r in dispatch_rows
            )
            # No row anywhere in the trail carries the secret prefix.
            assert all(r.get("token_id") != token[:12] for r in rows)

    @pytest.mark.upstream_forward
    def test_audit_never_contains_token_value(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("cc-audit", budget_usd=1.0)
            with _uds_client(d) as client:
                _messages_post(client, token)
            d.revoke_child(info["token_id"])
            audit_text = (tmp_path / "audit.jsonl").read_text()
            assert token not in audit_text
            assert info["token_id"] in audit_text


class TestMintValidationHardening:
    """Mint-plane rejections: non-finite budgets, falsy-zero limits,
    and empty/invalid model pin lists must ERROR — a scoped token must
    never silently present as more (or differently) capped than it
    enforces."""

    @pytest.fixture
    def dispatcher(self, fake_creds):
        d = LLMDispatcher(run_id="mint-hard", creds=fake_creds,
                          token_ttl_s=60, token_budget=10)
        yield d
        d.shutdown()

    @pytest.mark.parametrize("bad_budget", [
        float("nan"), float("inf"), float("-inf"), True,
    ])
    def test_non_finite_budget_rejected(self, dispatcher, bad_budget):
        # NaN passes isinstance and every <= comparison is False —
        # pre-fix it minted a token whose budget enforced NOTHING
        # while reporting as capped. JSON round-trips NaN, so the
        # wire can carry it.
        with pytest.raises(ValueError, match="budget_usd"):
            dispatcher.allocate_child("bad", budget_usd=bad_budget)

    def test_finite_budget_still_mints(self, dispatcher):
        _token, info = dispatcher.allocate_child("ok", budget_usd=2.5)
        assert info["budget_usd"] == 2.5

    def test_explicit_zero_ttl_rejected(self, dispatcher):
        # Falsy-zero previously took the 30-min default — MORE
        # capability than the 0 the caller asked for.
        with pytest.raises(ValueError, match="ttl_s"):
            dispatcher.allocate_child("bad", budget_usd=1.0, ttl_s=0)

    def test_absent_ttl_takes_default(self, dispatcher):
        token, _info = dispatcher.allocate_child(
            "ok", budget_usd=1.0, ttl_s=None,
        )
        rec = dispatcher._tokens[token]
        assert rec.expires_at > rec.issued_at

    def test_explicit_zero_request_budget_rejected(self, dispatcher):
        with pytest.raises(ValueError, match="request_budget"):
            dispatcher.allocate_child(
                "bad", budget_usd=1.0, request_budget=0,
            )

    def test_absent_request_budget_takes_default(self, dispatcher):
        _token, info = dispatcher.allocate_child(
            "ok", budget_usd=1.0, request_budget=None,
        )
        assert info["request_budget"] > 0

    def test_empty_models_list_rejected(self, dispatcher):
        # Pre-fix [] collapsed to None (any model) — a caller passing
        # an empty pin list believed the token was pinned.
        with pytest.raises(ValueError, match="models"):
            dispatcher.allocate_child("bad", budget_usd=1.0, models=[])

    @pytest.mark.parametrize("bad_models", [[""], [123], ["ok-model", ""]])
    def test_invalid_model_entries_rejected(self, dispatcher, bad_models):
        with pytest.raises(ValueError, match="invalid entries"):
            dispatcher.allocate_child(
                "bad", budget_usd=1.0, models=bad_models,
            )

    def test_none_models_still_means_unrestricted(self, dispatcher):
        token, _info = dispatcher.allocate_child(
            "ok", budget_usd=1.0, models=None,
        )
        assert dispatcher._tokens[token].model_allowlist is None

    def test_valid_models_build_allowlist(self, dispatcher):
        token, _info = dispatcher.allocate_child(
            "ok", budget_usd=1.0, models=[_PRICED_MODEL],
        )
        allowlist = dispatcher._tokens[token].model_allowlist
        assert allowlist is not None
        assert _PRICED_MODEL in allowlist

    def test_wire_mint_rejects_nan_and_empty_models(
        self, fake_creds, tmp_path,
    ):
        # Same contract over the /_child/mint wire (Python's JSON
        # parser accepts NaN, so it round-trips to allocate_child).
        d = LLMDispatcher(run_id="mint-wire", creds=fake_creds,
                          token_ttl_s=60, token_budget=10)
        try:
            worker = _worker_token(d)
            with _uds_client(d) as client:
                for payload in (
                    b'{"budget_usd": NaN, "label": "x"}',
                    b'{"budget_usd": 1.0, "models": [], "label": "x"}',
                    b'{"budget_usd": 1.0, "ttl_s": 0, "label": "x"}',
                    # Non-finite ttl_s/request_budget: json.loads
                    # accepts Infinity, and int(inf) raises
                    # OverflowError — pre-fix that escaped the
                    # handler's except (ValueError, TypeError) and
                    # killed the connection with no HTTP response
                    # instead of this clean 400.
                    b'{"budget_usd": 1.0, "ttl_s": Infinity, '
                    b'"label": "x"}',
                    b'{"budget_usd": 1.0, "request_budget": -Infinity, '
                    b'"label": "x"}',
                ):
                    resp = client.post(
                        "http://_/_child/mint",
                        headers={
                            _TOKEN_HEADER: worker,
                            "Content-Type": "application/json",
                        },
                        content=payload,
                    )
                    assert resp.status_code == 400, payload
                    assert "mint rejected" in resp.json()["error"]
        finally:
            d.shutdown()


# ---------------------------------------------------------------------------
# Planes — TCP listener, admin isolation
# ---------------------------------------------------------------------------


class TestPlanes:

    @pytest.mark.upstream_forward
    def test_tcp_plane_serves_child_tokens(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _ = d.allocate_child("cc-tcp", budget_usd=1.0)
            with _tcp_client(d) as client:
                resp = _messages_post(
                    client, token, url="/anthropic/v1/messages",
                )
            assert resp.status_code == 200

    def test_tcp_plane_refuses_worker_tokens(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            worker = _worker_token(d)
            with _tcp_client(d) as client:
                resp = client.post(
                    "/anthropic/v1/messages",
                    headers={_TOKEN_HEADER: worker},
                    content=b'{"model":"m","messages":[]}',
                )
            assert resp.status_code == 401
            assert upstream.requests == []

    def test_admin_unreachable_with_child_token(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("cc-esc", budget_usd=1.0)
            # A child must not mint, revoke, or read spend — on either
            # plane.
            for client, label in (
                (_uds_client(d), "uds"),
                (_tcp_client(d), "tcp"),
            ):
                with client:
                    for op, payload in (
                        ("mint", {"budget_usd": 100.0}),
                        ("revoke", {"token_id": info["token_id"]}),
                        ("spend", {"token_id": info["token_id"]}),
                    ):
                        url = (
                            f"http://_/_child/{op}" if label == "uds"
                            else f"/_child/{op}"
                        )
                        r = client.post(
                            url,
                            headers={
                                "Authorization": f"Bearer {token}",
                            },
                            content=json.dumps(payload).encode(),
                        )
                        assert r.status_code == 403, (label, op)
            # Escalation did NOT happen: token still active, original
            # budget intact.
            spend = d.child_spend(info["token_id"])
            assert spend["status"] in ("pending", "active")
            assert spend["budget_usd"] == 1.0

    @pytest.mark.upstream_forward
    def test_admin_endpoints_with_worker_token_over_uds(
        self, fake_creds, tmp_path,
    ):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            worker = _worker_token(d)
            minted = mint_child_token(
                budget_usd=0.5, models=[_PRICED_MODEL], ttl_s=120,
                label="via-client",
                socket_path=str(d.socket_path), token=worker,
            )
            assert minted["token"]
            assert minted["budget_usd"] == 0.5
            # The minted token dispatches.
            with _uds_client(d) as client:
                resp = _messages_post(client, minted["token"])
            assert resp.status_code == 200
            spend = child_token_spend(
                minted["token_id"],
                socket_path=str(d.socket_path), token=worker,
            )
            assert spend["spent_usd"] > 0
            revoked = revoke_child_token(
                minted["token_id"],
                socket_path=str(d.socket_path), token=worker,
            )
            assert revoked["revoked"] is True
            with _uds_client(d) as client:
                resp = _messages_post(client, minted["token"])
            assert resp.status_code == 401

    def test_mint_fails_fast_when_dispatcher_unreachable(self, tmp_path):
        dead_socket = tmp_path / "no-dispatcher.sock"
        t0 = time.monotonic()
        with pytest.raises(RuntimeError, match="unreachable"):
            mint_child_token(
                budget_usd=1.0, label="orphan",
                socket_path=str(dead_socket), token="whatever",
            )
        assert time.monotonic() - t0 < 5.0  # fail fast, not a hang

    @pytest.mark.upstream_forward
    def test_loopback_admin_op_returns_usable_shared_port(
        self, fake_creds, tmp_path,
    ):
        """POST /_child/loopback (worker token, UDS) enables the TCP
        plane and returns its port — idempotently, so concurrent
        workers share one listener — and a scoped child token
        authenticates on that port."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            worker = _worker_token(d)
            port = enable_child_loopback(
                socket_path=str(d.socket_path), token=worker,
            )
            assert 0 < port < 65536
            # Idempotent: the second enable is the SAME listener.
            assert enable_child_loopback(
                socket_path=str(d.socket_path), token=worker,
            ) == port
            token, _ = d.allocate_child("loopback-child", budget_usd=1.0)
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}", timeout=10.0,
            ) as client:
                resp = _messages_post(
                    client, token, url="/anthropic/v1/messages",
                )
            assert resp.status_code == 200

    def test_loopback_admin_op_refused_for_child_tokens(
        self, fake_creds, tmp_path,
    ):
        """A scoped child token cannot open the TCP plane — on the
        UDS or on the (already-open) TCP plane itself."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, _ = d.allocate_child("cc-esc", budget_usd=1.0)
            for client, url in (
                (_uds_client(d), "http://_/_child/loopback"),
                (_tcp_client(d), "/_child/loopback"),
            ):
                with client:
                    r = client.post(
                        url,
                        headers={"Authorization": f"Bearer {token}"},
                        content=b"{}",
                    )
                assert r.status_code == 403, url

    @pytest.mark.upstream_forward
    def test_mint_request_budget_travels_and_enforces(
        self, fake_creds, tmp_path,
    ):
        """The client's ``request_budget`` reaches allocate_child:
        request N+1 against an N-request token is refused without an
        upstream forward."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            worker = _worker_token(d)
            minted = mint_child_token(
                budget_usd=1.0, models=[_PRICED_MODEL], ttl_s=120,
                request_budget=1, label="one-shot",
                socket_path=str(d.socket_path), token=worker,
            )
            assert minted["request_budget"] == 1
            with _uds_client(d) as client:
                assert _messages_post(
                    client, minted["token"],
                ).status_code == 200
                resp = _messages_post(client, minted["token"])
            assert resp.status_code == 401
            assert len(upstream.requests) == 1


class TestAnthropicSDKDialect:
    """Wire-shape pins for the base-URL SDK children the TCP plane
    fronts (Claude CLI, OpenAnt's pinned anthropic adapter): the
    anthropic SDK called with ``base_url=http://127.0.0.1:<port>/
    anthropic`` POSTs ``/anthropic/v1/messages`` with the credential
    in ``x-api-key`` (no Authorization header) plus its own
    ``anthropic-version``. Verified against anthropic SDK 1.7.0 —
    httpx-style base-URL merge keeps the path prefix."""

    def _sdk_shaped_post(self, client, token, path="/anthropic/v1/messages",
                         model=_PRICED_MODEL):
        return client.post(
            path,
            headers={
                "x-api-key": token,
                "anthropic-version": "2023-06-01",
                "Content-Type": "application/json",
                "Accept-Encoding": "gzip, deflate, zstd",
            },
            content=json.dumps({
                "model": model, "max_tokens": 100, "messages": [],
            }).encode(),
        )

    @pytest.mark.upstream_forward
    def test_x_api_key_dialect_books_once_and_releases_reservation(
        self, fake_creds, tmp_path,
    ):
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("sdk-child", budget_usd=1.0)
            with _tcp_client(d) as client:
                resp = self._sdk_shaped_post(client, token)
            assert resp.status_code == 200
            spend = _wait_spend(d, info["token_id"])
            assert spend["requests_made"] == 1
            assert spend["spent_usd"] == pytest.approx(_expected_cost())
            assert _wait_reservation_released(d, info["token_id"]) == 0.0
            # The forwarded request carries the REAL key, never the
            # child token, and identity encoding for the usage scan.
            sent = upstream.requests[0]["headers"]
            assert sent.get("x-api-key") == \
                "real-secret-anthropic-key-NOT-LEAKED"
            assert token not in json.dumps(upstream.requests[0]["headers"])
            assert sent.get("Accept-Encoding") == "identity"

    def test_x_api_key_dialect_scope_still_enforced(
        self, fake_creds, tmp_path,
    ):
        """The dialect earns no scope: a non-allowlisted upstream path
        is 403'd unforwarded, and a revoked token's reuse is 401'd."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("sdk-esc", budget_usd=1.0)
            with _tcp_client(d) as client:
                resp = self._sdk_shaped_post(
                    client, token, path="/anthropic/v1/complete",
                )
                assert resp.status_code == 403
                assert upstream.requests == []
                d.revoke_child(info["token_id"])
                resp = self._sdk_shaped_post(client, token)
            assert resp.status_code == 401
            assert upstream.requests == []

    def test_x_api_key_dialect_budget_exhaustion_402(
        self, fake_creds, tmp_path,
    ):
        """Overspend surfaces as a 402 the SDK raises as a typed API
        error — the child reports it, never silently retries free."""
        with ExitStack() as cleanup:
            upstream = _Upstream("json")
            cleanup.callback(upstream.shutdown)
            d = _make_dispatcher(fake_creds, tmp_path, upstream)
            cleanup.callback(d.shutdown)
            token, info = d.allocate_child("sdk-poor", budget_usd=0.02)
            with d._tokens_lock:
                rec = d._child_by_id_locked(info["token_id"])
                rec.spent_usd = 0.02  # ledger already at budget
            with _tcp_client(d) as client:
                resp = self._sdk_shaped_post(client, token)
            assert resp.status_code == 402
            assert "budget exhausted" in resp.json()["error"]
            assert upstream.requests == []


# ---------------------------------------------------------------------------
# Reconciliation + scanner unit coverage
# ---------------------------------------------------------------------------


class TestReconcileAndScanner:

    def test_reconcile_is_max_of_ledgers(self):
        assert reconcile_child_spend(0.5, 0.2) == 0.5
        assert reconcile_child_spend(0.2, 0.5) == 0.5
        assert reconcile_child_spend(0.0, 0.0) == 0.0
        # Garbage tolerated, never negative.
        assert reconcile_child_spend(-1.0, "nan-ish") == 0.0  # type: ignore[arg-type]

    def test_scanner_parses_json_body(self):
        s = _UsageScanner()
        s.feed(json.dumps({
            "model": _PRICED_MODEL,
            "usage": {
                "input_tokens": 7, "output_tokens": 3,
                "cache_read_input_tokens": 11,
                "cache_creation_input_tokens": 13,
            },
        }).encode())
        got = s.extract()
        assert got["model"] == _PRICED_MODEL
        assert got["input_tokens"] == 7
        assert got["output_tokens"] == 3
        assert got["cache_read_tokens"] == 11
        assert got["cache_creation_tokens"] == 13

    def test_scanner_parses_sse_across_chunks(self):
        s = _UsageScanner()
        payload = (
            'data: {"type":"message_start","message":{"model":"'
            + _PRICED_MODEL +
            '","usage":{"input_tokens":100,"output_tokens":1}}}\n\n'
            'data: {"type":"message_delta","usage":{"output_tokens":42}}\n\n'
        ).encode()
        # Feed byte-by-byte-ish to prove chunking independence.
        for i in range(0, len(payload), 7):
            s.feed(payload[i:i + 7])
        got = s.extract()
        assert got["model"] == _PRICED_MODEL
        assert got["input_tokens"] == 100
        assert got["output_tokens"] == 42

    def test_scanner_tolerates_garbage(self):
        s = _UsageScanner()
        s.feed(b"\x00\xff not json at all")
        got = s.extract()
        assert got["input_tokens"] == 0
        assert got["model"] is None
