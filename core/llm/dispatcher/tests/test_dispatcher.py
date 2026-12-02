"""Security + E2E tests for ``core/llm/dispatcher``.

The five security layers each get a dedicated test. The E2E section
spins up the dispatcher, points it at a captive ``httpx.MockTransport``
upstream, drives a real ``httpx`` client through the UDS, and asserts
on what the dispatcher forwarded to the upstream — including that
the worker's dummy auth header was stripped and the parent's real
key was injected.
"""

from __future__ import annotations

from contextlib import ExitStack
import json
import logging
import os
import socket
import stat
import sys
import threading
import time

import httpx
import pytest

from core.testing.fds import read_and_close
from packages.web.tests.http_server import start_http_server

from core.llm.dispatcher.auth import CredentialStore
from core.llm.dispatcher.server import (
    _TOKEN_HEADER,
    LLMDispatcher,
    _peer_uid,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def fake_creds():
    creds = CredentialStore.__new__(CredentialStore)
    creds._keys = {
        "anthropic": "real-secret-anthropic-key-NOT-LEAKED",
        "openai": None,
        "gemini": None,
    }
    return creds


@pytest.fixture
def dispatcher(fake_creds, tmp_path):
    """Run-scoped dispatcher with a fake credential store and audit
    log inside ``tmp_path``."""
    audit = tmp_path / "audit.jsonl"
    d = LLMDispatcher(
        run_id="test",
        audit_path=audit,
        token_ttl_s=3600,
        token_budget=100,
        creds=fake_creds,
    )
    yield d
    d.shutdown()


def _read_audit(d: LLMDispatcher) -> list[dict]:
    if not d._audit_path or not d._audit_path.exists():
        return []
    return [json.loads(line) for line in d._audit_path.read_text().splitlines()]


def _wait_for_audit_event(d: LLMDispatcher, event: str, timeout: float = 2.0) -> dict | None:
    """The dispatcher writes the audit line AFTER the response is
    flushed to the client. The httpx call can therefore return
    before the audit line lands. Poll briefly to absorb that lag."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        for ev in _read_audit(d):
            if ev["event"] == event:
                return ev
        time.sleep(0.02)
    return None


# ---------------------------------------------------------------------------
# L1 — filesystem isolation
# ---------------------------------------------------------------------------


class TestLayer1FilesystemIsolation:

    def test_socket_dir_is_0700(self, dispatcher):
        mode = stat.S_IMODE(dispatcher._sock_dir.stat().st_mode)
        assert mode == 0o700

    def test_socket_file_is_0600_or_more_restrictive(self, dispatcher):
        # World-readable would let same-UID processes connect via path
        # alone — the dir 0700 is the actual gate, but the socket
        # mode is belt-and-braces. Anything 0600 or stricter is fine.
        mode = stat.S_IMODE(dispatcher.socket_path.stat().st_mode)
        # Must not be group- or world-readable
        assert mode & (stat.S_IRGRP | stat.S_IROTH | stat.S_IWGRP | stat.S_IWOTH) == 0

    def test_socket_dir_is_inside_a_per_run_tempdir(self, dispatcher):
        assert dispatcher._sock_dir.name.startswith("raptor-llm-test-")

    def test_shutdown_removes_socket_dir(self, fake_creds):
        d = LLMDispatcher(run_id="ephemeral", creds=fake_creds, token_ttl_s=60)
        sock_dir = d._sock_dir
        d.shutdown()
        assert not sock_dir.exists()


# ---------------------------------------------------------------------------
# L2 — peer-UID verification
# ---------------------------------------------------------------------------


class TestLayer2PeerUidVerification:

    def test_peer_uid_lookup_returns_self_uid(self, dispatcher):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as c:
            c.connect(str(dispatcher.socket_path))
            # Server does the lookup on its accepted side — but we
            # can also probe our own side as sanity. Same process,
            # same UID, so this is just confirming the mechanism
            # works on the test platform.
            uid_self = _peer_uid(c)
            # On Linux/macOS the lookup should succeed; on other
            # platforms it returns None (and the dispatcher would
            # reject the connection, not what's tested here).
            if sys.platform in ("linux", "darwin"):
                assert uid_self == os.getuid()


# ---------------------------------------------------------------------------
# L3 — token authentication
# ---------------------------------------------------------------------------


class TestLayer3TokenAuth:

    def _post(self, dispatcher, headers: dict[str, str]) -> httpx.Response:
        transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
        with httpx.Client(transport=transport, timeout=10.0) as c:
            return c.post(
                "http://_/anthropic/v1/messages",
                content=b'{"x":1}',
                headers=headers,
            )

    def test_request_without_token_is_rejected(self, dispatcher):
        r = self._post(dispatcher, headers={})
        assert r.status_code == 401
        assert "missing token" in r.text

    def test_request_with_unknown_token_is_rejected(self, dispatcher):
        r = self._post(dispatcher, headers={_TOKEN_HEADER: "totally-invented-token"})
        assert r.status_code == 401
        assert "unknown token" in r.text

    @pytest.mark.upstream_forward
    def test_request_with_valid_token_passes_token_check(
        self, dispatcher, monkeypatch,
    ):
        """A valid token reaches a captive upstream and returns its reply."""
        from dataclasses import replace

        with ExitStack() as cleanup:
            upstream = _CaptiveUpstream()
            cleanup.callback(upstream.shutdown)
            monkeypatch.setitem(
                dispatcher._rules, "anthropic",
                replace(dispatcher._rules["anthropic"], upstream_base_url=upstream.base_url),
            )
            _socket_path, fd = dispatcher.allocate_worker(label="test-l3")
            token = read_and_close(fd, 64).decode().strip()
            r = self._post(dispatcher, headers={_TOKEN_HEADER: token})
            assert r.status_code == 200
            assert r.json()["id"] == "msg_test"
            assert upstream.captured["path"] == "/v1/messages"
            assert upstream.captured["body"] == b'{"x":1}'


# ---------------------------------------------------------------------------
# L4 — token lifecycle (single-use, budget, TTL)
# ---------------------------------------------------------------------------


class TestLayer4TokenLifecycle:

    @pytest.mark.upstream_forward
    def test_token_budget_exhaustion(self, fake_creds, tmp_path):
        # Budget enforcement is gate logic — must not depend on the
        # real anthropic.com upstream (CI may have no network).
        # Point the anthropic rule at a captive in-process server so
        # the first two requests resolve quickly and we observe the
        # gate's third-request rejection deterministically.
        with ExitStack() as cleanup:
            upstream = _CaptiveUpstream()
            cleanup.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="budget", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=3600, token_budget=2,
            )
            cleanup.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            _socket_path, fd = d.allocate_worker(label="budget-test")
            token = read_and_close(fd, 64).decode().strip()
            transport = httpx.HTTPTransport(uds=str(d.socket_path))
            with httpx.Client(transport=transport, timeout=5.0) as c:
                # First two consume budget. Both pass token check.
                for _ in range(2):
                    r = c.post("http://_/anthropic/v1/messages",
                               content=b"{}",
                               headers={_TOKEN_HEADER: token})
                    assert "missing token" not in r.text
                    assert "unknown token" not in r.text
                    assert "exhausted" not in r.text
                # Third must be rejected with budget exhausted.
                r = c.post("http://_/anthropic/v1/messages",
                           content=b"{}",
                           headers={_TOKEN_HEADER: token})
                assert r.status_code == 401
                assert "exhausted" in r.text

    def test_token_expiry(self, fake_creds, tmp_path):
        d = LLMDispatcher(
            run_id="expiry", creds=fake_creds,
            audit_path=tmp_path / "audit.jsonl",
            token_ttl_s=0,  # immediate expiry
            token_budget=100,
        )
        try:
            _socket_path, fd = d.allocate_worker(label="expiry-test")
            token = read_and_close(fd, 64).decode().strip()
            # No need to ``time.sleep(0.05)`` here — with
            # ``token_ttl_s=0`` the dispatcher sets
            # ``expires_at == issued_at``, so the *next* call into
            # ``_validate_token`` (the POST below) compares its
            # ``now`` against the issuance instant and immediately
            # finds ``now >= rec.expires_at``. The old sleep was
            # defensive against the historical case where
            # ``token_ttl_s`` was a relative offset added at the
            # validation side (so a non-zero ``ttl`` was needed to
            # guarantee elapsed time), and it occasionally flaked
            # on slow CI runners.
            transport = httpx.HTTPTransport(uds=str(d.socket_path))
            with httpx.Client(transport=transport, timeout=5.0) as c:
                r = c.post("http://_/anthropic/v1/messages",
                           content=b"{}",
                           headers={_TOKEN_HEADER: token})
                assert r.status_code == 401
                assert "expired" in r.text
                # The rejection carries the token age vs configured
                # TTL so an operator can tell a worker that outlived
                # its TTL from a clock/config anomaly.
                assert "age " in r.text
                assert "ttl 0s" in r.text
        finally:
            d.shutdown()

    def test_revoked_token_is_rejected(self, dispatcher):
        _socket_path, fd = dispatcher.allocate_worker(label="revoke")
        token = read_and_close(fd, 64).decode().strip()
        # Manually flip status — what happens on connection close
        # in production.
        with dispatcher._tokens_lock:
            dispatcher._tokens[token].status = "revoked"
        transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.post("http://_/anthropic/v1/messages",
                       content=b"{}",
                       headers={_TOKEN_HEADER: token})
            assert r.status_code == 401
            assert "revoked" in r.text

    # ---- renewal (the L4 refresh contract) ----------------------------
    #
    # A still-valid worker token may re-arm its TTL window via
    # POST /_token/renew on the UDS plane. The TTL bounds
    # time-since-last-renewal; expiry stays a hard 401 for any
    # client that stops renewing (the tests above are unchanged).

    @staticmethod
    def _mint_worker_token(d) -> str:
        _socket_path, fd = d.allocate_worker(label="renew-test")
        token = read_and_close(fd, 64).decode().strip()
        return token

    def test_renew_rearms_expiry_window(self, dispatcher):
        token = self._mint_worker_token(dispatcher)
        rec = dispatcher._tokens[token]
        original_expiry = rec.expires_at
        time.sleep(0.05)
        transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.post("http://_/_token/renew",
                       headers={_TOKEN_HEADER: token})
        assert r.status_code == 200
        data = r.json()
        assert data["ttl_s"] == 3600
        assert data["expires_at"] > original_expiry
        assert rec.expires_at == data["expires_at"]
        ev = _wait_for_audit_event(dispatcher, "token.renew")
        assert ev is not None
        assert ev["status"] == "ok"
        # Correlation prefix only — never the full token.
        assert ev["token_id"] == token[:12]

    def test_expired_token_cannot_renew(self, fake_creds, tmp_path):
        """Renewal extends live tokens; it never resurrects dead ones.
        A worker that let its token expire gets the same hard 401 on
        the renew endpoint as on any dispatch request."""
        d = LLMDispatcher(
            run_id="renew-expired", creds=fake_creds,
            audit_path=tmp_path / "audit.jsonl",
            token_ttl_s=0, token_budget=10,
        )
        try:
            token = self._mint_worker_token(d)
            transport = httpx.HTTPTransport(uds=str(d.socket_path))
            with httpx.Client(transport=transport, timeout=5.0) as c:
                r = c.post("http://_/_token/renew",
                           headers={_TOKEN_HEADER: token})
            assert r.status_code == 401
            assert "expired" in r.text
        finally:
            d.shutdown()

    def test_child_token_cannot_renew(self, dispatcher):
        """Scoped child tokens are not renewable — their short TTL is
        sized by the minting caller to the child's run length."""
        token, _info = dispatcher.allocate_child(
            "child-renew", budget_usd=1.0,
        )
        transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.post("http://_/_token/renew",
                       headers={_TOKEN_HEADER: token})
        assert r.status_code == 403
        assert "worker token" in r.text

    def test_renew_refused_on_tcp_plane(self, dispatcher):
        """The renewal endpoint does not exist off the peer-UID-
        verified socket: child tokens get 403, worker tokens are
        refused by the TCP plane wholesale (401)."""
        port = dispatcher.enable_loopback_listener()
        child_token, _info = dispatcher.allocate_child(
            "tcp-child", budget_usd=1.0,
        )
        worker_token = self._mint_worker_token(dispatcher)
        with httpx.Client(timeout=5.0) as c:
            r = c.post(
                f"http://127.0.0.1:{port}/_token/renew",
                headers={"Authorization": f"Bearer {child_token}"},
            )
            assert r.status_code == 403
            r = c.post(
                f"http://127.0.0.1:{port}/_token/renew",
                headers={_TOKEN_HEADER: worker_token},
            )
            assert r.status_code == 401
            assert "not accepted" in r.text

    def test_renew_is_post_only(self, dispatcher):
        token = self._mint_worker_token(dispatcher)
        transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.get("http://_/_token/renew",
                      headers={_TOKEN_HEADER: token})
        assert r.status_code == 405

    @pytest.mark.upstream_forward
    def test_client_auth_renews_proactively(self, fake_creds, tmp_path):
        """The worker-side httpx client re-arms the token before each
        request when inside the renewal margin (ttl <= 2x margin floor
        here, so every request renews) — no worker code changes, no
        env/FD contract changes."""
        from core.llm.dispatcher.client import _make_httpx_client

        with ExitStack() as cleanup:
            upstream = _CaptiveUpstream()
            cleanup.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="renew-client", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=30, token_budget=100,
            )
            cleanup.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            token = self._mint_worker_token(d)
            rec = d._tokens[token]
            with _make_httpx_client(str(d.socket_path), token) as c:
                r1 = c.post("http://_/anthropic/v1/messages", content=b"{}")
                assert r1.status_code == 200
                expiry_after_first = rec.expires_at
                time.sleep(0.1)
                r2 = c.post("http://_/anthropic/v1/messages", content=b"{}")
                assert r2.status_code == 200
            assert expiry_after_first > rec.issued_at + 29
            assert rec.expires_at > expiry_after_first
            renews = [
                e for e in _read_audit(d) if e["event"] == "token.renew"
            ]
            assert len(renews) >= 2

    def test_renew_transport_failure_never_fails_caller(self):
        """Reviewer PoC-C inverted: the renewal leg is out-of-band on a
        dedicated client, so a transport-level failure there (timeout,
        dead socket) must never surface as the caller's request
        failing — the main request proceeds and its own status stays
        authoritative."""
        from core.llm.dispatcher.client import _TokenRenewalAuth

        def _renew_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("renew leg timed out")

        def _main_handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True})

        renew_client = httpx.Client(
            transport=httpx.MockTransport(_renew_handler),
        )
        auth = _TokenRenewalAuth("tok-abc", renew_client=renew_client)
        with httpx.Client(
            transport=httpx.MockTransport(_main_handler), auth=auth,
        ) as c:
            # First request: expiry unknown -> renewal fires (and its
            # transport blows up); the caller's request must succeed.
            r = c.post("http://_/anthropic/v1/messages", content=b"{}")
        assert r.status_code == 200

    def test_broken_renewal_plane_warns_once_after_streak(self, caplog):
        """A permanently broken renewal plane must not stay silent
        until the token hard-401s at TTL, hours later: after N
        consecutive renewal failures the client emits exactly ONE
        WARNING (further failures stay quiet; a success resets the
        latch so a later broken streak warns again)."""
        from core.llm.dispatcher.client import (
            _RENEW_FAILURE_WARN_THRESHOLD,
            _TokenRenewalAuth,
        )

        def _renew_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("renewal plane down")

        renew_client = httpx.Client(
            transport=httpx.MockTransport(_renew_handler),
        )
        auth = _TokenRenewalAuth("tok-warn", renew_client=renew_client)

        def _renewals(n: int) -> None:
            for _ in range(n):
                # Force each attempt due (the backoff scheduling is
                # covered elsewhere; this test targets the streak
                # accounting).
                auth._expires_at = None
                auth._maybe_renew()

        with caplog.at_level(logging.DEBUG, logger="core.llm.dispatcher.client"):
            _renewals(_RENEW_FAILURE_WARN_THRESHOLD - 1)
            warnings = [
                r for r in caplog.records if r.levelno == logging.WARNING
            ]
            assert warnings == []  # below threshold: DEBUG only
            _renewals(1)
            warnings = [
                r for r in caplog.records if r.levelno == logging.WARNING
            ]
            assert len(warnings) == 1
            assert "consecutive" in warnings[0].getMessage()
            # Further failures do not spam.
            _renewals(3)
            warnings = [
                r for r in caplog.records if r.levelno == logging.WARNING
            ]
            assert len(warnings) == 1

    def test_renewal_success_resets_failure_streak(self, caplog):
        """HTTP-status failures count toward the streak too, and one
        success resets both the counter and the warn latch."""
        from core.llm.dispatcher.client import (
            _RENEW_FAILURE_WARN_THRESHOLD,
            _TokenRenewalAuth,
        )

        responses: list[httpx.Response] = []

        def _renew_handler(request: httpx.Request) -> httpx.Response:
            return responses.pop(0)

        renew_client = httpx.Client(
            transport=httpx.MockTransport(_renew_handler),
        )
        auth = _TokenRenewalAuth("tok-reset", renew_client=renew_client)

        def _renewals(n: int) -> None:
            for _ in range(n):
                auth._expires_at = None
                auth._maybe_renew()

        with caplog.at_level(logging.DEBUG, logger="core.llm.dispatcher.client"):
            # A near-threshold 5xx streak, then a success.
            responses.extend(
                httpx.Response(500)
                for _ in range(_RENEW_FAILURE_WARN_THRESHOLD - 1)
            )
            responses.append(httpx.Response(200, json={
                "expires_at": time.time() + 3600, "ttl_s": 3600,
            }))
            _renewals(_RENEW_FAILURE_WARN_THRESHOLD)
            assert not [
                r for r in caplog.records if r.levelno == logging.WARNING
            ]
            # A fresh full streak after the reset warns (once).
            responses.extend(
                httpx.Response(503)
                for _ in range(_RENEW_FAILURE_WARN_THRESHOLD)
            )
            _renewals(_RENEW_FAILURE_WARN_THRESHOLD)
            warnings = [
                r for r in caplog.records if r.levelno == logging.WARNING
            ]
            assert len(warnings) == 1

    @pytest.mark.slow
    @pytest.mark.upstream_forward
    def test_client_renewal_outlives_original_ttl(self, fake_creds, tmp_path):
        """End-to-end regression for the incident class: a worker that
        keeps dispatching PAST the original TTL keeps a live token
        (each request re-arms the window), while the raw non-renewing
        client above (test_token_expiry) still hard-401s at TTL."""
        from core.llm.dispatcher.client import _make_httpx_client

        with ExitStack() as cleanup:
            upstream = _CaptiveUpstream()
            cleanup.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="renew-outlive", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=2, token_budget=100,
            )
            cleanup.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            token = self._mint_worker_token(d)
            issued_at = d._tokens[token].issued_at
            original_expiry = d._tokens[token].expires_at
            requests_after_original_expiry = 0
            deadline = issued_at + 3.0   # 1.5x the 2s TTL
            with _make_httpx_client(str(d.socket_path), token) as c:
                while time.time() < deadline:
                    request_started = time.time()
                    r = c.post(
                        "http://_/anthropic/v1/messages", content=b"{}",
                    )
                    assert r.status_code == 200, r.text
                    assert "expired" not in r.text
                    if request_started > original_expiry:
                        requests_after_original_expiry += 1
                    time.sleep(0.25)
                assert requests_after_original_expiry > 0, (
                    "no successful request started after the original token expiry"
                )


# ---------------------------------------------------------------------------
# L5 — audit log
# ---------------------------------------------------------------------------


class TestLayer5AuditLog:

    def test_server_start_is_logged(self, dispatcher):
        events = _read_audit(dispatcher)
        assert any(e["event"] == "server.start" for e in events)

    def test_token_issue_is_logged(self, dispatcher):
        _socket_path, fd = dispatcher.allocate_worker(label="audit-test")
        os.close(fd)
        events = _read_audit(dispatcher)
        issued = [e for e in events if e["event"] == "token.issue"]
        assert len(issued) >= 1
        assert issued[-1]["worker_label"] == "audit-test"
        # Token id is the 12-char prefix, not the full secret.
        assert len(issued[-1]["token_id"]) == 12

    def test_token_reject_is_logged(self, dispatcher):
        transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
        with httpx.Client(transport=transport, timeout=5.0) as c:
            c.post("http://_/anthropic/v1/messages",
                   content=b"{}",
                   headers={_TOKEN_HEADER: "wrong-token"})
        events = _read_audit(dispatcher)
        rejects = [e for e in events if e["event"] == "token.reject"]
        assert len(rejects) >= 1
        assert rejects[-1]["status"] == "reject"
        assert rejects[-1]["reason"] == "unknown token"

    def test_audit_does_not_log_token_value(self, dispatcher):
        _socket_path, fd = dispatcher.allocate_worker(label="leak-check")
        token = read_and_close(fd, 64).decode().strip()
        events = _read_audit(dispatcher)
        for e in events:
            for value in e.values():
                if isinstance(value, str):
                    assert token not in value, f"full token leaked into audit: {e}"


# ---------------------------------------------------------------------------
# E2E — captive upstream + real httpx client through UDS
# ---------------------------------------------------------------------------


class _CaptiveUpstream:
    """Tiny HTTP server in a thread that records exactly one request
    and replies with a fixed JSON body. The dispatcher's
    ``upstream_base_url`` is rewritten to point here for the duration
    of the test, so we observe the real bytes the dispatcher would
    send to the actual provider."""

    def __init__(self):
        import http.server

        self.captured: dict = {}
        self_outer = self

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a, **_kw):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                self_outer.captured["method"] = self.command
                self_outer.captured["path"] = self.path
                self_outer.captured["headers"] = {k: v for k, v in self.headers.items()}
                self_outer.captured["body"] = body
                resp = b'{"id":"msg_test","content":"hello"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _H)
        with ExitStack() as cleanup:
            self._thread = start_http_server(self._server, cleanup.callback)
            self.host, self.port = self._server.server_address
            self._cleanup = cleanup.pop_all()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def shutdown(self):
        self._cleanup.close()


@pytest.mark.upstream_forward
class TestE2ECredentialIsolation:
    """Drive a real httpx client through the UDS, with the
    dispatcher's upstream rewritten to a captive HTTP server, and
    assert (a) the request reaches the upstream, (b) the worker's
    dummy auth header is stripped, (c) the parent's real key is
    injected, (d) the response streams back unchanged."""

    def _setup(self, fake_creds, tmp_path):
        with ExitStack() as rollback:
            upstream = _CaptiveUpstream()
            rollback.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="e2e", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=3600, token_budget=100,
            )
            rollback.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            rollback.pop_all()
            return d, upstream

    def test_e2e_credentials_injected_dummy_stripped(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            d, upstream = self._setup(fake_creds, tmp_path)
            cleanup.callback(upstream.shutdown)
            cleanup.callback(d.shutdown)
            _, fd = d.allocate_worker(label="e2e")
            token = read_and_close(fd, 64).decode().strip()

            transport = httpx.HTTPTransport(uds=str(d.socket_path))
            with httpx.Client(transport=transport, timeout=10.0) as client:
                resp = client.post(
                    "http://_/anthropic/v1/messages",
                    headers={
                        _TOKEN_HEADER: token,
                        # Worker's SDK passes ``api_key='dummy-not-used'``
                        # which becomes this header. Dispatcher must
                        # strip it before forwarding upstream.
                        "x-api-key": "dummy-not-used",
                        "Content-Type": "application/json",
                    },
                    content=b'{"model":"claude-3-haiku","messages":[]}',
                )

            # ---- response streamed back unchanged ----
            assert resp.status_code == 200
            assert resp.json()["id"] == "msg_test"

            # ---- dispatcher hit the right upstream path ----
            assert upstream.captured["method"] == "POST"
            assert upstream.captured["path"] == "/v1/messages"

            # ---- credential isolation invariants ----
            sent_headers = {k.lower(): v for k, v in upstream.captured["headers"].items()}
            # 1. Dummy key must NOT have flowed upstream
            assert sent_headers.get("x-api-key") != "dummy-not-used"
            # 2. Real key MUST have been injected
            assert sent_headers.get("x-api-key") == "real-secret-anthropic-key-NOT-LEAKED"
            # 3. Anthropic-version header injected by the rule
            assert sent_headers.get("anthropic-version") == "2023-06-01"
            # 4. Token header MUST NOT have been forwarded upstream
            assert "x-raptor-token" not in sent_headers

            # ---- request body passed through unchanged ----
            assert upstream.captured["body"] == b'{"model":"claude-3-haiku","messages":[]}'

    def test_e2e_audit_records_dispatch_without_body(self, fake_creds, tmp_path):
        with ExitStack() as cleanup:
            d, upstream = self._setup(fake_creds, tmp_path)
            cleanup.callback(upstream.shutdown)
            cleanup.callback(d.shutdown)
            _, fd = d.allocate_worker(label="audit-e2e")
            token = read_and_close(fd, 64).decode().strip()

            transport = httpx.HTTPTransport(uds=str(d.socket_path))
            with httpx.Client(transport=transport, timeout=10.0) as c:
                c.post(
                    "http://_/anthropic/v1/messages",
                    headers={_TOKEN_HEADER: token},
                    content=b'{"prompt":"sensitive-content-must-not-be-logged"}',
                )

            ev = _wait_for_audit_event(d, "request.dispatch")
            assert ev is not None, "request.dispatch did not appear in audit log"
            assert ev["worker_label"] == "audit-e2e"
            assert ev["status"] == "ok"
            # Body content must NOT be in the audit log.
            for value in ev.values():
                if isinstance(value, str):
                    assert "sensitive-content-must-not-be-logged" not in value


# ---------------------------------------------------------------------------
# Spawn helper — token via inherited FD, NOT via env or argv
# ---------------------------------------------------------------------------


@pytest.mark.upstream_forward
class TestRealAnthropicSDKThroughDispatcher:
    """The strongest in-process E2E: a real ``anthropic.Anthropic``
    SDK client built via ``make_anthropic_client`` makes a request,
    the dispatcher forwards to a captive HTTP server, the response
    flows back through the SDK's deserialiser. Proves that the
    base_url + dummy api_key + UDS transport combination is one the
    stock SDK actually accepts."""

    def _setup(self, fake_creds, tmp_path):
        with ExitStack() as rollback:
            upstream = _CaptiveUpstream()
            rollback.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="sdk-e2e", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=3600, token_budget=100,
            )
            rollback.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            rollback.pop_all()
            return d, upstream

    def test_real_anthropic_sdk_call_succeeds(self, fake_creds, tmp_path):
        """Build the client via ``make_anthropic_client`` (the actual
        worker-side helper), call ``messages.create``, assert the SDK
        parsed the response and the dispatcher injected real creds."""
        pytest.importorskip("anthropic")
        from core.llm.dispatcher.client import make_anthropic_client

        with ExitStack() as cleanup:
            d, upstream = self._setup(fake_creds, tmp_path)
            cleanup.callback(upstream.shutdown)
            cleanup.callback(d.shutdown)
            anthropic_response_body = json.dumps({
                "id": "msg_e2e_test",
                "type": "message",
                "role": "assistant",
                "model": "claude-3-haiku-20240307",
                "content": [{"type": "text", "text": "hello from dispatcher"}],
                "stop_reason": "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 5, "output_tokens": 4},
            }).encode("utf-8")
            upstream._server.RequestHandlerClass.do_POST = (
                self._make_post_handler(upstream, anthropic_response_body)
            )
            _socket_path, fd = d.allocate_worker(label="sdk-e2e")
            token = read_and_close(fd, 64).decode().strip()

            client = make_anthropic_client(
                socket_path=str(d.socket_path),
                token=token,
            )
            try:
                msg = client.messages.create(
                    model="claude-3-haiku-20240307",
                    max_tokens=64,
                    messages=[{"role": "user", "content": "ping"}],
                )
            finally:
                client.close()

            # ---- SDK parsed the response correctly ----
            assert msg.id == "msg_e2e_test"
            assert msg.content[0].text == "hello from dispatcher"

            # ---- credential isolation invariants on the upstream ----
            sent_headers = {k.lower(): v for k, v in upstream.captured["headers"].items()}
            assert sent_headers.get("x-api-key") == "real-secret-anthropic-key-NOT-LEAKED"
            # SDK sends api_key='dummy-not-used' as x-api-key; dispatcher must strip
            assert sent_headers.get("x-api-key") != "dummy-not-used"
            # Capability token must NOT have flowed upstream
            assert "x-raptor-token" not in sent_headers
            # Anthropic version header injected by the rule
            assert sent_headers.get("anthropic-version") == "2023-06-01"

            # ---- request body is the SDK's actual JSON ----
            req_body = json.loads(upstream.captured["body"])
            assert req_body["model"] == "claude-3-haiku-20240307"
            assert req_body["messages"][0]["content"] == "ping"

            # ---- upstream path is exactly ``/v1/messages`` ----
            # Pins the contract that the worker base_url + dispatcher
            # prefix-strip + SDK's own ``/v1/messages`` append produce
            # the right upstream path. A regression that returns to
            # the old doubled-``/v1/v1/messages`` shape would fail
            # against the real Anthropic 404 in production without
            # this assertion.
            assert upstream.captured["path"] == "/v1/messages", (
                f"upstream path = {upstream.captured['path']!r} "
                "— expected '/v1/messages'. If this fails with "
                "'/v1/v1/messages' the worker base_url has been "
                "set to 'http://_/anthropic/v1' instead of "
                "'http://_/anthropic' (SDK appends /v1 itself)."
            )

    def _make_post_handler(self, upstream, response_body):
        """Closure that captures one request and replies with
        ``response_body``. Used to swap in payload-shape responses
        per-test without rebuilding the captive server class."""
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length) if length else b""
            upstream.captured["method"] = self.command
            upstream.captured["path"] = self.path
            upstream.captured["headers"] = {k: v for k, v in self.headers.items()}
            upstream.captured["body"] = body
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(response_body)))
            self.end_headers()
            self.wfile.write(response_body)
        return do_POST


@pytest.mark.upstream_forward
class TestSubprocessE2E:
    """The fullest end-to-end: spawn a real subprocess via
    ``spawn_worker``, have it import the stock anthropic SDK, make a
    call, return the response. Subprocess gets NO API keys in env —
    if anything reaches the captive upstream with the real key in
    place, the dispatcher's whole chain works."""

    def test_subprocess_uses_dispatcher_with_no_keys_in_env(
        self, fake_creds, tmp_path
    ):
        pytest.importorskip("anthropic")
        from core.llm.dispatcher.spawn import spawn_worker

        with ExitStack() as cleanup:
            upstream = _CaptiveUpstream()
            cleanup.callback(upstream.shutdown)
            anthropic_response_body = json.dumps({
                "id": "msg_subproc",
                "type": "message",
                "role": "assistant",
                "model": "claude-3-haiku-20240307",
                "content": [{"type": "text", "text": "subprocess hello"}],
                "stop_reason": "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 5, "output_tokens": 3},
            }).encode("utf-8")
            def do_POST(handler):
                length = int(handler.headers.get("Content-Length", "0"))
                body = handler.rfile.read(length) if length else b""
                upstream.captured["method"] = handler.command
                upstream.captured["path"] = handler.path
                upstream.captured["headers"] = {k: v for k, v in handler.headers.items()}
                upstream.captured["body"] = body
                handler.send_response(200)
                handler.send_header("Content-Type", "application/json")
                handler.send_header("Content-Length", str(len(anthropic_response_body)))
                handler.end_headers()
                handler.wfile.write(anthropic_response_body)
            upstream._server.RequestHandlerClass.do_POST = do_POST
            d = LLMDispatcher(
                run_id="subproc-e2e", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=60, token_budget=10,
            )
            cleanup.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            # Worker script: read token, build anthropic client via
            # the official helper, call messages.create, assert no
            # API keys are in env, write SDK response to stdout.
            worker_src = tmp_path / "worker.py"
            worker_src.write_text(
                "import json, os, sys\n"
                "# Confirm the worker has NO API keys in env — that's\n"
                "# the whole point of credential isolation.\n"
                "for k in os.environ:\n"
                "    if 'API_KEY' in k or 'API_TOKEN' in k:\n"
                "        sys.exit(f'leaked key in env: {k}')\n"
                "from core.llm.dispatcher.client import make_anthropic_client\n"
                "client = make_anthropic_client()\n"
                "msg = client.messages.create(\n"
                "    model='claude-3-haiku-20240307',\n"
                "    max_tokens=64,\n"
                "    messages=[{'role': 'user', 'content': 'subproc ping'}],\n"
                ")\n"
                "client.close()\n"
                "sys.stdout.write(json.dumps({'id': msg.id, 'text': msg.content[0].text}))\n",
                encoding="utf-8",
            )
            import subprocess
            proc = spawn_worker(
                d,
                cmd=[sys.executable, "-B", str(worker_src)],
                label="subproc-e2e",
                # Crucially: NO LLM_API_KEY_VARS in env. PYTHONPATH so
                # the worker can import core.llm.dispatcher.client.
                env={
                    "PATH": os.environ.get("PATH", ""),
                    # Repo root: this file is at
                    # ``core/llm/dispatcher/tests/test_dispatcher.py`` so
                    # five ``dirname`` calls reach the repo root. Setting
                    # PYTHONPATH to ``core/`` (one fewer dirname) would
                    # cause the worker's ``import json`` to resolve to
                    # ``core/json/`` instead of stdlib.
                    "PYTHONPATH": os.pathsep.join(dict.fromkeys((
                        os.path.dirname(os.path.dirname(os.path.dirname(
                            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
                        ))),
                        # Preserve the exact import roots already admitted to
                        # this Python test runtime, including pinned SDK ABI
                        # layers outside its base venv. No credentials or other
                        # parent environment variables are forwarded.
                        *(path for path in sys.path if type(path) is str and path),
                    ))),
                },
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            # 30s, not 15s: this 1-deep Python subprocess (worker.py
            # imports anthropic + core.llm) takes ~10-12s in isolation
            # but can exceed 15s on a contended xdist runner. 30s
            # matches the timeout used by the grandchild-relay sibling
            # in core/llm/tests/test_dispatcher_integration.py.
            stdout, stderr = proc.communicate(timeout=30)
            assert proc.returncode == 0, (
                f"worker failed: rc={proc.returncode} "
                f"stdout={stdout.decode()!r} stderr={stderr.decode()!r}"
            )

            # ---- response made it back through dispatcher → SDK → stdout ----
            payload = json.loads(stdout.decode())
            assert payload["id"] == "msg_subproc"
            assert payload["text"] == "subprocess hello"

            # ---- the dispatcher injected the real key on the upstream ----
            sent_headers = {k.lower(): v for k, v in upstream.captured["headers"].items()}
            assert sent_headers.get("x-api-key") == "real-secret-anthropic-key-NOT-LEAKED"
            assert "x-raptor-token" not in sent_headers

            # ---- request body shape matches what the SDK in the subprocess sent ----
            req = json.loads(upstream.captured["body"])
            assert req["model"] == "claude-3-haiku-20240307"
            assert req["messages"][0]["content"] == "subproc ping"


class TestChildPlaneSocket:
    """The second UDS (``child_socket_path``) is the ONLY dispatcher
    socket sandbox bridges may terminate on: scoped child tokens
    dispatch, but worker tokens, ``/_child/*`` management, and
    ``/_token/renew`` are refused — the bridge relay runs as the host
    UID, so a passing peer-UID check says nothing about the in-sandbox
    originator."""

    def _worker_token(self, d) -> str:
        _sock, fd = d.allocate_worker(label="victim-worker")
        token = read_and_close(fd, 64).decode().strip()
        return token

    def test_child_socket_exists_next_to_worker_socket(self, dispatcher):
        assert dispatcher.child_socket_path.exists()
        assert dispatcher.child_socket_path.parent == \
            dispatcher.socket_path.parent
        assert dispatcher.child_socket_path.name == "llm-child.sock"

    def test_worker_token_refused_on_child_plane(self, dispatcher):
        token = self._worker_token(dispatcher)
        transport = httpx.HTTPTransport(
            uds=str(dispatcher.child_socket_path),
        )
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.post("http://_/anthropic/v1/messages",
                       content=b"{}", headers={_TOKEN_HEADER: token})
            assert r.status_code == 401
            assert "not accepted" in r.text
            r = c.post("http://_/_token/renew",
                       headers={_TOKEN_HEADER: token})
            assert r.status_code == 401
            assert "not accepted" in r.text

    def test_child_token_cannot_renew_on_child_plane(self, dispatcher):
        token, _info = dispatcher.allocate_child(
            "bridged-child", budget_usd=1.0,
        )
        transport = httpx.HTTPTransport(
            uds=str(dispatcher.child_socket_path),
        )
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.post("http://_/_token/renew",
                       headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 403

    def test_child_admin_refused_on_child_plane(self, dispatcher):
        token, _info = dispatcher.allocate_child(
            "bridged-child", budget_usd=1.0,
        )
        transport = httpx.HTTPTransport(
            uds=str(dispatcher.child_socket_path),
        )
        with httpx.Client(transport=transport, timeout=5.0) as c:
            r = c.post("http://_/_child/mint",
                       json={"budget_usd": 1.0},
                       headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 403

    @pytest.mark.upstream_forward
    def test_child_token_dispatches_on_child_plane(self, fake_creds, tmp_path):
        """The reduced plane still serves its purpose: a scoped child
        token's model call forwards upstream."""
        with ExitStack() as cleanup:
            upstream = _CaptiveUpstream()
            cleanup.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="child-plane", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=3600, token_budget=100,
            )
            cleanup.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            # This test checks forwarding on the reduced IPC plane. Keep the
            # separately bounded cold confinement-worker startup outside the
            # HTTP client's five-second request timeout; still engage the real
            # worker, rather than bypassing its fail-closed readiness check.
            from core.llm.dispatcher.usage_scan_jail import get_usage_scan_jail
            get_usage_scan_jail().ensure_available()
            token, _info = d.allocate_child("bridged-child", budget_usd=5.0)
            transport = httpx.HTTPTransport(uds=str(d.child_socket_path))
            with httpx.Client(transport=transport, timeout=5.0) as c:
                r = c.post(
                    "http://_/anthropic/v1/messages",
                    json={"model": "claude-3-haiku-20240307",
                          "messages": []},
                    headers={"Authorization": f"Bearer {token}"},
                )
            assert r.status_code == 200

    def test_stolen_worker_token_cannot_renew_through_bridge(
        self, fake_creds, tmp_path,
    ):
        """Reviewer PoC-D inverted: the exact sandbox relay
        (core/sandbox/_proxy_bridge._run_bridges), now pointed at the
        child-plane socket the way skill_dispatch wires it — a stolen
        worker token gets 401, not a renewed TTL window."""
        pytest.importorskip("core.sandbox._proxy_bridge")
        from core.sandbox._proxy_bridge import _run_bridges

        d = LLMDispatcher(
            run_id="bridge-renew", creds=fake_creds,
            audit_path=tmp_path / "audit.jsonl",
            token_ttl_s=3600, token_budget=100,
        )
        death_w = None
        try:
            token = self._worker_token(d)
            rec = d._tokens[token]
            original_expiry = rec.expires_at

            # The bridge binds port 0 itself and reports the real port
            # through ready_cb — no bind/close/rebind probe (TOCTOU:
            # another process can take the probed port in the gap) and
            # no fixed readiness sleep.
            ready = threading.Event()
            bound: list[int] = []

            def _on_ready(listeners: list[tuple[int, str]]) -> None:
                bound.append(listeners[0][0])
                ready.set()

            death_r, death_w = os.pipe()
            threading.Thread(
                target=_run_bridges,
                args=([(0, str(d.child_socket_path))], death_r),
                kwargs={"ready_cb": _on_ready},
                daemon=True,
            ).start()
            assert ready.wait(timeout=10), "bridge never reported ready"
            port = bound[0]

            with httpx.Client(timeout=5.0) as c:
                r = c.post(
                    f"http://127.0.0.1:{port}/_token/renew",
                    headers={_TOKEN_HEADER: token},
                )
            assert r.status_code == 401
            assert "not accepted" in r.text
            assert rec.expires_at == original_expiry
        finally:
            if death_w is not None:
                os.write(death_w, b"x")
                os.close(death_w)
            d.shutdown()


class TestSpawnHelperTokenIsolation:

    def test_token_arrives_via_inherited_fd_not_env(self, fake_creds, tmp_path):
        from core.llm.dispatcher.spawn import spawn_worker

        d = LLMDispatcher(
            run_id="spawn", creds=fake_creds,
            audit_path=tmp_path / "audit.jsonl",
            token_ttl_s=60, token_budget=10,
        )
        try:
            # Worker script reads token from FD, prints both the
            # token and the entire env (lowercased keys) so we can
            # assert the env never contains the token value.
            worker_src = (tmp_path / "worker.py")
            worker_src.write_text(
                "import os, sys\n"
                "fd = int(os.environ['RAPTOR_LLM_TOKEN_FD'])\n"
                "tok = os.read(fd, 64).decode().strip()\n"
                "os.close(fd)\n"
                "envdump = ';'.join(f'{k}={v}' for k, v in os.environ.items())\n"
                "sys.stdout.write(f'TOKEN={tok}\\nENV={envdump}\\n')\n",
                encoding="utf-8",
            )
            import subprocess
            proc = spawn_worker(
                d,
                cmd=[sys.executable, "-B", str(worker_src)],
                label="spawn-test",
                env={"PATH": os.environ.get("PATH", ""), "PYTHONPATH": os.environ.get("PYTHONPATH", "")},
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, stderr = proc.communicate(timeout=10)
            assert proc.returncode == 0, f"worker failed: {stderr.decode()}"
            output = stdout.decode()
            assert "TOKEN=" in output
            token_line = next(line for line in output.splitlines() if line.startswith("TOKEN="))
            env_line = next(line for line in output.splitlines() if line.startswith("ENV="))
            token_value = token_line[len("TOKEN="):]
            env_value = env_line[len("ENV="):]
            # The token value must not appear in env — that's the
            # whole point of FD-passing. RAPTOR_LLM_TOKEN_FD (the
            # FD number) is fine to be in env; the token VALUE is not.
            assert "RAPTOR_LLM_TOKEN_FD=" in env_value
            assert token_value not in env_value, (
                "token value leaked into worker's env — FD-passing failed"
            )
            assert len(token_value) >= 32   # url-safe 32 bytes -> 43 chars
        finally:
            d.shutdown()


# ---------------------------------------------------------------------------
# Regression — response Content-Encoding must survive forwarding
# ---------------------------------------------------------------------------


class _GzipCaptiveUpstream:
    """Captive HTTP server that gzip-encodes its response body and
    serves it with ``Content-Encoding: gzip`` — mirrors how Anthropic
    (always) and Gemini (often) reply in production."""

    def __init__(self, payload: bytes):
        import gzip
        import http.server

        compressed = gzip.compress(payload)

        class _H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_a, **_kw):
                return

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                _ = self.rfile.read(length) if length else b""
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(compressed)))
                self.end_headers()
                self.wfile.write(compressed)

        self._server = http.server.HTTPServer(("127.0.0.1", 0), _H)
        with ExitStack() as cleanup:
            self._thread = start_http_server(self._server, cleanup.callback)
            self.host, self.port = self._server.server_address
            self._cleanup = cleanup.pop_all()

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def shutdown(self):
        self._cleanup.close()


@pytest.mark.upstream_forward
class TestE2EResponseEncodingPreserved:
    """Regression: the dispatcher used to strip ``Content-Encoding``
    from upstream responses while forwarding the still-compressed
    ``iter_raw()`` bytes — workers received gzipped bytes labelled as
    plain, and the SDK's JSON parse choked on garbage (Gemini: char-0
    parse error; Anthropic: binary in the error string)."""

    def _setup(self, fake_creds, tmp_path, payload: bytes):
        with ExitStack() as rollback:
            upstream = _GzipCaptiveUpstream(payload)
            rollback.callback(upstream.shutdown)
            d = LLMDispatcher(
                run_id="gzip-e2e", creds=fake_creds,
                audit_path=tmp_path / "audit.jsonl",
                token_ttl_s=3600, token_budget=100,
            )
            rollback.callback(d.shutdown)
            from core.llm.dispatcher.auth import ProviderRule
            original = d._rules["anthropic"]
            d._rules["anthropic"] = ProviderRule(
                name=original.name,
                upstream_base_url=upstream.base_url,
                inject_headers=original.inject_headers,
                strip_request_headers=original.strip_request_headers,
            )
            rollback.pop_all()
            return d, upstream

    def test_gzipped_upstream_body_decompresses_at_worker(
        self, fake_creds, tmp_path,
    ):
        payload = b'{"id":"msg_test","content":"hello gzipped world"}'
        with ExitStack() as cleanup:
            d, upstream = self._setup(fake_creds, tmp_path, payload)
            cleanup.callback(upstream.shutdown)
            cleanup.callback(d.shutdown)
            _, fd = d.allocate_worker(label="gzip-e2e")
            token = read_and_close(fd, 64).decode().strip()

            transport = httpx.HTTPTransport(uds=str(d.socket_path))
            with httpx.Client(transport=transport, timeout=10.0) as client:
                resp = client.post(
                    "http://_/anthropic/v1/messages",
                    headers={
                        _TOKEN_HEADER: token,
                        "x-api-key": "dummy-not-used",
                        "Content-Type": "application/json",
                    },
                    content=b'{"model":"claude-3-haiku","messages":[]}',
                )

            assert resp.status_code == 200
            # With ``Content-Encoding: gzip`` preserved, httpx
            # auto-decompresses and ``resp.json()`` returns the
            # original payload. Pre-fix this raised JSONDecodeError
            # on the still-compressed bytes.
            assert resp.json() == {
                "id": "msg_test", "content": "hello gzipped world",
            }
            # And the worker's response headers retain the encoding
            # advertisement — without that signal httpx falls back
            # to opaque-bytes mode.
            ce = {k.lower(): v for k, v in resp.headers.items()}.get("content-encoding")
            assert ce == "gzip"


# ---------------------------------------------------------------------------
# Integration: dispatcher init must wire ``quiet_noisy_loggers()`` so the
# httpx / google.genai INFO chatter doesn't flood operator output.
# Closes the gap between the helper's unit tests (in
# ``core/llm/tests/test_log_quiet.py``) and the real LLM call path.
# ---------------------------------------------------------------------------


class TestQuietNoisyLoggersWired:

    def test_dispatcher_init_silences_noisy_third_party_loggers(
        self, fake_creds, tmp_path,
    ):
        """Regression guard: if a future refactor drops the
        ``quiet_noisy_loggers()`` call from ``LLMDispatcher._init_server``,
        every other test still passes — only operator runs show the
        flood. This test pins the wire."""
        import logging as _logging

        from core.llm.log_quiet import _NOISY_LOGGERS, _REDUNDANT_ERROR_LOGGERS
        from core.testing.logging_state import isolated_cli_logging

        # Reset to a known noisy state BEFORE constructing the
        # dispatcher — otherwise a stale process-wide setLevel
        # (from a previous test that ran the dispatcher) could
        # mask a missing wire here.
        with isolated_cli_logging(
            logger_names=(*_NOISY_LOGGERS, *_REDUNDANT_ERROR_LOGGERS),
        ), ExitStack() as cleanup:
            for name in _NOISY_LOGGERS:
                lg = _logging.getLogger(name)
                lg.setLevel(_logging.INFO)

            audit = tmp_path / "audit.jsonl"
            d = LLMDispatcher(
                run_id="quiet-wire-test", audit_path=audit,
                token_ttl_s=3600, token_budget=100, creds=fake_creds,
            )
            cleanup.callback(d.shutdown)
            # Every targeted logger landed at WARNING or stricter.
            # ``>=`` accommodates an operator override that
            # raised the level further (ERROR / CRITICAL).
            for name in _NOISY_LOGGERS:
                level = _logging.getLogger(name).level
                assert level >= _logging.WARNING, (
                    f"Logger {name!r}: expected WARNING+ after "
                    f"dispatcher init (means quiet_noisy_loggers "
                    f"is wired); got level={level}. Check that "
                    f"LLMDispatcher._init_server still calls "
                    f"core.llm.log_quiet.quiet_noisy_loggers."
                )
