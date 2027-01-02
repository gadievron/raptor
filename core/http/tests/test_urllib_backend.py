"""Tests for core.http.urllib_backend.UrllibClient (urllib3-backed)."""

from __future__ import annotations

from pkgutil import resolve_name as _mock_owner
from core.testing.module_bindings import mock_module_attribute

from contextlib import ExitStack

import gzip
from unittest.mock import MagicMock

import pytest

from packages.web.tests.http_server import start_http_server


from core.http import (
    DEFAULT_RETRIES,
    HttpError,
    Response,
    SizeLimitExceeded,
    default_client,
)
from core.http.urllib_backend import (
    UrllibClient,
    _HostCircuitBreaker,
)

from core.testing.module_bindings import patch_module_attribute

import core.http.urllib_backend as _clock_consumer




@pytest.fixture(autouse=True)
def _reset_default_breaker(monkeypatch):
    from core.http import urllib_backend
    from core.testing.module_state import isolated_module_state

    with isolated_module_state(
        urllib_backend, {"_DEFAULT_CIRCUIT_BREAKER": None},
        lock=urllib_backend._DEFAULT_CIRCUIT_BREAKER_LOCK,
    ):
        try:
            yield
        finally:
            monkeypatch.undo()


def _stub_response(body: bytes, *, status: int = 200,
                   content_encoding: str = "",
                   reason: str = "OK",
                   extra_headers: dict | None = None,
                   final_url: str = "") -> MagicMock:
    """Build a stub urllib3 HTTPResponse: stream() yields body in one chunk."""
    resp = MagicMock()
    resp.status = status
    resp.reason = reason
    headers = {"Content-Encoding": content_encoding} if content_encoding else {}
    if extra_headers:
        headers.update(extra_headers)
    resp.headers = headers
    resp.stream = lambda chunk_size, decode_content=True: iter([body])
    resp.read = lambda *a, **kw: body[:512]
    resp.release_conn = MagicMock()
    resp.geturl = lambda: final_url
    return resp


def _client_with_mock_pool(*responses):
    """Build a UrllibClient whose injected pool serves the given responses.

    Pass a single response → pool returns that for every call.
    Pass multiple positional args OR a single list → pool serves them
    sequentially via side_effect.
    """
    pool = MagicMock()
    # Unwrap a single-list arg so callers can write
    # _client_with_mock_pool([resp1, resp2, resp3])
    if len(responses) == 1 and isinstance(responses[0], list):
        responses = tuple(responses[0])
    if len(responses) == 1:
        pool.request.return_value = responses[0]
    else:
        pool.request.side_effect = list(responses)
    return UrllibClient(_http=pool), pool


# ---------------------------------------------------------------------------
# Successful paths
# ---------------------------------------------------------------------------

class TestSuccess:

    def test_get_json(self):
        client, pool = _client_with_mock_pool(_stub_response(b'{"a": 1}'))
        result = client.get_json("https://example.com/api")
        assert result == {"a": 1}
        # Verify it called pool.request once with method=GET
        assert pool.request.call_args.args[0] == "GET"

    def test_post_json_sends_serialised_body(self):
        client, pool = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.post_json("https://example.com/api", {"q": "deadbeef"})
        call = pool.request.call_args
        assert call.args[0] == "POST"
        assert call.kwargs["body"] == b'{"q": "deadbeef"}'
        assert call.kwargs["headers"]["Content-Type"] == "application/json"

    def test_get_bytes(self):
        client, _pool = _client_with_mock_pool(_stub_response(b"\x01\x02\xff"))
        out = client.get_bytes("https://example.com/binary")
        assert out == b"\x01\x02\xff"

    def test_gzip_body_decompressed_when_content_encoding_declared(self):
        """Decode exactly the declared encoding through the real HTTP reader."""
        import io
        import urllib3
        body = gzip.compress(b'{"hello": "world"}')
        actual = urllib3.response.HTTPResponse(
            body=io.BytesIO(body), status=200,
            headers={"Content-Encoding": "gzip"}, preload_content=False,
        )
        client, _ = _client_with_mock_pool(actual)
        result = client.get_json("https://example.com/api")
        assert result == {"hello": "world"}

    def test_gzip_shaped_body_without_content_encoding_untouched(self):
        """A body that merely IS a gzip stream (no Content-Encoding)
        must arrive verbatim. OCI layer blobs are gzip files; the
        pre-fix magic-byte sniff transparently decompressed them,
        corrupting sha256 verification of the content address and
        opening decompression amplification."""
        payload = gzip.compress(b"layer-tar-bytes" * 100)
        client, _ = _client_with_mock_pool(_stub_response(payload))
        out = client.get_bytes("https://example.com/blob")
        assert out == payload

    def test_accept_encoding_identity_disables_transport_decode(self):
        """Accept-Encoding: identity is the raw-bytes contract: the
        pool request must run with decode_content=False and the body
        must come back verbatim even when the server claims gzip."""
        payload = gzip.compress(b"blob-bytes")
        client, pool = _client_with_mock_pool(
            _stub_response(payload, content_encoding="gzip"),
        )
        out = client.request(
            "GET", "https://example.com/blob",
            headers={"Accept-Encoding": "identity"},
        ).body
        assert out == payload
        assert pool.request.call_args.kwargs["decode_content"] is False

    def test_release_conn_called(self):
        """Connection is returned to the pool after every request — this
        is the whole point of switching to urllib3."""
        resp = _stub_response(b'{"ok": true}')
        client = UrllibClient(_http=MagicMock(request=MagicMock(return_value=resp)))
        client.get_json("https://example.com/api")
        resp.release_conn.assert_called_once()


class TestConnectionPooling:
    """Verify connection reuse — the headline win of switching to urllib3."""

    def test_repeat_calls_share_pool(self):
        """Multiple calls to the same client go through the same pool
        manager instance (so urllib3 can reuse the connection)."""
        pool = MagicMock()
        pool.request.return_value = _stub_response(b'{"a": 1}')
        client = UrllibClient(_http=pool)
        for _ in range(5):
            client.get_json("https://example.com/api")
        # All 5 calls hit the same pool object — urllib3 internally
        # reuses connections to the same host.
        assert pool.request.call_count == 5

    def test_pool_manager_uses_maxsize_default(self):
        """The default pool manager is constructed with maxsize > 1
        so concurrent calls to the same host don't serialise on a
        single connection."""
        from core.http.urllib_backend import _DEFAULT_POOL_MAXSIZE, _new_pool_manager
        pool = _new_pool_manager()
        # urllib3 stores maxsize on connection_pool_kw.
        assert pool.connection_pool_kw.get("maxsize") == _DEFAULT_POOL_MAXSIZE
        assert _DEFAULT_POOL_MAXSIZE > 1


# ---------------------------------------------------------------------------
# Caller-supplied headers + 304 Not Modified
# ---------------------------------------------------------------------------

class TestCallerHeaders:

    def test_get_json_merges_caller_headers(self):
        client, pool = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.get_json(
            "https://example.com/api",
            headers={"Authorization": "Bearer abc123",
                     "X-Custom": "hello"},
        )
        sent = pool.request.call_args.kwargs["headers"]
        assert sent["Authorization"] == "Bearer abc123"
        assert sent["X-Custom"] == "hello"
        # Defaults still present.
        assert "User-Agent" in sent
        assert sent["Accept"] == "application/json"

    def test_caller_can_override_default_header(self):
        """Caller-supplied headers win over defaults — explicit override
        is allowed."""
        client, pool = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.get_json(
            "https://example.com/api",
            headers={"User-Agent": "custom/1.0"},
        )
        sent = pool.request.call_args.kwargs["headers"]
        assert sent["User-Agent"] == "custom/1.0"

    def test_post_json_merges_caller_headers(self):
        client, pool = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.post_json(
            "https://example.com/api", {"x": 1},
            headers={"Authorization": "Bearer t"},
        )
        sent = pool.request.call_args.kwargs["headers"]
        assert sent["Authorization"] == "Bearer t"
        assert sent["Content-Type"] == "application/json"


class TestNotModified:
    """Conditional requests via If-None-Match / If-Modified-Since."""

    def test_304_raises_not_modified(self):
        from core.http import NotModified
        client, _ = _client_with_mock_pool(
            _stub_response(b"", status=304, reason="Not Modified"),
        )
        with pytest.raises(NotModified):
            client.get_json(
                "https://example.com/feed",
                headers={"If-None-Match": '"abc123"'},
            )

    def test_304_does_not_retry(self):
        """304 is a permanent (good) outcome — must not be retried."""
        from core.http import NotModified
        client, pool = _client_with_mock_pool(
            _stub_response(b"", status=304, reason="Not Modified"),
        )
        with pytest.raises(NotModified):
            client.get_json("https://example.com/feed")
        assert pool.request.call_count == 1

    def test_not_modified_is_subclass_of_http_error(self):
        """NotModified inherits from HttpError so existing
        `except HttpError:` handlers don't lose it; callers who want
        it specifically catch NotModified."""
        from core.http import HttpError, NotModified
        assert issubclass(NotModified, HttpError)


# ---------------------------------------------------------------------------
# total_timeout — wall-clock cap on the retry loop
# ---------------------------------------------------------------------------

class TestTotalTimeout:

    def test_deadline_caps_retries(self):
        """If the wall-clock deadline elapses, raise immediately
        without continuing the backoff schedule. Worst case without
        this: ~1 hour spent in retries; with this, capped to total_timeout."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'monotonic') as mock_monotonic,
        ):
            # Simulate clock jumping forward by 1000s on each call. With
            # default total_timeout=600, the deadline is exceeded before
            # the second iteration.
            ticks = iter([0, 1000, 2000, 3000, 4000, 5000, 6000, 7000, 8000])
            mock_monotonic.side_effect = lambda: next(ticks)
            client, _pool = _client_with_mock_pool([
                _stub_response(b"", status=503),
                _stub_response(b"", status=503),
            ])
            with pytest.raises(HttpError, match="Total timeout"):
                client.get_json("https://example.com/api", total_timeout=600)

    def test_short_total_timeout_actually_fires_real_clock(self):
        """REGRESSION TEST. Before the fix, deadline was computed as
        ``time.monotonic() + max(total_timeout, timeout)``. With caller's
        total_timeout=1 (fail-fast for a health probe) and the default
        per-attempt timeout=30, ``max(1, 30) = 30`` — so the deadline
        was 30s away, not 1s. The cap never fired for short total_timeout.

        Mock-based tests didn't catch this: they advanced ``time.monotonic``
        with synthetic ticks and the bug only manifests when the deadline
        value is wrong AGAINST REAL WALL-CLOCK. This test uses a stub pool
        that returns 503 instantly and verifies elapsed wall-clock stays
        small (under 5s — the sleep clipping bounds the overshoot).
        """
        import time as _time
        pool = MagicMock()
        pool.request.return_value = _stub_response(b"", status=503)
        client = UrllibClient(_http=pool)

        t0 = _time.monotonic()
        with pytest.raises(HttpError):
            client.get_json("https://example.com/api", total_timeout=1)
        elapsed = _time.monotonic() - t0
        # Cap is 1s; the assert bound carries seconds of load headroom
        # while the code-side bound a regression would serve (the full
        # backoff schedule under the default per-attempt timeout=30)
        # sits far past it — the separation contract the wallclock
        # chokepoint enforces.
        from core.testing.wallclock import check_wall_deadline
        check_wall_deadline(
            elapsed, 5, code_bound_s=30,
            what="get_json with total_timeout=1",
        )


class TestHeadRequest:
    """REGRESSION TESTS for HEAD method support.

    urllib3 with ``preload_content=False`` does NOT auto-skip body reading
    for HEAD responses. If a server replies to HEAD with no body (correct
    per RFC 7231) and our code tries to ``resp.stream()`` the body, urllib3
    blocks waiting for bytes that won't come. The stress harness caught
    this against a real localhost server; mocks couldn't because they
    don't actually wait.

    Two-part fix in core.http.urllib_backend:
      1. ``preload_content=is_head`` — for HEAD we let urllib3 preload
         the (empty) body, sidestepping the streaming hang.
      2. Short-circuit ``resp.stream()`` loop in _fetch_once for HEAD —
         defence in depth in case (1) regresses or a future urllib3
         version changes behaviour.
    """

    def test_head_does_not_hang(self):
        """A HEAD response with no body returns cleanly, doesn't hang."""
        resp = MagicMock()
        resp.status = 200
        resp.headers = {"ETag": '"v1"', "Content-Length": "1234"}
        # If our code calls resp.stream() for HEAD, this would yield
        # nothing and urllib3 would block (in real life). The mock
        # would block too if we made it iterate forever — instead we
        # make stream() raise to prove the code DOESN'T call it.
        resp.stream = lambda *a, **kw: (_ for _ in ()).throw(
            AssertionError("stream() must not be called on HEAD response"),
        )
        resp.read = lambda *a, **kw: b""
        resp.release_conn = MagicMock()
        resp.geturl = lambda: ""
        client = UrllibClient(_http=MagicMock(request=MagicMock(return_value=resp)))

        response = client.request("HEAD", "https://example.com/api")
        assert response.status == 200
        assert response.headers["etag"] == '"v1"'
        assert response.body == b""

    def test_head_uses_preload_content_true(self):
        """The pool.request call for HEAD must pass preload_content=True
        so urllib3 reads the (empty) body upfront and doesn't leave us
        with a half-finished response that hangs on .stream()."""
        pool = MagicMock()
        pool.request.return_value = _stub_response(b"", status=200)
        client = UrllibClient(_http=pool)
        client.request("HEAD", "https://example.com/api")
        assert pool.request.call_args.kwargs["preload_content"] is True

    def test_get_uses_preload_content_false(self):
        """Sanity: non-HEAD methods still use preload_content=False
        (so streaming + size cap work)."""
        pool = MagicMock()
        pool.request.return_value = _stub_response(b'{"x": 1}')
        client = UrllibClient(_http=pool)
        client.get_json("https://example.com/api")
        assert pool.request.call_args.kwargs["preload_content"] is False


# ---------------------------------------------------------------------------
# stream_bytes — chunked reads without buffering
# ---------------------------------------------------------------------------

class TestStreamBytes:

    def test_yields_chunks(self):
        """stream_bytes returns an iterator that yields the body in
        chunks. Caller can write straight to disk without RSS pressure."""
        # Stub stream() to yield known-size chunks.
        resp = MagicMock()
        resp.status = 200
        resp.headers = {}
        resp.stream = lambda cs, decode_content=True: iter(
            [b"chunk1", b"chunk2", b"chunk3"],
        )
        resp.release_conn = MagicMock()
        client = UrllibClient(_http=MagicMock(request=MagicMock(return_value=resp)))

        chunks = list(client.stream_bytes("https://example.com/big"))
        assert chunks == [b"chunk1", b"chunk2", b"chunk3"]
        resp.release_conn.assert_called_once()

    def test_size_cap_enforced_mid_stream(self):
        """Cumulative size > max_bytes mid-stream raises SizeLimitExceeded."""
        resp = MagicMock()
        resp.status = 200
        resp.headers = {}
        resp.stream = lambda cs, decode_content=True: iter(
            [b"x" * 50, b"x" * 50, b"x" * 50, b"x" * 50],
        )
        resp.release_conn = MagicMock()
        client = UrllibClient(_http=MagicMock(request=MagicMock(return_value=resp)))

        with pytest.raises(SizeLimitExceeded):
            for _ in client.stream_bytes("https://example.com/big", max_bytes=100):
                pass
        resp.release_conn.assert_called_once()  # finally fires on exception

    def test_wallclock_abort_is_httperror(self, monkeypatch):
        """The slowloris wallclock abort must raise an HttpError
        subclass: both real consumers (OCI blob pull, web_fetch's
        best-effort body) wrap iteration in `except HttpError` only —
        a builtin TimeoutError escaped their degradation entirely on
        exactly the paths the cap protects."""
        from core.http import HttpError as _HttpError
        from core.http import StreamWallclockExceeded

        def _dripping(cs, decode_content=True):
            while True:
                yield b"x"

        resp = MagicMock()
        resp.status = 200
        resp.headers = {}
        resp.stream = _dripping
        resp.release_conn = MagicMock()
        client = UrllibClient(
            _http=MagicMock(request=MagicMock(return_value=resp)),
        )
        # Advance the stream's clock past the cap deterministically:
        # the generator reads time.monotonic per chunk.
        import time as _stdlib_time
        real_monotonic = _stdlib_time.monotonic
        clock = {"skew": 0.0}
        monkeypatch.setattr(
            _stdlib_time, "monotonic",
            lambda: real_monotonic() + clock["skew"],
        )
        with pytest.raises(StreamWallclockExceeded) as exc_info:
            for _ in client.stream_bytes(
                "https://example.com/slow", total_timeout=5,
            ):
                clock["skew"] += 10.0  # a chunk "took" 10s
        assert isinstance(exc_info.value, _HttpError)
        resp.release_conn.assert_called_once()

    def test_url_validation_at_call_time(self):
        """URL validation must fail at call time, not deferred to
        first iteration — the generator-split must preserve fail-fast."""
        with pytest.raises(HttpError, match="scheme"):
            UrllibClient().stream_bytes("file:///etc/hostname")

    def test_304_raises_not_modified(self):
        """Streaming respects conditional requests too."""
        from core.http import NotModified
        resp = MagicMock()
        resp.status = 304
        resp.headers = {}
        resp.release_conn = MagicMock()
        client = UrllibClient(_http=MagicMock(request=MagicMock(return_value=resp)))

        with pytest.raises(NotModified):
            list(client.stream_bytes("https://example.com/feed",
                                      headers={"If-None-Match": '"x"'}))
        resp.release_conn.assert_called_once()

    def test_retries_nonzero_rejected_at_call_time(self):
        """stream_bytes is single-attempt — retries=N for N != 0 must
        raise ValueError eagerly, before any HTTP call. Mid-stream
        failures aren't transparently resumable, so silently honouring
        retries would mislead callers about restart semantics."""
        client = UrllibClient(_http=MagicMock())
        with pytest.raises(ValueError, match="retries"):
            client.stream_bytes("https://example.com/x", retries=1)
        # Negative values are equally unsupported.
        with pytest.raises(ValueError, match="retries"):
            client.stream_bytes("https://example.com/x", retries=-1)
        # And no HTTP call should have been issued.
        assert client._http.request.call_count == 0


class TestStreamPostRedirectRevalidation:
    """stream_bytes revalidates the post-redirect final URL before
    yielding any body byte — same gate as the buffered path."""

    def test_https_to_http_downgrade_redirect_refused(self):
        """A followed https -> http redirect on a streamed download must
        raise HttpError before any body byte is yielded — the TLS
        downgrade gate `_fetch_once` already had."""
        resp = _stub_response(b"x" * 100,
                              final_url="http://attacker.example/payload")

        class HttpsOnly(UrllibClient):
            _ALLOWED_SCHEMES = ("https",)

        pool = MagicMock()
        pool.request.return_value = resp
        client = HttpsOnly(_http=pool)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError, match="refused redirect"):
            next(it)
        resp.release_conn.assert_called_once()

    def test_redirect_to_disallowed_scheme_refused_for_default_client(self):
        """Even the default (http+https) client refuses a redirect whose
        final URL fails _validate_url — e.g. embedded credentials."""
        resp = _stub_response(b"x",
                              final_url="https://user:pw@example.com/blob")
        client, _pool = _client_with_mock_pool(resp)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError, match="refused redirect"):
            next(it)

    def test_same_scheme_redirect_streams_normally(self):
        """A validated https -> https redirect still streams the body."""
        resp = _stub_response(b"abc",
                              final_url="https://cdn.example.com/blob")
        client, _pool = _client_with_mock_pool(resp)
        chunks = list(client.stream_bytes("https://example.com/blob"))
        assert b"".join(chunks) == b"abc"

    def test_relative_geturl_resolved_not_refused(self):
        """urllib3 geturl() can return a relative path on a 200 response
        (Location header without redirect) — resolve, don't refuse."""
        resp = _stub_response(b"data", final_url="/v1/blob")
        client, _pool = _client_with_mock_pool(resp)
        chunks = list(client.stream_bytes("https://example.com/v1/blob"))
        assert b"".join(chunks) == b"data"

    def test_falsy_geturl_falls_back_to_request_url(self):
        """geturl() returning '' (no URL recorded) must not trigger
        revalidation or refusal."""
        resp = _stub_response(b"ok", final_url="")
        client, _pool = _client_with_mock_pool(resp)
        chunks = list(client.stream_bytes("https://example.com/blob"))
        assert b"".join(chunks) == b"ok"


class TestStreamErrorSnippetRedaction:
    """The 4xx body snippet embedded in a streaming-path HttpError is
    redacted and decoded tolerantly — parity with the buffered path."""

    def test_4xx_body_secret_redacted_in_stream_error(self):
        """A token echoed in a 4xx body must not appear verbatim in the
        HttpError raised by the streaming path (parity with
        `_fetch_once`'s redaction)."""
        token = "ghp_" + "a" * 36
        resp = _stub_response(
            f"invalid token {token}".encode(),
            status=403, reason="Forbidden", final_url="",
        )
        client, _pool = _client_with_mock_pool(resp)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError) as excinfo:
            next(it)
        assert token not in str(excinfo.value)
        assert excinfo.value.status == 403

    def test_4xx_non_utf8_body_does_not_crash(self):
        """Non-UTF-8 error bodies decode with errors='replace' instead
        of raising UnicodeDecodeError from the error path itself."""
        resp = _stub_response(b"\xff\xfe bad", status=404,
                              reason="Not Found", final_url="")
        client, _pool = _client_with_mock_pool(resp)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError) as excinfo:
            next(it)
        assert excinfo.value.status == 404


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------

class TestErrors:

    def test_400_raises_immediately_no_retry(self):
        client, pool = _client_with_mock_pool(
            _stub_response(b'{"err":"bad"}', status=400, reason="Bad Request"),
        )
        with pytest.raises(HttpError) as ei:
            client.get_json("https://example.com/api")
        assert ei.value.status == 400
        assert pool.request.call_count == 1

    def test_429_retries_with_backoff(self):
        # Two 429s, then success. Use a high-threshold breaker so the
        # retry-then-recover path is exercised without tripping the
        # circuit mid-loop.
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            pool = MagicMock()
            pool.request.side_effect = [
                _stub_response(b"", status=429, reason="Too Many"),
                _stub_response(b"", status=429, reason="Too Many"),
                _stub_response(b'{"ok": true}'),
            ]
            client = UrllibClient(
                _http=pool,
                circuit_breaker=_HostCircuitBreaker(threshold=10),
            )
            result = client.get_json("https://example.com/api")
            assert result == {"ok": True}
            assert pool.request.call_count == 3

    def test_500_retries_then_raises(self):
        # Always 500 — circuit breaker trips after 2 failures and
        # aborts the retry loop immediately.
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            pool = MagicMock()
            pool.request.side_effect = [
                _stub_response(b"err", status=500, reason="Internal")
                for _ in range(DEFAULT_RETRIES + 1)
            ]
            client = UrllibClient(
                _http=pool,
                circuit_breaker=_HostCircuitBreaker(threshold=10),
            )
            with pytest.raises(HttpError, match="Exhausted retries"):
                client.get_json("https://example.com/api")
            assert pool.request.call_count == DEFAULT_RETRIES + 1

    def test_size_limit_enforced(self):
        # Build a stub whose stream() yields 200 bytes; max_bytes=100.
        big_body = b"x" * 200
        resp = _stub_response(big_body)
        # Re-stub stream to yield in 50-byte chunks so size cap fires
        # MID-read, not just after the whole thing is buffered.
        resp.stream = lambda cs, decode_content=True: iter(
            [b"x" * 50, b"x" * 50, b"x" * 50, b"x" * 50],
        )
        client = UrllibClient(_http=MagicMock(request=MagicMock(return_value=resp)))
        with pytest.raises(SizeLimitExceeded):
            client.get_bytes("https://example.com/big", max_bytes=100)

    def test_invalid_json_raises(self):
        client, _ = _client_with_mock_pool(_stub_response(b"not json{"))
        with pytest.raises(HttpError, match="not valid JSON"):
            client.get_json("https://example.com/api")

    def test_network_error_retries_then_raises(self):
        """Connection-level errors (urllib3 MaxRetryError, timeout etc.)
        are retried — same backoff schedule as 5xx."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            from urllib3.exceptions import MaxRetryError
            pool = MagicMock()
            pool.request.side_effect = MaxRetryError(
                pool=None, url="https://example.com/api", reason="connection refused",
            )
            client = UrllibClient(_http=pool)
            with pytest.raises(HttpError, match="Exhausted retries"):
                client.get_json("https://example.com/api")
            assert pool.request.call_count == DEFAULT_RETRIES + 1

    def test_proxy_403_is_permanent_no_retry(self):
        """When the in-process proxy returns 403 (host not on allowlist),
        urllib3 surfaces it as a ProxyError. That's a permanent error
        — retrying through the full backoff schedule would waste many
        minutes. Must raise immediately with a clear message about
        the allowlist."""
        from urllib3.exceptions import ProxyError
        pool = MagicMock()
        pool.request.side_effect = ProxyError(
            "Cannot connect to proxy.",
            OSError("Tunnel connection failed: 403 Forbidden"),
        )
        client = UrllibClient(_http=pool)
        with pytest.raises(HttpError, match="not on the allowlist"):
            client.get_json("https://forbidden.example/api")
        # Single attempt — no retry storm.
        assert pool.request.call_count == 1

    def test_other_proxy_errors_are_retried(self):
        """ProxyError that ISN'T a 403 (e.g., proxy unreachable) is
        transient and should retry like any other connection error."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            from urllib3.exceptions import ProxyError
            pool = MagicMock()
            # No "403"/"Forbidden" in the message → treated as transient.
            pool.request.side_effect = ProxyError(
                "Cannot connect to proxy.",
                OSError("connection refused"),
            )
            client = UrllibClient(_http=pool)
            with pytest.raises(HttpError, match="Exhausted retries"):
                client.get_json("https://example.com/api")
            assert pool.request.call_count == DEFAULT_RETRIES + 1


# ---------------------------------------------------------------------------
# Retry-After parsing
# ---------------------------------------------------------------------------

class TestRetryAfter:

    @pytest.mark.parametrize("value,expected", [
        ("5", 5),           # plain seconds
        ("  10  ", 10),     # whitespace tolerated
        ("0", 1),           # clamped to min 1
        ("99999", 1800),    # clamped to max 30min
        # HTTP-date form: a far-future date clamps to the 1800s
        # ceiling. Per RFC 7231 §7.1.3 both the seconds and date
        # forms are valid Retry-After values.
        ("Mon, 01 Jan 2030 00:00:00 GMT", 1800),
        # HTTP-date in the past → the delta is negative; clamps
        # to the 1s floor (don't loop instantly).
        ("Mon, 01 Jan 2000 00:00:00 GMT", 1),
        ("garbage", None),  # neither integer nor parseable date
        (None, None),
        ("", None),
    ])
    def test_parses(self, value, expected):
        assert UrllibClient._parse_retry_after(value) == expected


# ---------------------------------------------------------------------------
# URL validation — adversarial input refused at entry
# ---------------------------------------------------------------------------

class TestUrlValidation:
    """The clients refuse non-http(s) schemes and URLs with credentials.

    These guards exist because:
      - urllib3 only handles http(s), but defence in depth — we don't
        rely on the underlying library refusing weird schemes; we
        refuse at our entry point.
      - URLs with userinfo would leak credentials into log lines and
        encourage anti-pattern auth flow; callers should pass
        Authorization headers instead.
    """

    @pytest.mark.parametrize("url", [
        "file:///etc/passwd",
        "file:///etc/hostname",
        "ftp://example.com/file",
        "gopher://example.com/",
        "data:text/plain,hello",
        "javascript:alert(1)",
    ])
    def test_non_http_schemes_rejected(self, url):
        with pytest.raises(HttpError, match="scheme"):
            UrllibClient().get_bytes(url)

    @pytest.mark.parametrize("url", [
        # Standard userinfo forms
        "https://user:pass@example.com/api",
        "https://user@example.com/api",
        "http://admin:secret@example.com/",
        # Adversarial host-confusion attacks. urlsplit() resolves these
        # to (hostname=evil.com, username=<...>) — the *real* destination
        # is evil.com, with the leading "example.com" looking like a host
        # to a casual reader of the log line. Our `username is not None`
        # check catches the empty-string form too.
        "http://example.com@evil.com/",
        "http://@evil.com/",
        "http://@ftp://hostname/",
        "https://example.com:80@evil.com:443/",
    ])
    def test_userinfo_in_url_rejected(self, url):
        with pytest.raises(HttpError, match="credentials"):
            UrllibClient().get_json(url)

    def test_url_with_no_host_rejected(self):
        with pytest.raises(HttpError, match="no host"):
            UrllibClient().get_bytes("https:///path-but-no-host")

    def test_https_with_no_userinfo_accepted(self):
        client, _ = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.get_json("https://api.example.com/v1/things?q=foo")

    def test_http_accepted_by_urllib_client(self):
        """UrllibClient accepts plain http:// — useful for local dev /
        test stubs hitting localhost. EgressClient narrows to https."""
        client, _ = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.get_json("http://127.0.0.1:8080/health")

    def test_post_json_validates_too(self):
        """Validation hook fires from post_json + get_bytes too, not just get_json."""
        with pytest.raises(HttpError, match="scheme"):
            UrllibClient().post_json("file:///etc/hostname", {})


class TestSafeUrlForLog:
    """Defence in depth: even if a credential URL slipped past validation,
    log lines would still strip it."""

    def test_strips_userinfo(self):
        from core.http.urllib_backend import _safe_url_for_log
        result = _safe_url_for_log("https://user:pass@host.example/path")
        assert "pass" not in result
        assert "host.example/path" in result

    def test_preserves_port(self):
        from core.http.urllib_backend import _safe_url_for_log
        result = _safe_url_for_log("https://user:pass@host.example:8443/path")
        assert "pass" not in result
        assert "host.example:8443/path" in result

    def test_passthrough_for_clean_url(self):
        from core.http.urllib_backend import _safe_url_for_log
        url = "https://api.example.com/v1/x?q=1"
        assert _safe_url_for_log(url) == url


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

class TestRequest:
    """Low-level request() — returns a Response object with status,
    headers, body, and final URL. Enables ETag-based conditional
    caching and arbitrary HTTP methods (DELETE/PUT/PATCH/HEAD)."""

    def test_returns_response_with_headers(self):
        client, _ = _client_with_mock_pool(
            _stub_response(b'{"ok": true}',
                           extra_headers={"ETag": '"v1.2.3"',
                                          "Cache-Control": "max-age=3600"},
                           final_url="https://example.com/api"),
        )
        resp = client.request("GET", "https://example.com/api")
        assert isinstance(resp, Response)
        assert resp.status == 200
        assert resp.body == b'{"ok": true}'
        # Header keys are lowercased on storage for predictable lookup.
        assert resp.headers["etag"] == '"v1.2.3"'
        assert resp.headers["cache-control"] == "max-age=3600"

    def test_response_json_parses_body(self):
        client, _ = _client_with_mock_pool(
            _stub_response(b'{"x": 42}'),
        )
        resp = client.request("GET", "https://example.com/api")
        assert resp.json() == {"x": 42}

    def test_response_json_raises_on_invalid(self):
        client, _ = _client_with_mock_pool(
            _stub_response(b"not json{"),
        )
        resp = client.request("GET", "https://example.com/api")
        with pytest.raises(HttpError, match="not valid JSON"):
            resp.json()

    def test_response_json_tolerates_bom(self):
        """BOM-prefixed valid JSON bodies parse — core.json.loads
        names HTTP bodies as an intended source and strips the BOM."""
        client, _ = _client_with_mock_pool(
            _stub_response(b'\xef\xbb\xbf{"x": 1}'),
        )
        resp = client.request("GET", "https://example.com/api")
        assert resp.json() == {"x": 1}

    def test_response_json_rejects_non_finite(self):
        """NaN/Infinity constants are refused as HttpError instead of
        flowing unguarded into consumers."""
        client, _ = _client_with_mock_pool(
            _stub_response(b'{"a": NaN}'),
        )
        resp = client.request("GET", "https://example.com/api")
        with pytest.raises(HttpError, match="not valid JSON"):
            resp.json()

    def test_arbitrary_methods_accepted(self):
        """request() supports DELETE/PUT/PATCH/HEAD without explicit
        helper methods. Verify the method string is forwarded."""
        client, pool = _client_with_mock_pool(_stub_response(b""))
        for method in ("DELETE", "PUT", "PATCH", "HEAD"):
            client.request(method, "https://example.com/api")
            assert pool.request.call_args.args[0] == method


class TestRetriesOptOut:
    """retries=0 for fail-fast / non-idempotent POSTs / health probes."""

    def test_retries_zero_means_single_attempt(self):
        """retries=0 → one attempt then raise; no retry storm even on
        retryable errors."""
        client, pool = _client_with_mock_pool(
            _stub_response(b"", status=503),
        )
        with pytest.raises(HttpError):
            client.get_json("https://example.com/api", retries=0)
        assert pool.request.call_count == 1

    def test_retries_three_means_four_attempts(self):
        """retries=3 → up to 4 total attempts (1 initial + 3 retries).
        High-threshold breaker so all 4 attempts execute."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            pool = MagicMock()
            pool.request.side_effect = [
                _stub_response(b"", status=503) for _ in range(8)
            ]
            client = UrllibClient(
                _http=pool,
                circuit_breaker=_HostCircuitBreaker(threshold=10),
            )
            with pytest.raises(HttpError, match="Exhausted retries"):
                client.get_json("https://example.com/api", retries=3)
            assert pool.request.call_count == 4

    def test_no_sleep_after_final_attempt(self, monkeypatch):
        """REGRESSION: each schedule slot owns the sleep AFTER its
        attempt. The final slot has no next attempt, so we MUST NOT
        sleep before raising 'Exhausted retries' — otherwise retries=0
        + 503 sleeps schedule[0] (1s), and a default-config full
        failure burns the trailing 300s slot for nothing.

        Asserted on the sleep CALL itself (recorded via a time-module
        shim), not on wall clock: the old elapsed < 0.5 bound sat one
        scheduler stall away from the buggy 1s sleep it distinguished.
        """
        import time as _time
        import core.http.urllib_backend as _backend

        class _RecordingTime:
            """Delegates to the real time module; records sleeps."""

            def __init__(self) -> None:
                self.sleeps: list[float] = []

            def sleep(self, seconds: float) -> None:
                self.sleeps.append(seconds)

            def __getattr__(self, name):
                return getattr(_time, name)

        shim = _RecordingTime()
        monkeypatch.setattr(_backend, "time", shim)
        pool = MagicMock()
        pool.request.return_value = _stub_response(b"", status=503)
        client = UrllibClient(_http=pool)

        with pytest.raises(HttpError):
            client.get_json("https://example.com/api", retries=0)
        assert shim.sleeps == [], (
            f"retries=0 slept {shim.sleeps} — the final schedule slot "
            f"must not sleep before raising"
        )

    def test_post_json_documents_idempotency(self):
        """The post_json docstring tells callers about retry+idempotency
        risk for non-idempotent POSTs and recommends retries=0."""
        assert "idempotent" in UrllibClient.post_json.__doc__.lower()
        assert "retries=0" in UrllibClient.post_json.__doc__


class TestFollowRedirects:
    """Redirects are never followed by this backend — 3xx responses
    surface to the caller. Non-following used to be ACCIDENTAL
    (retries=False zeroed urllib3's redirect budget while the code
    passed redirect=True); these tests pin it as deliberate, since
    the post-response revalidation checks only generic URL gates and
    following would bypass caller-level address policy (e.g. the OCI
    registry SSRF gate)."""

    def test_redirect_pinned_false_by_default(self):
        """The pool.request call must pass redirect=False even for
        default follow_redirects=True — non-following must not
        depend on retries=False side effects."""
        client, pool = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.get_json("https://example.com/api")
        assert pool.request.call_args.kwargs["redirect"] is False

    def test_redirect_pinned_false_for_stream_bytes(self):
        """The streaming path is pinned the same way."""
        client, pool = _client_with_mock_pool(_stub_response(b"data"))
        list(client.stream_bytes("https://example.com/blob"))
        assert pool.request.call_args.kwargs["redirect"] is False

    def test_follow_redirects_false_passed_through(self):
        client, pool = _client_with_mock_pool(_stub_response(b'{"ok": true}'))
        client.get_json("https://example.com/api", follow_redirects=False)
        assert pool.request.call_args.kwargs["redirect"] is False

    def test_302_not_followed_against_real_server(self, monkeypatch):
        """A local handler returning 302 must yield the 302 response
        unfollowed — the follow target must never be requested. Real
        localhost server (not a mock): this pins the wire behaviour
        the accidental retries=False coupling used to provide."""
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        hits: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append(self.path)
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Location", "/followed")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    body = b"FOLLOWED"
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

            def log_message(self, *args):
                pass

        # The direct client snapshots proxy env at construction —
        # drop any operator proxy so the request hits loopback.
        for var in ("http_proxy", "HTTP_PROXY", "https_proxy",
                    "HTTPS_PROXY", "all_proxy", "ALL_PROXY",
                    "no_proxy", "NO_PROXY"):
            monkeypatch.delenv(var, raising=False)

        with ExitStack() as cleanup:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            start_http_server(server, cleanup.callback)
            port = server.server_address[1]
            client = UrllibClient(circuit_breaker=_HostCircuitBreaker())
            resp = client.request(
                "GET", f"http://127.0.0.1:{port}/start",
            )
            assert resp.status == 302
            assert resp.headers["location"] == "/followed"
            assert resp.body == b""
            assert hits == ["/start"], (
                f"redirect target was requested: {hits}"
            )

    def test_docstring_states_redirects_not_followed(self):
        """The request() docstring must not claim redirect
        following — it documents the deliberate non-follow contract
        (pre-fix it claimed 'follows up to 10 redirects')."""
        doc = UrllibClient.request.__doc__
        assert "Redirects are NOT followed" in doc

    def test_3xx_with_no_follow_raises(self):
        """3xx with follow_redirects=False reaches the >= 400 check via
        a different path — but actually 301/302 are < 400. The Response
        is returned. Verify we get a Response with the 301 status,
        not an exception."""
        # 302 with redirect=False: urllib3 doesn't auto-chase, returns
        # the 302 response. Our code only treats >=400 as error, so 302
        # comes back as a Response. Test via request().
        client, _ = _client_with_mock_pool(
            _stub_response(b"", status=302, reason="Found",
                           extra_headers={"Location": "https://other.example/"}),
        )
        resp = client.request(
            "GET", "https://example.com/api",
            follow_redirects=False,
        )
        assert resp.status == 302
        assert resp.headers["location"] == "https://other.example/"

    def test_geturl_returns_relative_path_does_not_refuse_response(self):
        """urllib3's ``geturl()`` may return a relative path even on
        a successful (200, no redirect) response — observed against
        ``https://api.osv.dev/v1/querybatch`` which returns
        ``Location: /v1/querybatch`` alongside its 200, prompting
        urllib3 to record the relative path as the "final" URL.

        Pre-fix the post-success URL revalidation refused the
        relative path ("scheme '': only http/https permitted") and
        the entire successful response was raised as a "refused
        redirect" — silently turning every successful querybatch
        call into an empty-result error. Reachable only against
        servers that emit ``Location:`` on 200 responses, but
        that's a real wire-format pattern.

        Resolution: relative paths get joined against the original
        URL before validation."""
        client, _ = _client_with_mock_pool(
            _stub_response(b'{"ok": true}', final_url="/v1/querybatch"),
        )
        # Should NOT raise — the response is valid; geturl's
        # relative path resolves to the same canonical URL.
        result = client.get_json("https://api.osv.dev/v1/querybatch")
        assert result == {"ok": True}


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

class TestDefaultClient:

    def test_no_hosts_returns_urllib(self):
        c = default_client()
        assert isinstance(c, UrllibClient)


# ---------------------------------------------------------------------------
# requests-API compatibility shim
# ---------------------------------------------------------------------------

class TestRequestsCompatShim:
    """Consumers like ``core.oci.client`` were originally written
    against the ``requests.Response`` API. The Response dataclass
    exposes ``status_code`` / ``content`` / ``text`` / ``iter_content``
    / ``close`` aliases so they work without a rewrite."""

    def _resp(self, body=b"hello", status=200):
        from core.http import Response
        return Response(
            status=status, headers={}, body=body, url="https://x/",
        )

    def test_status_code_aliases_status(self):
        assert self._resp(status=404).status_code == 404

    def test_content_aliases_body(self):
        assert self._resp(body=b"abc").content == b"abc"

    def test_text_decodes_utf8_with_replace(self):
        # Invalid UTF-8 byte -> replacement char, not exception.
        r = self._resp(body=b"hello \xff world")
        assert "hello" in r.text and "world" in r.text

    def test_iter_content_chunks(self):
        r = self._resp(body=b"abcdefghij")
        assert list(r.iter_content(chunk_size=3)) == [
            b"abc", b"def", b"ghi", b"j",
        ]

    def test_iter_content_empty_body(self):
        r = self._resp(body=b"")
        assert list(r.iter_content()) == []

    def test_close_is_noop(self):
        # No-op for the buffered backend; doesn't raise.
        self._resp().close()


class TestStreamKwargAccepted:
    """``UrllibClient.request`` accepts ``stream=`` as a no-op so
    consumers written against ``requests.Session.request(stream=True)``
    keep working. Buffering behaviour is unchanged."""

    def test_request_accepts_stream_kwarg_via_inspect(self):
        # Inspect the signature directly — no network needed. We
        # only care that ``stream`` is an accepted parameter so the
        # OCI client's ``request(method, url, stream=True)`` calls
        # don't raise TypeError.
        import inspect
        sig = inspect.signature(UrllibClient.request)
        assert "stream" in sig.parameters
        assert sig.parameters["stream"].default is False

    def test_request_stream_kwarg_doesnt_change_buffering(self, monkeypatch):
        # The kwarg is accepted but ignored; buffering is unchanged.
        # We verify by mocking ``_fetch`` and confirming both calls
        # invoke it with identical arguments.
        client = UrllibClient()
        captured = []

        def fake_fetch(*args, **kwargs):
            captured.append(("call", args, kwargs))
            from core.http import Response
            return Response(
                status=200, headers={}, body=b"ok", url=args[0],
            )

        monkeypatch.setattr(client, "_fetch", fake_fetch)
        client.request("GET", "https://example.com/", stream=True)
        client.request("GET", "https://example.com/", stream=False)
        # Both calls reached _fetch with the same kwargs — stream=
        # was stripped by request() before dispatch.
        assert len(captured) == 2
        assert captured[0] == captured[1]


class TestRaiseOnStatus:
    """``raise_on_status=False`` returns the Response on 4xx instead
    of raising HttpError. Needed by the OCI client which inspects
    401 responses for ``WWW-Authenticate`` to drive the bearer-
    token exchange retry."""

    def test_raise_on_status_default_true_raises_on_401(self):
        client, _ = _client_with_mock_pool(
            _stub_response(b"unauthorized", status=401, reason="Unauthorized"),
        )
        with pytest.raises(HttpError) as exc:
            client.request("GET", "https://example.com/")
        assert exc.value.status == 401

    def test_raise_on_status_false_returns_401_response(self):
        client, _ = _client_with_mock_pool(
            _stub_response(
                b"unauthorized", status=401, reason="Unauthorized",
                extra_headers={"WWW-Authenticate": 'Bearer realm="x"'},
            ),
        )
        resp = client.request(
            "GET", "https://example.com/", raise_on_status=False,
        )
        assert resp.status == 401
        # WWW-Authenticate (lowercased) reaches the caller — that's
        # exactly what the OCI client needs for the auth dance.
        assert "www-authenticate" in resp.headers
        assert 'realm="x"' in resp.headers["www-authenticate"]

    def test_raise_on_status_false_still_returns_2xx_normally(self):
        client, _ = _client_with_mock_pool(
            _stub_response(b'{"ok": true}'),
        )
        resp = client.request(
            "GET", "https://example.com/", raise_on_status=False,
        )
        assert resp.status == 200
        assert resp.body == b'{"ok": true}'

    def test_raise_on_status_false_passes_through_to_fetch(
        self, monkeypatch,
    ):
        """The kwarg is plumbed end-to-end: request -> _fetch ->
        _fetch_once. Verify by mocking _fetch_once and asserting
        it received the value."""
        client = UrllibClient()
        captured = {}

        def fake_fetch_once(*args, **kwargs):
            captured.update(kwargs)
            from core.http import Response
            return Response(
                status=401, headers={}, body=b"", url=args[0],
            )

        monkeypatch.setattr(client, "_fetch_once", fake_fetch_once)
        client.request(
            "GET", "https://example.com/", raise_on_status=False,
        )
        assert captured.get("raise_on_status") is False


# ---------------------------------------------------------------------------
# Host circuit breaker
# ---------------------------------------------------------------------------


class TestHostCircuitBreaker:
    """Per-host fail-fast cooldown for repeated 429 / 5xx."""

    def test_fresh_breaker_allows_requests(self):
        cb = _HostCircuitBreaker()
        is_open, _ = cb.is_open("example.com", 443)
        assert is_open is False

    def test_below_threshold_stays_closed(self):
        cb = _HostCircuitBreaker(threshold=3, window=60.0, cooldown=120.0)
        cb.record_failure("a.example", 443)
        cb.record_failure("a.example", 443)  # 2 < threshold=3
        is_open, _ = cb.is_open("a.example", 443)
        assert is_open is False

    def test_at_threshold_opens(self):
        cb = _HostCircuitBreaker(threshold=2, window=60.0, cooldown=120.0)
        transitioned1 = cb.record_failure("a.example", 443)
        transitioned2 = cb.record_failure("a.example", 443)
        # First failure shouldn't open; second crosses threshold.
        assert transitioned1 is False
        assert transitioned2 is True
        is_open, remaining = cb.is_open("a.example", 443)
        assert is_open is True
        assert 0 < remaining <= 120.0

    def test_per_host_isolation(self):
        """One host opening must NOT block another host."""
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        cb.record_failure("bad.example", 443)
        cb.record_failure("bad.example", 443)
        assert cb.is_open("bad.example", 443)[0] is True
        assert cb.is_open("ok.example", 443)[0] is False

    def test_per_port_isolation(self):
        """Different ports on same host are independent circuits."""
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        cb.record_failure("a.example", 443)
        cb.record_failure("a.example", 443)
        assert cb.is_open("a.example", 443)[0] is True
        assert cb.is_open("a.example", 8080)[0] is False

    def test_success_resets(self):
        """A 200 must clear both the failure history and any open state."""
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        cb.record_failure("a.example", 443)
        cb.record_failure("a.example", 443)
        assert cb.is_open("a.example", 443)[0] is True
        cb.record_success("a.example", 443)
        assert cb.is_open("a.example", 443)[0] is False
        # Subsequent failures restart the count from 0 — one failure
        # alone shouldn't reopen.
        cb.record_failure("a.example", 443)
        assert cb.is_open("a.example", 443)[0] is False

    def test_old_failures_drop_out_of_window(self, monkeypatch):
        """Failures older than ``window`` shouldn't count toward
        the open threshold."""
        import core.http.urllib_backend as ub
        t = [1000.0]
        patch_module_attribute(monkeypatch, ub, "time", "monotonic", lambda: t[0])
        cb = _HostCircuitBreaker(threshold=2, window=60.0, cooldown=120.0)
        cb.record_failure("a.example", 443)
        t[0] = 1100.0  # +100s, past the 60s window
        cb.record_failure("a.example", 443)
        # Only the recent one counts → still 1 < 2 threshold.
        assert cb.is_open("a.example", 443)[0] is False

    def test_cooldown_elapses_closes_circuit(self, monkeypatch):
        import core.http.urllib_backend as ub
        t = [1000.0]
        patch_module_attribute(monkeypatch, ub, "time", "monotonic", lambda: t[0])
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        cb.record_failure("a.example", 443)
        cb.record_failure("a.example", 443)
        assert cb.is_open("a.example", 443)[0] is True
        t[0] = 1200.0  # +200s, past cooldown
        assert cb.is_open("a.example", 443)[0] is False

    def test_case_insensitive_host_keying(self):
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        cb.record_failure("Example.com", 443)
        cb.record_failure("EXAMPLE.COM", 443)
        # Should treat as same host → opens after 2.
        assert cb.is_open("example.com", 443)[0] is True


class TestUrllibClientCircuitBreakerWiring:
    """The breaker fires from inside _fetch on real-shaped retries."""

    def test_two_429s_then_third_request_fails_fast(self):
        """After two 429s on host A, a third request to host A must
        raise immediately without invoking the pool.

        ``time.sleep`` is patched: the first request runs the full
        3-attempt 429 sequence whose 1+2=3s of real backoff is wall-clock
        cost only — the assertion is about breaker *state*, not timing —
        matching every other retry test in this file."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
            # 6 stub responses (one per backoff slot) — but the third
            # request should fail fast before the pool is hit again.
            r429 = _stub_response(b"", status=429, reason="Too Many Requests")
            pool = MagicMock()
            pool.request.return_value = r429
            client = UrllibClient(_http=pool, circuit_breaker=cb)

            # First request: 3 attempts (retries=2 + initial), every
            # attempt returns 429, cumulative sleep is 1+2 = 3s under
            # the default schedule. Each 429 records a failure → circuit
            # opens at 2nd record. total_timeout=60 leaves plenty of
            # headroom for the 3s of total backoff.
            with pytest.raises(HttpError):
                client.get_json(
                    "https://rate-limited.example.com/x",
                    total_timeout=60, retries=2,
                )

            is_open, _ = cb.is_open("rate-limited.example.com", 443)
            assert is_open is True

            # Second request to the same host: must NOT hit the pool.
            pool.request.reset_mock()
            with pytest.raises(HttpError, match="Circuit open"):
                client.get_json(
                    "https://rate-limited.example.com/y",
                    total_timeout=10, retries=2,
                )
            assert pool.request.call_count == 0, (
                "Circuit-open path must not invoke the urllib3 pool"
            )

    def test_other_host_still_succeeds_when_one_host_open(self):
        """Per-host isolation through the wiring path."""
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        # Pre-open the breaker for a-host:443 directly.
        cb.record_failure("a-host.example.com", 443)
        cb.record_failure("a-host.example.com", 443)

        # b-host serves a clean 200.
        ok = _stub_response(b'{"ok": 1}', status=200)
        pool = MagicMock()
        pool.request.return_value = ok
        client = UrllibClient(_http=pool, circuit_breaker=cb)

        # b-host succeeds.
        result = client.get_json("https://b-host.example.com/")
        assert result == {"ok": 1}
        # a-host fast-fails.
        with pytest.raises(HttpError, match="Circuit open"):
            client.get_json("https://a-host.example.com/")

    def test_success_clears_breaker_history(self):
        """After a successful response, the host's failure count must
        reset — a single subsequent failure shouldn't reopen."""
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        ok = _stub_response(b'{"ok": 1}', status=200)
        pool = MagicMock()
        pool.request.return_value = ok
        client = UrllibClient(_http=pool, circuit_breaker=cb)

        # Pre-stage one failure (still under threshold), then a 2xx.
        cb.record_failure("flaky.example.com", 443)
        client.get_json("https://flaky.example.com/")
        # The 2xx should have reset failure history; one new failure
        # alone must not open.
        cb.record_failure("flaky.example.com", 443)
        assert cb.is_open("flaky.example.com", 443)[0] is False

    def test_breaker_state_persists_across_default_clients(self):
        """The fix for the ~90s-per-sample stress-sweep regression:
        when callers don't pass an explicit ``circuit_breaker``,
        the module-level singleton is used. State persists across
        HttpClient instances within one process so sweep-style
        callers don't have to re-trip the breaker on every fresh
        client (each ~90s of retry budget burned per sample on a
        rate-limited host)."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            # Two CONSECUTIVE clients, each constructed with no explicit
            # breaker. They should share the singleton.
            r429 = _stub_response(b"", status=429)
            pool1 = MagicMock()
            pool1.request.return_value = r429
            client1 = UrllibClient(_http=pool1)

            # Trip the breaker via client1.
            with pytest.raises(HttpError):
                client1.get_json(
                    "https://shared-host.example.com/x",
                    total_timeout=60, retries=2,
                )

            # Now build a fresh client. It MUST see the open circuit.
            pool2 = MagicMock()
            pool2.request.return_value = r429
            client2 = UrllibClient(_http=pool2)

            with pytest.raises(HttpError, match="Circuit open"):
                client2.get_json(
                    "https://shared-host.example.com/y",
                    total_timeout=10, retries=2,
                )
            # Confirm pool2 was never invoked — the second client benefits
            # from the first client's discovery without redoing the work.
            assert pool2.request.call_count == 0

def test_circuit_break_attribute_on_pre_request_check():
    """When the breaker is already open, the pre-request check
    raises HttpError with circuit_break=True so downstream log
    helpers can demote the noise to DEBUG."""
    with (
        mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
    ):
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        cb.record_failure("noisy.example.com", 443)
        cb.record_failure("noisy.example.com", 443)

        pool = MagicMock()
        client = UrllibClient(_http=pool, circuit_breaker=cb)
        with pytest.raises(HttpError) as exc_info:
            client.get_json("https://noisy.example.com/pkg")
        assert exc_info.value.circuit_break is True
        assert exc_info.value.status is None
        assert pool.request.call_count == 0

def test_circuit_break_attribute_belongs_to_next_request():
    """A request whose own failures open the breaker completes its
    retry schedule and raises the ordinary exhausted-retries error —
    the ``circuit_break=True`` marker belongs to the NEXT request's
    entry fail-fast, never to a mid-schedule abort."""
    with (
        mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
    ):
        cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
        r429 = _stub_response(b"", status=429, reason="Too Many")
        pool = MagicMock()
        pool.request.return_value = r429
        client = UrllibClient(_http=pool, circuit_breaker=cb)
        with pytest.raises(HttpError) as exc_info:
            client.get_json(
                "https://tripped.example.com/x",
                total_timeout=60, retries=2,
            )
        assert not exc_info.value.circuit_break

        with pytest.raises(HttpError) as exc_next:
            client.get_json(
                "https://tripped.example.com/y",
                total_timeout=60, retries=2,
            )
        assert exc_next.value.circuit_break is True


class TestOperatorProxyEnv:
    """UrllibClient must honour the operator's proxy env when no pool
    manager is injected — mandatory-egress-proxy hosts have no direct
    route. Injected pools (EgressClient's chokepoint) disable the
    snapshot so no_proxy can never bypass the chokepoint."""

    def test_no_proxy_env_uses_direct_pool(self, monkeypatch):
        from core.http.urllib_backend import UrllibClient
        for var in ("http_proxy", "https_proxy", "all_proxy",
                    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"):
            monkeypatch.delenv(var, raising=False)
        client = UrllibClient()
        assert client._proxy_pools == {}
        assert client._pool_for("https://api.osv.dev/v1") is client._http

    def test_proxy_env_routes_via_proxy_manager(self, monkeypatch):
        import urllib3 as _u3

        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", "http://proxy.corp:3128")
        monkeypatch.setenv("http_proxy", "http://proxy.corp:3128")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        client = UrllibClient()
        pool = client._pool_for("https://api.osv.dev/v1")
        assert isinstance(pool, _u3.ProxyManager)
        assert pool.proxy.host == "proxy.corp"
        assert pool.proxy.port == 3128
        # http and https share one manager when the URL is identical
        assert client._pool_for("http://example.com/") is pool

    def test_no_proxy_entries_bypass_proxy(self, monkeypatch):
        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", "http://proxy.corp:3128")
        monkeypatch.setenv("no_proxy", "169.254.169.254,internal.corp")
        client = UrllibClient()
        assert client._pool_for("https://internal.corp/x") is client._http
        assert client._pool_for("https://sub.internal.corp/x") is client._http
        assert client._pool_for("https://api.osv.dev/v1") is not client._http

    def test_all_proxy_fallback(self, monkeypatch):
        import urllib3 as _u3

        from core.http.urllib_backend import UrllibClient
        for var in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            monkeypatch.delenv(var, raising=False)
        monkeypatch.setenv("all_proxy", "http://proxy.corp:3128")
        client = UrllibClient()
        assert isinstance(
            client._pool_for("https://api.osv.dev/v1"), _u3.ProxyManager,
        )

    def test_injected_pool_disables_env_snapshot(self, monkeypatch):
        """EgressClient regression guard: an injected pool is used
        exclusively — env proxy vars must not reroute it and no_proxy
        must not bypass it."""
        from unittest.mock import MagicMock

        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", "http://proxy.corp:3128")
        monkeypatch.setenv("no_proxy", "*")
        injected = MagicMock()
        client = UrllibClient(_http=injected)
        assert client._pool_for("https://api.osv.dev/v1") is injected

    def test_malformed_proxy_env_does_not_break_construction(
        self, monkeypatch,
    ):
        """A schemeless or socks proxy value must not raise from
        UrllibClient() — loopback/no_proxy-only uses never touch the
        proxy and must keep working (regression: eager ProxyManager
        construction raised ProxySchemeUnknown from every client)."""
        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", "proxy.corp:3128")  # schemeless
        monkeypatch.setenv("http_proxy", "socks5://proxy.corp:1080")
        monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")
        client = UrllibClient()  # must not raise
        # no_proxy'd hosts route direct, untouched by the bad value.
        assert client._pool_for("http://127.0.0.1:8080/x") is client._http
        assert client._pool_for("https://localhost/x") is client._http

    @pytest.mark.parametrize("login", ["ann:SECRET/more", "ann:SECRET\u2100"])
    def test_a_malformed_proxy_address_is_not_shown(self, monkeypatch, login):
        from core.http import HttpError
        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", f"http://{login}@proxy.corp:3128")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        with pytest.raises(HttpError, match="percent-encoded") as refused:
            UrllibClient()._pool_for("https://api.osv.dev/v1")
        assert "SECRET" not in str(refused.value) and "ann" not in str(refused.value)

    def test_malformed_proxy_env_fails_proxied_request_clearly(
        self, monkeypatch,
    ):
        from core.http import HttpError
        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", "socks5://proxy.corp:1080")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        client = UrllibClient()
        with pytest.raises(HttpError, match="invalid proxy configuration"):
            client._pool_for("https://api.osv.dev/v1")
        # Cached: the second attempt fails identically, not from a
        # fresh construction path.
        with pytest.raises(HttpError, match="invalid proxy configuration"):
            client._pool_for("https://api.osv.dev/v1")

    def test_proxy_error_message_redacts_credentials(self, monkeypatch):
        from core.http import HttpError
        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv(
            "https_proxy", "socks5://user:hunter2secret@proxy.corp:1080")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        client = UrllibClient()
        with pytest.raises(HttpError) as exc_info:
            client._pool_for("https://api.osv.dev/v1")
        assert "hunter2secret" not in str(exc_info.value)

    def test_proxy_manager_construction_is_lazy(self, monkeypatch):
        """No ProxyManager exists until a proxied request needs one."""
        from core.http.urllib_backend import UrllibClient
        monkeypatch.setenv("https_proxy", "http://proxy.corp:3128")
        monkeypatch.delenv("no_proxy", raising=False)
        monkeypatch.delenv("NO_PROXY", raising=False)
        client = UrllibClient()
        assert client._proxy_pools == {}
        client._pool_for("https://api.osv.dev/v1")
        assert "https" in client._proxy_pools

    def test_proxy_url_basic_auth_extracted(self, monkeypatch):
        from core.http.urllib_backend import _new_proxy_manager
        pm = _new_proxy_manager("http://user:secret@proxy.corp:3128")
        assert pm.proxy.host == "proxy.corp"
        assert pm.proxy.port == 3128
        assert pm.proxy_headers.get("proxy-authorization", "").startswith(
            "Basic ",
        )


class TestHostInNoProxy:
    def test_matching(self):
        from core.http.urllib_backend import _host_in_no_proxy
        assert _host_in_no_proxy("anything.example", ("*",))
        assert _host_in_no_proxy("example.com", ("example.com",))
        assert _host_in_no_proxy("a.example.com", ("example.com",))
        assert _host_in_no_proxy("a.example.com", (".example.com",))
        assert _host_in_no_proxy("example.com", ("example.com:443",), 443)
        assert not _host_in_no_proxy("notexample.com", ("example.com",))
        assert not _host_in_no_proxy("example.com", ())
        assert _host_in_no_proxy("169.254.169.254", ("169.254.169.254",))


class TestBoundedDrainOnAbort:
    """After an abort (SizeLimitExceeded, 4xx snippet), cleanup must
    not read a hostile remainder to EOF — drain is budgeted and the
    connection is closed when more remains."""

    class _HostileResponse:
        """Response with a huge remainder that tracks post-abort
        reads. stream() raises the caller into the abort path after
        the first chunk; read() then serves from a 10 MB remainder."""

        def __init__(self, remainder_bytes: int = 10 * 1024 * 1024):
            self.status = 200
            self.reason = "OK"
            self.headers: dict[str, str] = {}
            self._remainder = remainder_bytes
            self.bytes_drained = 0
            self.closed = False
            self.released = False

        def stream(self, chunk_size, decode_content=None):
            yield b"x" * 1024   # first chunk trips max_bytes below

        def read(self, amt=None, decode_content=None):
            if self.closed or self._remainder <= 0:
                return b""
            take = self._remainder if amt is None else min(amt, self._remainder)
            self._remainder -= take
            self.bytes_drained += take
            return b"y" * take

        def drain_conn(self):
            # urllib3 2.x semantics: read to EOF, unbounded.
            while self.read(2 ** 20):
                pass

        def geturl(self):
            return ""

        def close(self):
            self.closed = True

        def release_conn(self):
            self.released = True

    def test_size_limit_abort_does_not_drain_hostile_remainder(self):
        resp = self._HostileResponse()
        pool = MagicMock()
        pool.request.return_value = resp
        client = UrllibClient(_http=pool)
        with pytest.raises(SizeLimitExceeded):
            client.request("GET", "https://example.com/huge",
                           max_bytes=512, retries=0)
        # Budgeted: never reads the 10 MB remainder (pre-fix
        # drain_conn consumed all of it), and the connection is
        # closed rather than returned poisoned.
        assert resp.bytes_drained <= 64 * 1024
        assert resp.closed
        assert resp.released

    def test_stream_bytes_abort_does_not_drain_hostile_remainder(self):
        resp = self._HostileResponse()
        pool = MagicMock()
        pool.request.return_value = resp
        client = UrllibClient(_http=pool)
        with pytest.raises(SizeLimitExceeded):
            for _ in client.stream_bytes(
                "https://example.com/huge", max_bytes=512,
            ):
                pass
        assert resp.bytes_drained <= 64 * 1024
        assert resp.closed
        assert resp.released

    def test_small_partial_remainder_is_closed_without_more_reads(self):
        """Even a small unread remainder can stall; close rather than drain."""
        resp = self._HostileResponse(remainder_bytes=2048)
        pool = MagicMock()
        pool.request.return_value = resp
        client = UrllibClient(_http=pool)
        with pytest.raises(SizeLimitExceeded):
            client.request("GET", "https://example.com/big",
                           max_bytes=512, retries=0)
        assert resp.bytes_drained == 0
        assert resp.closed
        assert resp.released


# ---------------------------------------------------------------------------
# HttpError contract hardening: port accessor, raise_on_status=False for
# transient statuses, stream-path exception translation
# ---------------------------------------------------------------------------

class TestInvalidPortTranslation:

    def test_out_of_range_port_raises_http_error(self):
        client, _pool = _client_with_mock_pool(_stub_response(b"{}"))
        with pytest.raises(HttpError, match="invalid port"):
            client.get_json("https://example.com:99999/api")


class TestRaiseOnStatusFalseTransient:

    def test_final_503_response_returned_not_raised(self):
        resp = _stub_response(b"try later", status=503, reason="Unavailable")
        client, _pool = _client_with_mock_pool(resp)
        out = client.request(
            "GET", "https://example.com/x",
            retries=0, raise_on_status=False,
        )
        assert isinstance(out, Response)
        assert out.status == 503
        assert out.body == b"try later"

    def test_final_429_response_returned_not_raised(self):
        resp = _stub_response(
            b"slow down", status=429, reason="Too Many Requests",
            extra_headers={"Retry-After": "1"},
        )
        client, _pool = _client_with_mock_pool(resp)
        out = client.request(
            "GET", "https://example.com/x",
            retries=0, raise_on_status=False,
        )
        assert out.status == 429

    def test_transient_still_retries_before_returning(self):
        bad = _stub_response(b"nope", status=503, reason="Unavailable")
        good = _stub_response(b'{"ok": 1}')
        client, pool = _client_with_mock_pool([bad, good])
        with mock_module_attribute(_clock_consumer, 'time', 'sleep'):
            out = client.request(
                "GET", "https://example.com/x",
                retries=1, raise_on_status=False,
            )
        assert out.status == 200
        assert pool.request.call_count == 2

    def test_default_raise_on_status_unchanged(self):
        resp = _stub_response(b"nope", status=503, reason="Unavailable")
        client, _pool = _client_with_mock_pool(resp)
        with pytest.raises(HttpError):
            client.request("GET", "https://example.com/x", retries=0)


class TestStreamExceptionTranslation:

    def test_request_failure_translates_to_http_error(self):
        import urllib3.exceptions as u3e

        pool = MagicMock()
        pool.request.side_effect = u3e.ProtocolError("connection reset")
        client = UrllibClient(_http=pool)
        it = client.stream_bytes("https://example.com/blob", retries=0)
        with pytest.raises(HttpError, match="stream request failed"):
            list(it)

    def test_mid_stream_failure_translates_to_http_error(self):
        import urllib3.exceptions as u3e

        def _chunks(chunk_size, decode_content=True):
            yield b"first"
            raise u3e.ProtocolError("connection reset mid-body")

        resp = MagicMock()
        resp.status = 200
        resp.headers = {}
        resp.stream = _chunks
        resp.read = lambda *a, **kw: b""
        resp.release_conn = MagicMock()
        resp.geturl = lambda: ""
        client = UrllibClient(_http=MagicMock(
            request=MagicMock(return_value=resp)))
        it = client.stream_bytes("https://example.com/blob", retries=0)
        collected = []
        with pytest.raises(HttpError, match="aborted mid-body"):
            for chunk in it:
                collected.append(chunk)
        assert collected == [b"first"]


# ---------------------------------------------------------------------------
# Circuit breaker vs backoff schedule — per-request granularity
# ---------------------------------------------------------------------------


class TestBreakerPerRequestGranularity:
    """The breaker fail-fasts SUBSEQUENT requests; a request already in
    flight completes its documented backoff schedule. Both directions
    pinned: schedule reachable for status-driven failures AND hard-down
    hosts still bounded to one request's budget + cooldown."""

    def test_in_flight_request_completes_schedule_despite_open_breaker(self):
        """Default threshold (2) opens the circuit on the 2nd 429 of a
        single request — the in-flight request must still fire every
        remaining schedule slot instead of being capped at one retry."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as _mock_sleep,
        ):
            cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
            r429 = _stub_response(b"", status=429, reason="Too Many Requests")
            pool = MagicMock()
            pool.request.return_value = r429
            client = UrllibClient(_http=pool, circuit_breaker=cb)
            with pytest.raises(HttpError, match="Exhausted retries"):
                client.get_json(
                    "https://rate-limited.example.com/x",
                    total_timeout=600, retries=4,
                )
            # All 5 attempts (initial + 4 retries) reached the pool.
            assert pool.request.call_count == 5

            # ...and the breaker still protects the NEXT request.
            assert cb.is_open("rate-limited.example.com", 443)[0] is True
            pool.request.reset_mock()
            with pytest.raises(HttpError, match="Circuit open"):
                client.get_json("https://rate-limited.example.com/y")
            assert pool.request.call_count == 0

    def test_retry_after_honoured_beyond_first_retry(self):
        """Retry-After steers EVERY slot's sleep — pre-fix the breaker
        aborted after the second 429, so a host asking for a pause was
        blocklisted instead of retried per its own instruction; a
        mid-schedule success must also close the circuit again."""
        with (
            mock_module_attribute(_mock_owner('core.http.urllib_backend'), 'time', 'sleep') as mock_sleep,
        ):
            cb = _HostCircuitBreaker(threshold=2, cooldown=120.0)
            r429 = _stub_response(
                b"", status=429, reason="Too Many Requests",
                extra_headers={"Retry-After": "7"},
            )
            ok = _stub_response(b'{"ok": 1}')
            pool = MagicMock()
            pool.request.side_effect = [r429, r429, r429, ok]
            client = UrllibClient(_http=pool, circuit_breaker=cb)
            result = client.get_json(
                "https://flaky.example.com/x", total_timeout=600, retries=3,
            )
            assert result == {"ok": 1}
            sleeps = [c.args[0] for c in mock_sleep.call_args_list]
            assert sleeps == [7, 7, 7]
            assert cb.is_open("flaky.example.com", 443)[0] is False


class TestStreamErrorBodyReadTranslation:
    """A server that answers 4xx/5xx headers then stalls or resets
    during the bounded error-body read raises raw urllib3 types from
    resp.read() — those must translate to HttpError like the mid-body
    loop (consumers guard the stream with ``except HttpError`` only)."""

    def test_4xx_snippet_read_timeout_translates_to_httperror(self):
        import urllib3.exceptions as u3e

        resp = _stub_response(b"", status=503,
                              reason="Service Unavailable", final_url="")

        def _raise(*a, **kw):
            raise u3e.ReadTimeoutError(None, "https://example.com/blob",
                                       "Read timed out.")

        resp.read = _raise
        client, _pool = _client_with_mock_pool(resp)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError) as excinfo:
            next(it)
        assert excinfo.value.status == 503
        assert "error-body read failed" in str(excinfo.value)

    def test_4xx_snippet_protocol_error_translates_to_httperror(self):
        import urllib3.exceptions as u3e

        resp = _stub_response(b"", status=404,
                              reason="Not Found", final_url="")

        def _raise(*a, **kw):
            raise u3e.ProtocolError("Connection broken: reset")

        resp.read = _raise
        client, _pool = _client_with_mock_pool(resp)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError):
            next(it)

    def test_4xx_snippet_normal_read_still_reports_status(self):
        # Two-direction: the happy 4xx path (readable error body)
        # keeps its status + redacted-snippet shape.
        resp = _stub_response(b"nope", status=418,
                              reason="Teapot", final_url="")
        client, _pool = _client_with_mock_pool(resp)
        it = client.stream_bytes("https://example.com/blob")
        with pytest.raises(HttpError) as excinfo:
            next(it)
        assert excinfo.value.status == 418
        assert "418" in str(excinfo.value)
