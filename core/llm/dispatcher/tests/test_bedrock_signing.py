"""Bedrock dispatcher tests — Mantle Anthropic-Messages auth-forward.

The dispatcher's bedrock rule forwards a worker's Anthropic-shape
``/v1/messages`` request to AWS Bedrock Mantle's
``/anthropic/v1/messages`` endpoint, attaching either the static bearer
token (``AWS_BEARER_TOKEN_BEDROCK``) or a SigV4 signature with the
parent's AWS credentials.  No body transformation: the worker speaks
plain Anthropic Messages, the dispatcher just signs and forwards.

These tests drive a real ``httpx`` client (and the real Anthropic SDK)
through the UDS, point the bedrock rule at a captive local upstream,
and assert on what the dispatcher forwarded: path prefixed correctly,
body verbatim, and the right auth header for each mode.

``botocore`` is an optional, parent-only dependency.  The SigV4
signing tests skip when it's absent; the unconfigured-503, bearer-
auth, and env-hygiene tests run unconditionally so CI (which has no
botocore) still exercises the graceful-degradation path and the
credential-scrub guarantee.
"""

from __future__ import annotations

from contextlib import ExitStack, contextmanager
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx
import pytest

from core.testing.fds import read_and_close

from core.llm.dispatcher.auth import (
    BedrockTransformError,
    CredentialStore,
    build_rules,
    seed_from_config,
)
from core.llm.dispatcher.server import LLMDispatcher, _TOKEN_HEADER
from core.llm.dispatcher import auth as auth_module
from core.testing.module_views import module_function_view

from packages.web.tests.http_server import start_http_server

try:
    import botocore  # noqa: F401

    _HAS_BOTOCORE = True
except ImportError:
    _HAS_BOTOCORE = False

needs_botocore = pytest.mark.skipif(
    not _HAS_BOTOCORE,
    reason="botocore not installed (optional parent-only dependency)",
)

# Fixture AWS creds — never real. SigV4 over these proves the parent's
# credentials (not the worker's) signed the request.
_FAKE_AK = "AKIAIOSFODNN7EXAMPLE"
_FAKE_SK = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
_REGION = "us-east-1"
# Mantle accepts bare model IDs — no date suffix, no ``-v1:0`` version,
# no regional prefix.  (Per AWS docs:
# ``client.messages.create(model="anthropic.claude-opus-4-8", ...)``.)
_MODEL = "anthropic.claude-opus-4-8"

_MESSAGES_RESPONSE = {
    "id": "msg_bedrock_test",
    "type": "message",
    "role": "assistant",
    "model": _MODEL,
    "content": [{"type": "text", "text": "pong"}],
    "stop_reason": "end_turn",
    "stop_sequence": None,
    "usage": {"input_tokens": 3, "output_tokens": 1},
}


# ---------------------------------------------------------------------------
# Captive upstream — stands in for bedrock-mantle.<region>.api.aws
# ---------------------------------------------------------------------------


class _CaptureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # noqa: A002 — silence stderr spam
        return

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length) if length else b""
        self.server.captured = {  # type: ignore[attr-defined]
            "path": self.path,
            "headers": {k.lower(): v for k, v in self.headers.items()},
            "body": body,
        }
        resp = json.dumps(_MESSAGES_RESPONSE).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


@pytest.fixture
def upstream():
    """A captive HTTP server the bedrock rule forwards to. Yields
    ``(endpoint_url, get_captured)``."""
    with ExitStack() as cleanup:
        server = HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        server.captured = None  # type: ignore[attr-defined]
        start_http_server(server, cleanup.callback)
        host, port = server.server_address
        yield f"http://{host}:{port}", lambda: server.captured  # type: ignore[attr-defined]


def _bedrock_store(endpoint: str) -> CredentialStore:
    store = CredentialStore()
    store.set_aws(
        access_key=_FAKE_AK,
        secret_key=_FAKE_SK,
        region=_REGION,
        endpoint=endpoint,
    )
    return store


def _post_bedrock(
    dispatcher: LLMDispatcher,
    body: dict,
    *,
    path: str = "/bedrock/v1/messages",
) -> httpx.Response:
    """Post an Anthropic Messages request to the dispatcher's bedrock
    prefix.  Worker sends standard Anthropic shape; dispatcher forwards
    to Mantle (``/anthropic/v1/messages``) with AWS auth attached."""
    socket_path, fd = dispatcher.allocate_worker(label="bedrock-test")
    token = read_and_close(fd, 64).decode().strip()
    transport = httpx.HTTPTransport(uds=str(dispatcher.socket_path))
    with httpx.Client(transport=transport, timeout=10.0) as c:
        return c.post(
            f"http://_{path}",
            headers={
                _TOKEN_HEADER: token,
                "Content-Type": "application/json",
                # Worker SDK leftover the dispatcher must NOT forward:
                "x-api-key": "dummy-not-used",
            },
            content=json.dumps(body).encode("utf-8"),
        )


# ---------------------------------------------------------------------------
# Runtime (InvokeModel) path — explicit ``/bedrock/runtime/...``
# ---------------------------------------------------------------------------


_RUNTIME_INVOKE_RESPONSE = {
    "id": "msg_bedrock_invoke",
    "type": "message",
    "role": "assistant",
    "model": _MODEL,
    "content": [{"type": "text", "text": "pong"}],
    "stop_reason": "end_turn",
    "stop_sequence": None,
    "usage": {"input_tokens": 3, "output_tokens": 1},
}


@pytest.mark.upstream_forward
def test_runtime_bearer_invoke_path(upstream, tmp_path):
    """Worker addresses ``/bedrock/runtime/v1/messages``; dispatcher
    rewrites to ``/model/<id>/invoke``, fills in ``anthropic_version``,
    and forwards with bearer auth.  The model field is MOVED into the
    URL path (no longer in the body)."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-runtime", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-runtime-bearer",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 8,
                "messages": [{"role": "user", "content": "ping"}],
            },
            path="/bedrock/runtime/v1/messages",
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()

    req = captured()
    assert req is not None
    # InvokeModel URL pattern: /model/<urlencoded-id>/invoke
    assert req["path"] == f"/model/{_MODEL}/invoke"
    sent = json.loads(req["body"])
    assert "model" not in sent  # moved into URL
    assert sent["anthropic_version"] == "bedrock-2023-05-31"
    assert sent["max_tokens"] == 8
    hdrs = req["headers"]
    assert hdrs["authorization"] == "Bearer ABSK-runtime"
    assert "x-amz-date" not in hdrs  # bearer auth, not SigV4


@needs_botocore
@pytest.mark.upstream_forward
def test_runtime_sigv4_invoke_path(upstream, tmp_path):
    """Same runtime path with SigV4 auth instead of bearer."""
    endpoint, captured = upstream
    d = LLMDispatcher(
        run_id="bedrock-runtime-sigv4",
        audit_path=tmp_path / "audit.jsonl",
        creds=_bedrock_store(endpoint),
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 8,
                "messages": [{"role": "user", "content": "ping"}],
            },
            path="/bedrock/runtime/v1/messages",
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    req = captured()
    assert req["path"] == f"/model/{_MODEL}/invoke"
    hdrs = req["headers"]
    assert hdrs["authorization"].startswith("AWS4-HMAC-SHA256 ")
    auth = hdrs["authorization"]
    assert f"Credential={_FAKE_AK}/" in auth
    assert f"/{_REGION}/bedrock/aws4_request" in auth


def test_runtime_rejects_count_tokens_path(upstream, tmp_path):
    """count_tokens has no InvokeModel equivalent — short-circuit at
    the dispatcher rather than burn a network round trip to AWS just
    to get a different opaque 4xx back.  Error mentions
    ``RAPTOR_BEDROCK_API=mantle`` so the operator knows where to go."""
    endpoint, _ = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-runtime-ct-reject",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "messages": []},
            path="/bedrock/runtime/v1/messages/count_tokens",
        )
        assert resp.status_code == 400
        assert "RAPTOR_BEDROCK_API=mantle" in resp.json()["error"]
    finally:
        d.shutdown()


def test_runtime_rejects_streaming(upstream, tmp_path):
    """InvokeModel doesn't have a JSON-line streaming protocol (the
    streaming sibling is ``InvokeModelWithResponseStream`` with a
    different response framing).  The dispatcher rejects with a clean
    400 + actionable error message rather than forwarding."""
    endpoint, _ = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-stream", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-runtime-stream-reject",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 8,
                "stream": True,
                "messages": [{"role": "user", "content": "ping"}],
            },
            path="/bedrock/runtime/v1/messages",
        )
        assert resp.status_code == 400
        # Operator guidance: use Mantle for streaming.
        assert "RAPTOR_BEDROCK_API=mantle" in resp.json()["error"]
    finally:
        d.shutdown()


def test_mantle_rejects_path_traversal():
    """A compromised worker sending a raw HTTP request with ``..``
    segments in the path field — bypassing httpx's client-side URL
    normalisation — would otherwise reach an arbitrary URL under the
    Bedrock host with the parent's bearer/SigV4 attached.  ``..``
    segments must be rejected at the ``prepare_request`` hook BEFORE
    signing.

    Tested by calling ``_bedrock_prepare`` directly — httpx in the
    integration helper sanitises ``..`` client-side so the
    dispatcher only ever sees a normalised path through that path.
    The threat we care about is a raw socket-level forge, which this
    direct call models faithfully."""
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK", region=_REGION,
        endpoint="https://example.invalid",
    )
    rule = build_rules(store)["bedrock"]
    for path in (
        "/mantle/v1/messages/../../foo",
        "/runtime/v1/messages/../../foo",
        "/v1/messages/../etc/passwd",
    ):
        with pytest.raises(BedrockTransformError) as ei:
            rule.prepare_request("POST", path, {}, b"{}")
        assert ei.value.status == 400
        assert "path traversal" in ei.value.message


def test_mantle_rejects_unknown_path(upstream, tmp_path):
    """Mantle's surface is finite: ``/v1/messages`` and
    ``/v1/messages/count_tokens``.  Forwarding anything else gets a
    confusing AWS 4xx — reject upfront with operator-actionable
    guidance."""
    endpoint, _ = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-mantle-unknown",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "messages": []},
            path="/bedrock/mantle/v1/models",
        )
        assert resp.status_code == 400
        assert "not a supported Mantle endpoint" in resp.json()["error"]
    finally:
        d.shutdown()


@pytest.mark.upstream_forward
def test_anthropic_version_null_overwritten(upstream, tmp_path):
    """A worker (or operator) supplying ``anthropic_version: null`` —
    common JSON-templating typo — must NOT be forwarded verbatim.
    Mantle rejects null with an opaque 4xx, so we treat anything
    that isn't a non-empty string as "operator wants the default"
    and fill in the canonical value."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-aver-null",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 8,
                "messages": [],
                "anthropic_version": None,
            },
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    sent = json.loads(captured()["body"])
    assert sent["anthropic_version"] == "bedrock-2023-05-31"


def test_runtime_targets_bedrock_runtime_host(tmp_path, monkeypatch):
    """The runtime path's endpoint URL is the legacy bedrock-runtime
    host, NOT bedrock-mantle.  Verified by intercepting
    ``aws_bedrock_endpoint("runtime")`` — proves API selection drives
    host selection at the store layer, not just at the rule layer."""
    store = CredentialStore()
    store.set_aws(bearer_token="ABSK", region="us-east-1")
    mantle_url = store.aws_bedrock_endpoint("mantle")
    runtime_url = store.aws_bedrock_endpoint("runtime")
    assert mantle_url == "https://bedrock-mantle.us-east-1.api.aws"
    assert runtime_url == "https://bedrock-runtime.us-east-1.amazonaws.com"
    # Default (no api) → mantle, matching the operator-default contract.
    assert store.aws_bedrock_endpoint() == mantle_url


# ---------------------------------------------------------------------------
# Mantle path — signing + path-prefix forwarding (need botocore)
# ---------------------------------------------------------------------------


@needs_botocore
@pytest.mark.upstream_forward
def test_messages_sigv4_forward(upstream, tmp_path):
    """A SigV4-signed Messages request: model + messages forwarded
    verbatim, path prefixed with ``/anthropic`` (``/v1/messages`` →
    ``/anthropic/v1/messages``), SigV4 headers correctly attached,
    worker's stale x-api-key header dropped.  ``anthropic_version``
    is injected (see ``test_anthropic_version_*``)."""
    endpoint, captured = upstream
    d = LLMDispatcher(
        run_id="bedrock-sig",
        audit_path=tmp_path / "audit.jsonl",
        creds=_bedrock_store(endpoint),
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "ping"}],
            },
        )
        assert resp.status_code == 200
        assert resp.json()["content"][0]["text"] == "pong"
    finally:
        d.shutdown()

    req = captured()
    assert req is not None, "upstream never received the forwarded request"

    # Path forwarded with /anthropic prefix — Mantle, not InvokeModel.
    assert req["path"] == "/anthropic/v1/messages"

    # Body forwarded — model stays in body, anthropic_version filled
    # in (Mantle requires it), original Anthropic shape preserved.
    sent = json.loads(req["body"])
    assert sent["model"] == _MODEL
    assert sent["anthropic_version"] == "bedrock-2023-05-31"
    assert sent["max_tokens"] == 16
    assert sent["messages"] == [{"role": "user", "content": "ping"}]

    # Headers: worker's stale x-api-key gone; SigV4 present.
    hdrs = req["headers"]
    assert "x-api-key" not in hdrs
    assert hdrs.get("authorization", "").startswith("AWS4-HMAC-SHA256 ")
    assert "x-amz-date" in hdrs
    assert hdrs.get("content-type") == "application/json"

    auth = hdrs["authorization"]
    assert f"Credential={_FAKE_AK}/" in auth
    assert f"/{_REGION}/bedrock/aws4_request" in auth
    sig = re.search(r"Signature=([0-9a-f]{64})\b", auth)
    assert sig, f"no 64-hex signature in {auth!r}"


@needs_botocore
@pytest.mark.upstream_forward
def test_messages_signature_matches_wire_request(
    upstream, tmp_path, monkeypatch,
):
    """Cryptographic verification: freeze botocore's clock, capture the
    EXACT path/host/headers/body the dispatcher transmitted,
    independently re-sign that wire request, and assert the recomputed
    SigV4 ``Authorization`` is byte-identical.  AWS verifies a request
    by performing this same recomputation, so a match proves the
    signature is valid for what actually went on the wire — and would
    FAIL if httpx altered the path encoding between signing and sending."""
    import datetime as _dt

    import botocore.auth as _ba
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    fixed = _dt.datetime(2026, 1, 2, 3, 4, 5, tzinfo=_dt.timezone.utc)
    monkeypatch.setattr(_ba, "get_current_datetime", lambda: fixed)

    endpoint, captured = upstream
    d = LLMDispatcher(
        run_id="bedrock-verify",
        audit_path=tmp_path / "audit.jsonl",
        creds=_bedrock_store(endpoint),
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "ping"}],
            },
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()

    req = captured()
    assert req is not None
    host = endpoint.split("://", 1)[1]
    wire_url = f"http://{host}{req['path']}"
    check = AWSRequest(
        method="POST", url=wire_url, data=req["body"],
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
    )
    SigV4Auth(
        Credentials(_FAKE_AK, _FAKE_SK), "bedrock", _REGION,
    ).add_auth(check)
    assert check.headers["X-Amz-Date"] == req["headers"]["x-amz-date"]
    assert check.headers["Authorization"] == req["headers"]["authorization"]


@pytest.mark.upstream_forward
def test_anthropic_sdk_roundtrip(upstream, tmp_path):
    """The strongest CI-friendly E2E: the real Anthropic SDK, pointed at
    ``/bedrock`` via :func:`make_bedrock_client`, gets a parsed Message
    back via the dispatcher's bearer-auth path.  No botocore needed
    (bearer mode short-circuits SigV4)."""
    pytest.importorskip("anthropic")
    from core.llm.dispatcher.client import make_bedrock_client

    endpoint, _ = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-roundtrip", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-sdk",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        socket_path, fd = d.allocate_worker(label="bedrock-sdk")
        token = read_and_close(fd, 64).decode().strip()
        client = make_bedrock_client(
            socket_path=str(d.socket_path), token=token,
        )
        result = client.messages.create(
            model=_MODEL,
            max_tokens=16,
            messages=[{"role": "user", "content": "ping"}],
        )
        assert result.content[0].text == "pong"
        assert result.stop_reason == "end_turn"
    finally:
        d.shutdown()


@pytest.mark.upstream_forward
def test_streaming_messages_passes_through(upstream, tmp_path):
    """``stream=true`` is forwarded verbatim — Mantle supports SSE
    natively via the standard Anthropic streaming protocol.  The
    dispatcher does not transform/reject; it just forwards the body
    flag through."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-stream", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-stream",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 8,
                "stream": True,
                "messages": [{"role": "user", "content": "ping"}],
            },
        )
        # The captive upstream returns JSON (not SSE), so the dispatcher
        # gets 200 — the important assertion is that the dispatcher
        # didn't REJECT streaming with a 400 like the old InvokeModel
        # path did.
        assert resp.status_code == 200
    finally:
        d.shutdown()
    sent = json.loads(captured()["body"])
    assert sent["stream"] is True   # forwarded verbatim


@pytest.mark.upstream_forward
def test_count_tokens_path_forwarded(upstream, tmp_path):
    """The dispatcher forwards arbitrary paths under ``/bedrock/`` with
    the ``/anthropic`` prefix — not just ``/v1/messages``.
    ``/v1/messages/count_tokens`` is the obvious second one (used by
    SDKs for context budgeting)."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-models", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-count",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {}, path="/bedrock/v1/messages/count_tokens",
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    assert captured()["path"] == "/anthropic/v1/messages/count_tokens"


# ---------------------------------------------------------------------------
# Bedrock API-key / bearer-token auth (no botocore — CI-safe)
# ---------------------------------------------------------------------------


@pytest.mark.upstream_forward
def test_anthropic_version_injected_when_missing(upstream, tmp_path):
    """Mantle inherits Bedrock InvokeModel's ``anthropic_version``
    requirement (``"bedrock-2023-05-31"``).  The Anthropic SDK doesn't
    add the field (the public API doesn't need it), so the dispatcher
    injects it on the way to Mantle when the worker omitted it."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-aver", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-aver",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "max_tokens": 8, "messages": []}
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    sent = json.loads(captured()["body"])
    assert sent["anthropic_version"] == "bedrock-2023-05-31"


@pytest.mark.upstream_forward
def test_anthropic_version_operator_value_preserved(upstream, tmp_path):
    """An operator who deliberately set a different ``anthropic_version``
    (e.g. a future-dated schema version) should see their value
    forwarded — the dispatcher only fills the slot when missing."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-aver", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-aver-pre",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 8,
                "messages": [],
                "anthropic_version": "bedrock-2099-12-31",
            },
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    sent = json.loads(captured()["body"])
    assert sent["anthropic_version"] == "bedrock-2099-12-31"


@pytest.mark.upstream_forward
def test_messages_bearer_auth(upstream, tmp_path):
    """Bedrock API-key path: a static ``Authorization: Bearer`` header,
    no SigV4, no botocore — body and path forwarded verbatim.  Mirrors
    what the AWS SDKs send when ``AWS_BEARER_TOKEN_BEDROCK`` is set."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK-test-token-xyz",
        region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-bearer",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {
                "model": _MODEL,
                "max_tokens": 16,
                "messages": [{"role": "user", "content": "ping"}],
            },
        )
        assert resp.status_code == 200
        assert resp.json()["content"][0]["text"] == "pong"
    finally:
        d.shutdown()

    req = captured()
    assert req["path"] == "/anthropic/v1/messages"
    hdrs = req["headers"]
    assert hdrs.get("authorization") == "Bearer ABSK-test-token-xyz"
    assert "x-amz-date" not in hdrs  # bearer auth, not SigV4
    assert hdrs.get("content-type") == "application/json"
    # Body forwarded — model stays in body, Anthropic shape preserved,
    # ``anthropic_version`` injected by the dispatcher.
    sent = json.loads(req["body"])
    assert sent["model"] == _MODEL
    assert sent["anthropic_version"] == "bedrock-2023-05-31"


@pytest.mark.upstream_forward
def test_bedrock_bearer_precedence_over_sigv4(upstream, tmp_path):
    """When both a bearer token and SigV4 keys are present, bearer wins
    (matching the AWS SDKs) — proven by the absence of a SigV4 date and
    the presence of the Bearer header. Needs no botocore precisely
    because the bearer branch short-circuits before aws_signer()."""
    endpoint, captured = upstream
    store = CredentialStore()
    store.set_aws(
        access_key=_FAKE_AK, secret_key=_FAKE_SK,
        bearer_token="ABSK-wins", region=_REGION, endpoint=endpoint,
    )
    d = LLMDispatcher(
        run_id="bedrock-precedence",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "max_tokens": 8, "messages": []}
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()

    hdrs = captured()["headers"]
    assert hdrs.get("authorization") == "Bearer ABSK-wins"
    assert "x-amz-date" not in hdrs


def test_bedrock_bearer_without_region_503(tmp_path, monkeypatch):
    """A bearer token with no resolvable region can't build the regional
    host → unconfigured → 503. SigV4 fallback forced off so the result is
    deterministic regardless of ambient AWS creds/botocore."""
    store = CredentialStore()
    store.set_aws(bearer_token="ABSK-x")
    store._aws_region = None
    monkeypatch.setattr(store, "aws_signer", lambda: None)
    assert build_rules(store)["bedrock"].is_configured() is False

    d = LLMDispatcher(
        run_id="bedrock-noregion",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "max_tokens": 8, "messages": []}
        )
        assert resp.status_code == 503
    finally:
        d.shutdown()


# ---------------------------------------------------------------------------
# Graceful degradation + env hygiene (run WITHOUT botocore — CI-safe)
# ---------------------------------------------------------------------------


def test_bedrock_unconfigured_returns_503(tmp_path, monkeypatch):
    """No usable AWS signer (botocore missing / no creds) → 503, the same
    UX as any unconfigured provider. Forced deterministically so the test
    is independent of the ambient AWS credential chain."""
    store = CredentialStore()
    monkeypatch.setattr(store, "aws_signer", lambda: None)
    assert build_rules(store)["bedrock"].is_configured() is False

    d = LLMDispatcher(
        run_id="bedrock-503",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "max_tokens": 8, "messages": []}
        )
        assert resp.status_code == 503
        assert "bedrock" in resp.json()["error"]
    finally:
        d.shutdown()


def test_bedrock_signing_failure_returns_502(tmp_path, monkeypatch):
    """A signing failure that is NOT a BedrockTransformError — e.g. a
    botocore credential refresh raising inside SigV4Auth.add_auth when an
    SSO/IMDS token expires mid-run — is mapped to a clean 502 + audit row,
    not an exception that escapes the handler thread and drops the worker's
    connection. Runs without botocore: the signer is faked configured and
    the transform is forced to raise."""
    import core.llm.dispatcher.auth as auth_mod

    store = CredentialStore()
    # Configured (so we get past the 503 gate) ...
    monkeypatch.setattr(
        store, "aws_signer",
        lambda: ("creds", _REGION, "https://x.invalid"),
    )
    # ... but signing blows up the way a credential refresh would.
    def _boom(*a, **k):
        raise RuntimeError("simulated credential refresh failure")

    monkeypatch.setattr(
        auth_mod, "_build_signed_mantle_request", _boom,
    )

    d = LLMDispatcher(
        run_id="bedrock-502",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "max_tokens": 8, "messages": []}
        )
        assert resp.status_code == 502
        assert "signing failed" in resp.json()["error"]
    finally:
        d.shutdown()

    audit = (tmp_path / "audit.jsonl").read_text()
    assert "provider.transform_error" in audit


# ---------------------------------------------------------------------------
# Bearer-token expiry — JWT exp decode + pre-flight rejection
# ---------------------------------------------------------------------------


def _make_jwt_with_exp(exp_unix: int) -> str:
    """Build a syntactically-valid (but unsigned) JWT carrying a single
    ``exp`` claim — only the payload is parsed by our decoder; header
    and signature can be anything dot-separated."""
    import base64 as _b64
    payload = json.dumps({"exp": exp_unix}).encode("utf-8")
    payload_b64 = _b64.urlsafe_b64encode(payload).rstrip(b"=").decode("ascii")
    return f"header.{payload_b64}.signature"


def test_decode_bedrock_bearer_exp_jwt():
    """JWT-shaped tokens with an exp claim are decoded to a unix
    timestamp.  Long-term API keys (opaque non-JWT strings) return
    None.  Garbage returns None."""
    from core.llm.dispatcher.auth import _decode_bedrock_bearer_exp

    assert _decode_bedrock_bearer_exp(_make_jwt_with_exp(1234567890)) == 1234567890
    # opaque long-term key
    assert _decode_bedrock_bearer_exp("ABSK-long-term-opaque-key") is None
    # malformed
    assert _decode_bedrock_bearer_exp("") is None
    assert _decode_bedrock_bearer_exp("not.enough") is None
    assert _decode_bedrock_bearer_exp("a.b.c.d") is None
    assert _decode_bedrock_bearer_exp("a.!!!notbase64.c") is None


def test_credential_store_caches_bearer_exp_at_init(monkeypatch):
    """exp is decoded once at construction so the hot path doesn't
    re-parse on every request."""
    import time as _t
    future = int(_t.time()) + 3600
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", _make_jwt_with_exp(future))
    monkeypatch.setenv("AWS_REGION", _REGION)
    store = CredentialStore()
    assert store.bedrock_bearer_exp() == future
    assert store.bedrock_bearer_expired() is False


def test_credential_store_bearer_expired_true_when_exp_past():
    """An already-expired JWT bearer flips ``bedrock_bearer_expired()``."""
    import time as _t
    past = int(_t.time()) - 60
    store = CredentialStore()
    store.set_aws(bearer_token=_make_jwt_with_exp(past))
    assert store.bedrock_bearer_expired() is True


def test_credential_store_opaque_bearer_never_expired():
    """Long-term API keys are opaque strings — no exp signal, never
    treated as expired."""
    store = CredentialStore()
    store.set_aws(bearer_token="ABSK-opaque-long-term")
    assert store.bedrock_bearer_exp() is None
    assert store.bedrock_bearer_expired() is False


def test_dispatcher_rejects_expired_bearer_preflight(tmp_path, monkeypatch):
    """Mantle path with an expired JWT bearer AND no resolvable SigV4
    chain fails fast (401 + clear operator guidance) BEFORE any
    network call.  Saves the round trip and surfaces an actionable
    error instead of opaque AWS 401.  (With a resolvable chain the
    dispatcher falls back to SigV4 instead — covered by
    ``test_expired_bearer_falls_back_to_sigv4``.)"""
    import time as _t
    past = int(_t.time()) - 60
    store = CredentialStore()
    store.set_aws(
        bearer_token=_make_jwt_with_exp(past),
        region=_REGION,
        endpoint="https://example.invalid",
    )
    monkeypatch.setattr(
        store, "_resolve_aws_credentials", lambda profile=None: None,
    )
    d = LLMDispatcher(
        run_id="bedrock-expired-mantle",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d, {"model": _MODEL, "messages": []},
            path="/bedrock/mantle/v1/messages",
        )
        assert resp.status_code == 401
        assert "expired" in resp.json()["error"]
        # Same gate on the runtime path.
        resp2 = _post_bedrock(
            d, {"model": _MODEL, "messages": []},
            path="/bedrock/runtime/v1/messages",
        )
        assert resp2.status_code == 401
        assert "expired" in resp2.json()["error"]
    finally:
        d.shutdown()


def test_bedrock_session_warnings_short_bearer(monkeypatch):
    """JWT bearer expiring before the expected run duration gets a
    countdown warning with the operator escape hatch."""
    import time as _t
    soon = int(_t.time()) + 600   # 10 minutes
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", _make_jwt_with_exp(soon))
    store = CredentialStore()
    warnings = store.bedrock_session_warnings(expected_run_seconds=3600)
    assert any(
        "expires in" in w and "long-term API key" in w for w in warnings
    )


def test_bedrock_session_warnings_unmanaged_asia_env(monkeypatch):
    """ASIA env credentials with no profile + no creds file get the
    'configure aws sso' guidance."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ASIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "session")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE", raising=False)
    with _without_credential_file():
        store = CredentialStore()
        warnings = store.bedrock_session_warnings()
        assert any("short-lived" in w and "aws configure sso" in w for w in warnings)


def test_bedrock_session_warnings_silent_for_long_term_setup(monkeypatch):
    """AKIA env creds + no bearer + botocore importable = the well-
    trodden setup, no warnings.  Mocked here so the test passes both
    in CI (no botocore) and on dev hosts (where it is installed) —
    we're only asserting the behaviour when botocore IS available."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # Model botocore presence only inside the warning-method view.
    # Drop the no-creds-file requirement so this test doesn't depend
    # on whether the dev host has ~/.aws/credentials.  We're only
    # asserting that AKIA + no bearer + botocore = silent.
    monkeypatch.delenv("AWS_SHARED_CREDENTIALS_FILE", raising=False)
    with _without_credential_file(botocore_available=True):
        store = CredentialStore()
        assert store.bedrock_session_warnings() == []


class _NoCredentialsPath(type(auth_module.Path())):
    def is_file(self):
        return False


@contextmanager
def _without_credential_file(*, botocore_available=False):
    import builtins
    from types import ModuleType

    original = CredentialStore.bedrock_session_warnings
    importer = builtins.__import__
    sdk = ModuleType("botocore")
    def available(name, *args, **kwargs):
        if name == "botocore":
            return sdk
        return importer(name, *args, **kwargs)
    view = module_function_view(
        auth_module,
        bindings={"_owned_warnings": original, "Path": _NoCredentialsPath},
        import_hook=available if botocore_available else None,
    )
    with pytest.MonkeyPatch.context() as scope:
        scope.setattr(CredentialStore, "bedrock_session_warnings", view._owned_warnings)
        yield view


@contextmanager
def _without_botocore(*, no_credentials_file=False):
    import builtins

    original = CredentialStore.bedrock_session_warnings
    importer = builtins.__import__
    def absent(name, *args, **kwargs):
        if name == "botocore" or name.startswith("botocore."):
            raise ImportError("no botocore in this test")
        return importer(name, *args, **kwargs)
    bindings = {"_owned_warnings": original}
    if no_credentials_file:
        bindings["Path"] = _NoCredentialsPath
    view = module_function_view(auth_module, bindings=bindings, import_hook=absent)
    with pytest.MonkeyPatch.context() as scope:
        scope.setattr(CredentialStore, "bedrock_session_warnings", view._owned_warnings)
        yield


def test_bedrock_session_warnings_sigv4_intent_without_botocore(monkeypatch):
    """When SigV4 credentials are configured (env keys, profile, or
    shared credentials file) but ``botocore`` isn't importable, warn
    loudly at startup — otherwise the operator's first request would
    be a confusing 503."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "secret")
    monkeypatch.delenv("AWS_BEARER_TOKEN_BEDROCK", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


    with _without_botocore():
        store = CredentialStore()
        warnings = store.bedrock_session_warnings()
        assert any(
            "botocore" in w and "pip install" in w for w in warnings
        ), f"expected botocore warning, got {warnings!r}"


def test_bedrock_session_warnings_bearer_only_no_botocore_warning(monkeypatch):
    """Bearer-only operators don't need botocore — no warning even
    when it's absent."""
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "ABSK-opaque")
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)


    with _without_botocore(no_credentials_file=True):
        store = CredentialStore()
        warnings = store.bedrock_session_warnings()
        assert not any("botocore" in w for w in warnings)


# ---------------------------------------------------------------------------
# Credential lookup order — chain-prefers-refreshable for short-lived
# ---------------------------------------------------------------------------


@needs_botocore
def test_credential_lookup_prefers_chain_when_profile_set(monkeypatch):
    """AWS_PROFILE pins the chain regardless of env-supplied static
    creds.  Profiles back SSO / role assumption, which return
    RefreshableCredentials — operators using a profile signal they
    want refresh."""
    import botocore.credentials as _bc
    import botocore.session as _bs

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAENV")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "envsecret")
    monkeypatch.setenv("AWS_PROFILE", "myrole")
    monkeypatch.setenv("AWS_REGION", _REGION)
    store = CredentialStore()

    chain_creds = _bc.Credentials("AKIACHAIN", "chainsecret", None)
    fake_session_created = {}

    class _FakeSession:
        def __init__(self, profile=None):
            fake_session_created["profile"] = profile
        def get_credentials(self):
            return chain_creds
        def get_config_variable(self, *a, **k):
            return _REGION

    monkeypatch.setattr(_bs, "Session", _FakeSession)
    result = store._resolve_aws_credentials()
    assert result is not None
    creds, region = result
    assert creds.access_key == "AKIACHAIN"   # chain wins
    assert fake_session_created["profile"] == "myrole"


@needs_botocore
def test_credential_lookup_prefers_chain_when_env_looks_short_lived(monkeypatch):
    """ASIA env creds → try chain first; fall back to env if chain
    returns nothing.  This handles the "operator pasted temp creds
    but also has SSO configured" case without forcing them to unset env."""
    import botocore.credentials as _bc
    import botocore.session as _bs

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ASIAEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "envsecret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "envtoken")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_REGION", _REGION)
    store = CredentialStore()

    chain_creds = _bc.Credentials("ASIACHAIN", "chainsecret", "chaintoken")
    class _Session:
        def __init__(self, profile=None): pass
        def get_credentials(self): return chain_creds
        def get_config_variable(self, *a, **k): return _REGION
    monkeypatch.setattr(_bs, "Session", _Session)
    result = store._resolve_aws_credentials()
    assert result is not None
    creds, _region = result
    assert creds.access_key == "ASIACHAIN"  # chain wins


@needs_botocore
def test_credential_lookup_falls_back_to_env_when_chain_empty(monkeypatch):
    """ASIA env creds + chain returns nothing → env snapshot wins.
    Operator with only env vars still gets to make requests; refresh
    just isn't available (covered by startup warning separately)."""
    import botocore.session as _bs

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "ASIAONLYENV")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "envsecret")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "envtoken")
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_REGION", _REGION)
    store = CredentialStore()

    class _EmptySession:
        def __init__(self, profile=None): pass
        def get_credentials(self): return None
        def get_config_variable(self, *a, **k): return None
    monkeypatch.setattr(_bs, "Session", _EmptySession)
    result = store._resolve_aws_credentials()
    assert result is not None
    creds, _region = result
    assert creds.access_key == "ASIAONLYENV"


@needs_botocore
def test_credential_lookup_long_lived_akia_stays_static(monkeypatch):
    """AKIA env keys + no session token + no profile → static
    snapshot.  The chain is NOT consulted (no point — AKIA never
    expires, and operators with both AKIA env and a profile likely
    want the env to win)."""
    import botocore.session as _bs

    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAONLYENV")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "envsecret")
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.setenv("AWS_REGION", _REGION)
    store = CredentialStore()

    chain_called = []
    class _Session:
        def __init__(self, profile=None): chain_called.append(True)
        def get_credentials(self): return None
        def get_config_variable(self, *a, **k): return None
    monkeypatch.setattr(_bs, "Session", _Session)
    result = store._resolve_aws_credentials()
    assert result is not None
    creds, _region = result
    assert creds.access_key == "AKIAONLYENV"
    assert chain_called == []   # AKIA path doesn't consult chain


def test_aws_secrets_popped_from_env(monkeypatch):
    """AWS secret env vars are read-and-erased at CredentialStore
    construction — so they're gone from os.environ before any worker is
    spawned (the same isolation the other provider keys get)."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", _FAKE_AK)
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", _FAKE_SK)
    monkeypatch.setenv("AWS_SESSION_TOKEN", "session-token-xyz")
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "ABSK-bearer-secret")
    monkeypatch.setenv("AWS_REGION", _REGION)

    store = CredentialStore()

    # Secrets erased from the live environment...
    assert "AWS_ACCESS_KEY_ID" not in os.environ
    assert "AWS_SECRET_ACCESS_KEY" not in os.environ
    assert "AWS_SESSION_TOKEN" not in os.environ
    assert "AWS_BEARER_TOKEN_BEDROCK" not in os.environ
    # ...but captured in the parent's store.
    assert store.get("aws_access_key_id") == _FAKE_AK
    assert store.get("aws_secret_access_key") == _FAKE_SK
    assert store.get("aws_session_token") == "session-token-xyz"
    assert store.get("aws_bearer_token") == "ABSK-bearer-secret"
    # Region is not a secret and stays readable.
    assert store._aws_region == _REGION
    assert os.environ.get("AWS_REGION") == _REGION


def test_credential_store_prefers_raptor_bedrock_profile(monkeypatch):
    """``RAPTOR_BEDROCK_PROFILE`` outranks the ambient ``AWS_PROFILE``
    so the operator can pin which identity signs Bedrock requests on a
    box whose ambient profile serves unrelated tooling."""
    monkeypatch.setenv("AWS_PROFILE", "unrelated-infra")
    monkeypatch.setenv("RAPTOR_BEDROCK_PROFILE", "bedrock-access")
    store = CredentialStore()
    assert store._aws_profile == "bedrock-access"


def test_credential_store_falls_back_to_ambient_profile(monkeypatch):
    """Without the RAPTOR-specific var, the ambient profile is used —
    today's behavior, unchanged."""
    monkeypatch.setenv("AWS_PROFILE", "ambient-profile")
    monkeypatch.delenv("RAPTOR_BEDROCK_PROFILE", raising=False)
    store = CredentialStore()
    assert store._aws_profile == "ambient-profile"


# ---------------------------------------------------------------------------
# Per-model signing overrides (models.json aws_profile / region)
# ---------------------------------------------------------------------------

def test_override_lookup_exact_bare_and_wildcard():
    store = CredentialStore()
    store.set_aws_model_override(
        "anthropic.claude-opus-4-8", profile="pinned", region="eu-west-1",
    )
    body = json.dumps({"model": "anthropic.claude-opus-4-8"}).encode()
    assert store.aws_override_for_body(body) == {
        "profile": "pinned", "region": "eu-west-1",
    }
    # Bare-id fallback: a prefixed request id peels to a registered key.
    store2 = CredentialStore()
    store2.set_aws_model_override("claude-opus-4-8", profile="pinned")
    body2 = json.dumps({"model": "us.anthropic.claude-opus-4-8"}).encode()
    assert store2.aws_override_for_body(body2) == {"profile": "pinned"}
    # Wildcard: model-less registration applies to any model.
    store3 = CredentialStore()
    store3.set_aws_model_override("", region="us-west-2")
    assert store3.aws_override_for_body(body) == {"region": "us-west-2"}
    # No overrides registered → body is never parsed, {} returned.
    store4 = CredentialStore()
    assert store4.aws_override_for_body(b"not json") == {}


@pytest.mark.fresh_process  # Leaves refused key state behind.
def test_seed_from_config_registers_bedrock_override(tmp_path, monkeypatch):
    cfg = tmp_path / "models.json"
    cfg.write_text(json.dumps({"models": [
        {"provider": "bedrock", "model": "us.anthropic.claude-opus-4-8",
         "aws_profile": "bedrock-access", "region": "us-west-2"},
    ]}))
    monkeypatch.setenv("RAPTOR_CONFIG", str(cfg))
    store = CredentialStore()
    seed_from_config(store)
    expected = {"profile": "bedrock-access", "region": "us-west-2"}
    for model in (
        "us.anthropic.claude-opus-4-8",   # verbatim
        "anthropic.claude-opus-4-8",      # mantle-normalized
        "claude-opus-4-8",                # bare
    ):
        body = json.dumps({"model": model}).encode()
        assert store.aws_override_for_body(body) == expected, model


@pytest.mark.fresh_process  # Leaves refused key state behind.
def test_seed_from_config_modelless_entry_is_wildcard(tmp_path, monkeypatch):
    cfg = tmp_path / "models.json"
    cfg.write_text(json.dumps({"models": [
        {"provider": "bedrock", "aws_profile": "bedrock-access"},
    ]}))
    monkeypatch.setenv("RAPTOR_CONFIG", str(cfg))
    store = CredentialStore()
    seed_from_config(store)
    body = json.dumps({"model": "anthropic.claude-opus-4-8"}).encode()
    assert store.aws_override_for_body(body) == {"profile": "bedrock-access"}


def test_signer_region_override_changes_scope_and_host(monkeypatch):
    """The override region flows into BOTH the signing scope and the
    endpoint hostname — one value, they must agree.

    Resolution is faked with an opaque credentials object: the logic
    under test is the store's region plumbing, not botocore (which is
    optional and absent on bare CI — the resolver would answer None
    there and mask the assertion)."""
    store = CredentialStore()
    store.set_aws(access_key=_FAKE_AK, secret_key=_FAKE_SK, region=_REGION)
    monkeypatch.setattr(
        store, "_resolve_aws_credentials",
        lambda profile=None: (object(), _REGION),
    )
    signer = store.aws_signer("mantle", region="eu-west-1")
    assert signer is not None
    _credentials, region, endpoint = signer
    assert region == "eu-west-1"
    assert endpoint == "https://bedrock-mantle.eu-west-1.api.aws"
    # Default call unchanged.
    _credentials, region2, endpoint2 = store.aws_signer("mantle")
    assert region2 == _REGION
    assert _REGION in endpoint2


def test_signer_cache_is_per_profile(monkeypatch):
    """Distinct profiles resolve independently; a failed profile is
    cached as unusable without poisoning the default."""
    store = CredentialStore()
    store.set_aws(access_key=_FAKE_AK, secret_key=_FAKE_SK, region=_REGION)
    calls = []

    def _fake_resolve(profile=None):
        calls.append(profile)
        if profile == "broken":
            return None
        # Opaque credentials: the cache keying under test never looks
        # inside them, and importing botocore here would couple this
        # pure-RAPTOR test to an optional dependency.
        return (object(), _REGION)

    monkeypatch.setattr(store, "_resolve_aws_credentials", _fake_resolve)
    assert store.aws_signer("mantle", profile="broken") is None
    assert store.aws_signer("mantle") is not None
    assert store.aws_signer("mantle", profile="broken") is None
    # One resolution per distinct profile, cached afterwards.
    assert calls == ["broken", None]


@needs_botocore
@pytest.mark.upstream_forward
def test_per_model_profile_forces_sigv4_over_bearer(upstream, tmp_path):
    """An entry-pinned profile signs with SigV4 even when a bearer
    token is present — the pin chooses the identity; bearer has none."""
    endpoint, captured = upstream
    store = _bedrock_store(endpoint)
    store.set_aws(bearer_token="ABSK-opaque-long-term")
    store.set_aws_model_override(_MODEL, profile="pinned-prof")

    import botocore.credentials

    def _fake_resolve(profile=None):
        assert profile == "pinned-prof"
        return (botocore.credentials.Credentials(_FAKE_AK, _FAKE_SK),
                _REGION)

    store._resolve_aws_credentials = _fake_resolve
    d = LLMDispatcher(
        run_id="bedrock-override-profile",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {"model": _MODEL, "max_tokens": 8,
             "messages": [{"role": "user", "content": "ping"}]},
            path="/bedrock/mantle/v1/messages",
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    req = captured()
    auth = req["headers"]["authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 "), auth
    assert f"Credential={_FAKE_AK}/" in auth


@needs_botocore
@pytest.mark.upstream_forward
def test_expired_bearer_falls_back_to_sigv4(upstream, tmp_path):
    """An expired JWT bearer with a resolvable SigV4 chain signs with
    the chain (one warning) instead of hard-401ing while healthy
    credentials sit unused."""
    import time as _t
    endpoint, captured = upstream
    store = _bedrock_store(endpoint)
    store.set_aws(bearer_token=_make_jwt_with_exp(int(_t.time()) - 60))
    d = LLMDispatcher(
        run_id="bedrock-expired-bearer-fallback",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {"model": _MODEL, "max_tokens": 8,
             "messages": [{"role": "user", "content": "ping"}]},
            path="/bedrock/mantle/v1/messages",
        )
        assert resp.status_code == 200
    finally:
        d.shutdown()
    auth = captured()["headers"]["authorization"]
    assert auth.startswith("AWS4-HMAC-SHA256 "), auth


def test_expired_bearer_without_chain_still_401s(tmp_path, monkeypatch):
    """No resolvable chain → the expired bearer keeps its hard 401
    with the rotation guidance."""
    import time as _t
    store = CredentialStore()
    store.set_aws(
        bearer_token=_make_jwt_with_exp(int(_t.time()) - 60),
        region=_REGION,
    )
    monkeypatch.setattr(
        store, "_resolve_aws_credentials", lambda profile=None: None,
    )
    d = LLMDispatcher(
        run_id="bedrock-expired-bearer-hard",
        audit_path=tmp_path / "audit.jsonl",
        creds=store,
    )
    try:
        resp = _post_bedrock(
            d,
            {"model": _MODEL, "max_tokens": 8,
             "messages": [{"role": "user", "content": "ping"}]},
            path="/bedrock/mantle/v1/messages",
        )
        assert resp.status_code == 401
        assert "expired" in resp.text
    finally:
        d.shutdown()


def test_mantle_accepts_query_string_and_forwards_feature_headers():
    """Claude Code's Mantle client POSTs ``/v1/messages?beta=true``
    with per-request ``anthropic-beta`` negotiation. The query must
    neither defeat the endpoint allowlist nor be dropped from the
    upstream URL, and the feature headers must ride the prepared
    request (pre-signing, so SigV4 covers them too)."""
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK", region=_REGION,
        endpoint="https://example.invalid",
    )
    rule = build_rules(store)["bedrock"]
    prepared = rule.prepare_request(
        "POST", "/mantle/v1/messages?beta=true",
        {"anthropic-beta": "context-1m-2025-08-07",
         "anthropic-version": "2023-06-01"},
        json.dumps({"model": _MODEL, "messages": []}).encode(),
    )
    assert prepared.url == (
        "https://example.invalid/anthropic/v1/messages?beta=true"
    )
    assert prepared.headers["anthropic-beta"] == "context-1m-2025-08-07"
    assert prepared.headers["anthropic-version"] == "2023-06-01"
    assert prepared.headers["Authorization"] == "Bearer ABSK"


def test_mantle_query_string_does_not_bypass_path_allowlist():
    """``/v1/other?x=/v1/messages`` must still be rejected — the
    allowlist compares the query-stripped path."""
    store = CredentialStore()
    store.set_aws(
        bearer_token="ABSK", region=_REGION,
        endpoint="https://example.invalid",
    )
    rule = build_rules(store)["bedrock"]
    with pytest.raises(BedrockTransformError) as ei:
        rule.prepare_request(
            "POST", "/mantle/v1/other?x=/v1/messages", {}, b"{}",
        )
    assert ei.value.status == 400
