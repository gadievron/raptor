"""Upstream proxy URL parsing (`_parse_proxy_url`).

The load-bearing case: https:// upstream URLs must be REJECTED at
parse time. Pre-fix the scheme was validated and then discarded — the
upstream leg is opened with plain asyncio.open_connection (no ssl=),
so an operator who pointed HTTPS_PROXY at a TLS proxy had their
CONNECT metadata sent in plaintext to it (silent downgrade of
operator intent). No TLS wrapping is attempted; refusal is fail-fast
and actionable. A login in the URL is parsed apart from the address, and no
message repeats it.
"""

from __future__ import annotations

import base64

import pytest

from core.sandbox.proxy import ProxyAddressError, _parse_proxy_login, _parse_proxy_url


class TestHttpsUpstreamRejected:

    def test_https_url_raises_actionable_valueerror(self):
        with pytest.raises(ValueError, match="plaintext"):
            _parse_proxy_url("https://corp-proxy.example:3128")

    def test_https_url_without_port_raises_too(self):
        # Pre-fix this silently became ("corp-proxy.example", 443)
        # over a plaintext leg.
        with pytest.raises(ValueError, match="https://"):
            _parse_proxy_url("https://corp-proxy.example")

    def test_error_message_names_the_remedy(self):
        with pytest.raises(ValueError, match="http://"):
            _parse_proxy_url("https://corp-proxy.example:3128")

    def test_construction_fails_fast_with_https_upstream(self):
        """The refusal must surface at EgressProxy construction, not
        mid-CONNECT."""
        from core.sandbox import proxy as proxy_mod
        with pytest.raises(ValueError, match="plaintext"):
            proxy_mod.EgressProxy(
                allowed_hosts={"x"},
                upstream_proxy="https://corp-proxy.example:3128",
            )


class TestHttpUpstreamStillAccepted:

    def test_http_url_parses(self):
        assert _parse_proxy_url("http://corp-proxy.example:3128") == \
            ("corp-proxy.example", 3128)

    def test_http_default_port_is_80(self):
        assert _parse_proxy_url("http://corp-proxy.example") == \
            ("corp-proxy.example", 80)

    def test_an_address_without_a_scheme_is_an_http_proxy(self):
        assert _parse_proxy_url("corp-proxy.example:3128") == ("corp-proxy.example", 3128)
        assert _parse_proxy_login("ann:pass@corp-proxy.example:3128") == _basic(b"ann:pass")

    def test_empty_and_none_return_none(self):
        assert _parse_proxy_url(None) is None
        assert _parse_proxy_url("") is None

    def test_other_schemes_still_rejected(self):
        with pytest.raises(ValueError, match="scheme"):
            _parse_proxy_url("socks5://corp-proxy.example:1080")


def _basic(text: bytes) -> bytes:
    return b"Basic " + base64.b64encode(text)


@pytest.mark.parametrize("login, expected", [
    ("ann:pass", _basic(b"ann:pass")),
    ("ann", _basic(b"ann:")),
    ("ann:", _basic(b"ann:")),
    (":pass", _basic(b":pass")),
    ("ann:p%40ss%2Fw%3Ard%25", _basic(b"ann:p@ss/w:rd%")),
    ("ann:a:b", _basic(b"ann:a:b")),
    ("ann:p%C3%A4ss", _basic("ann:p\u00e4ss".encode())),
    ("ann:\udcff", _basic(b"ann:\xff")),
    ("ann:x%0D%0AX-Other:%20y", _basic(b"ann:x\r\nX-Other: y")),
])
def test_login_is_kept_apart_from_the_address(login, expected):
    url = f"http://{login}@corp-proxy.example:3128"
    assert _parse_proxy_url(url) == ("corp-proxy.example", 3128)
    value = _parse_proxy_login(url)
    assert value == expected and b"\r" not in value and b"\n" not in value


@pytest.mark.parametrize("url", [None, "", "http://corp-proxy.example:3128"])
def test_no_login(url):
    assert _parse_proxy_login(url) is None


@pytest.mark.parametrize("url", [
    "https://ann:SECRET@corp-proxy.example:3128",
    "socks5h://ann:SECRET@corp-proxy.example:1080",
    "ann://SECRET@corp-proxy.example:3128",
    "http://ann:SECRET@:3128",
    "http://ann:SECRET@corp-proxy.example:port",
    "http://ann:SECRET@corp-proxy.example:99999",
    "http://ann:SECRET@[corp-proxy.example",
    "http://ann:SECRET/more@corp-proxy.example:3128",
    "http://ann:12/SECRET@corp-proxy.example:3128",
    "http://ann:12?SECRET@corp-proxy.example:3128",
    "http://ann:SECRET#more@corp-proxy.example:3128",
    "http://an%3An:SECRET@corp-proxy.example:3128",
])
def test_no_refusal_shows_the_login(url):
    with pytest.raises(ValueError, match="egress proxy") as refused:
        _parse_proxy_login(url)
    error = refused.value
    assert error.__cause__ is None and error.__context__ is None
    assert "SECRET" not in str(error) and "ann" not in str(error)


def test_a_character_that_ends_the_address_is_named():
    with pytest.raises(ValueError, match="percent-encoded"):
        _parse_proxy_url("http://ann:12/34@corp-proxy.example:3128")


def test_a_bad_port_is_named():
    with pytest.raises(ValueError, match="the port must be a number"):
        _parse_proxy_url("http://ann:word@corp-proxy.example:99999")


@pytest.mark.parametrize("address", [
    "http:/proxy.corp:3128", "http//proxy.corp:3128", "http;//proxy.corp:3128", "http:",
    "http://http://proxy.corp:3128",
    "socks5:/proxy.corp:1080", "proxy.corp:"])
def test_a_mistake_before_the_host_is_no_host(address):
    with pytest.raises(ProxyAddressError, match="does not begin correctly") as refused:
        _parse_proxy_url(address)
    assert "corp" not in str(refused.value)


@pytest.mark.parametrize("login", ["", ":"])
def test_an_empty_login_is_none(login):
    assert _parse_proxy_login(f"http://{login}@corp-proxy.example:3128") is None
