"""Checks that connect without the client go only where the client may go."""

import itertools
import socket

import pytest

pytest.importorskip("bs4")
pytest.importorskip("requests")

import packages.web.client as client_mod  # noqa: E402
from packages.web.checks.cache import RequestSmugglingCheck  # noqa: E402
from packages.web.checks.information import VerboseHttpMethodsCheck  # noqa: E402
from packages.web.checks.tls import HttpsRedirectCheck  # noqa: E402

_PUBLIC, _INSIDE = "93.184.216.34", "127.0.0.1"
_CHECKS = [HttpsRedirectCheck, RequestSmugglingCheck, VerboseHttpMethodsCheck]


@pytest.fixture
def connected(monkeypatch):
    """The addresses that were connected to. No connection is made."""
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    addresses = []

    def connect(_socket, address):
        addresses.append(address[0])
        raise ConnectionRefusedError
    monkeypatch.setattr(socket.socket, "connect", connect)
    return addresses


def _answers(monkeypatch, *answers):
    """What the name server says, one lookup after the other and then again."""
    following = itertools.cycle(answers)

    def lookup(_host, port, *_args, **_options):
        if (address := next(following)) is None:
            raise socket.gaierror("no such name")
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, port))]
    # Below the wrapper of the client, where the name server is asked.
    monkeypatch.setattr(client_mod, "_original_getaddrinfo", lookup)
    monkeypatch.setattr(socket, "getaddrinfo", client_mod._pinning_getaddrinfo)


def _run(check, url="https://target.example"):
    client = client_mod.WebClient(url, rate_limit=0)
    try:
        assert check().run(client, url) == []
    except ValueError as refusal:  # Of the client itself. The scan names the check as failed.
        assert "non-global IP" in str(refusal)
    else:
        assert client.transport_errors, "the check must not pass as clean"


@pytest.mark.parametrize("check", _CHECKS)
@pytest.mark.parametrize("answers", [(_INSIDE,), (_PUBLIC, _INSIDE), (_INSIDE, _PUBLIC)])
def test_a_name_that_changes_leads_nowhere_inside(connected, monkeypatch, check, answers):
    _answers(monkeypatch, *answers)
    _run(check)
    assert _INSIDE not in connected


@pytest.mark.parametrize("check", _CHECKS)
def test_the_address_of_the_target_is_still_reached(connected, monkeypatch, check):
    _answers(monkeypatch, _PUBLIC)
    _run(check)
    assert set(connected) == {_PUBLIC}


@pytest.mark.parametrize("check", _CHECKS)
def test_an_internal_address_itself_is_not_connected_to(connected, check):
    _run(check, "https://10.1.2.3")
    assert connected == []


def test_a_name_that_only_the_proxy_knows_is_not_connected_to_directly(connected, monkeypatch, caplog):
    monkeypatch.setenv("HTTPS_PROXY", "http://192.0.2.1:3128")
    _answers(monkeypatch, None, _INSIDE)
    _run(RequestSmugglingCheck)
    assert connected == []
    assert "only the proxy can resolve target.example" in caplog.text
