"""The release of a query pack that fits the installed CodeQL CLI."""
import socket
import threading
import time
from types import SimpleNamespace

import pytest

from core.http import HttpError
from packages.codeql import pack_release

RELEASES = {"0.0.9": None, "1.7.2": "2.23.7", "1.7.3": "2.23.8", "1.7.5": "2.24.0",
            "1.8.7": "2.26.2", "1.8.10": "2.27.0", "1.9.2": "2.27.6"}


class Registry:
    def __init__(self, releases=RELEASES, error=None):
        self.releases, self.error, self.asked = releases, error, []

    def list_tags(self, ref):
        if self.error:
            raise self.error
        return ["latest", "1.9.3-dev", *sorted(self.releases)]

    def fetch_manifest(self, ref):
        self.asked.append(ref.tag)
        cli = self.releases[ref.tag]
        return SimpleNamespace(parsed={"annotations": {"com.github.codeql.cli.version": cli}} if cli else {})


@pytest.fixture
def registry(monkeypatch):
    def use(**options):
        client = Registry(**options)
        monkeypatch.setattr(pack_release, "_registry_client", lambda: client)
        return client
    return use


@pytest.mark.parametrize("cli, expected", [
    ("2.23.8", "codeql/python-queries@1.7.3"),
    ("2.23.9", "codeql/python-queries@1.7.3"),
    ("2.26.2", "codeql/python-queries@1.8.7"),
    ("2.27.5", "codeql/python-queries@1.8.10"),
    ("2.27.6", "codeql/python-queries"),
    ("2.28.0", "codeql/python-queries"),
    ("2.20.0", "codeql/python-queries"),
])
def test_the_newest_release_that_is_not_newer_than_the_cli(registry, cli, expected):
    registry()
    assert pack_release.pack_for_cli("codeql/python-queries", cli) == expected


def test_a_current_cli_needs_one_look_at_the_registry(registry):
    client = registry()
    pack_release.pack_for_cli("codeql/python-queries", "2.27.6")
    assert client.asked == ["1.9.2"]


@pytest.mark.parametrize("options", [{"error": OSError("no network")}, {"releases": {}}])
def test_without_an_answer_the_download_stays_as_it_was(registry, options):
    registry(**options)
    assert pack_release.pack_for_cli("codeql/python-queries", "2.23.8") == "codeql/python-queries"


@pytest.mark.parametrize("pack, cli", [("my-org/my-queries", "2.23.8"), ("codeql/python-queries", None)])
def test_the_registry_is_not_asked_without_need(monkeypatch, pack, cli):
    monkeypatch.setattr(pack_release, "_registry_client", lambda: pytest.fail("asked the registry"))
    assert pack_release.pack_for_cli(pack, cli) == pack


@pytest.mark.parametrize("answer", ["nothing", "one byte at a time"])
def test_a_registry_that_does_not_finish_is_left_in_time(monkeypatch, answer):
    from core.http.urllib_backend import UrllibClient

    done = threading.Event()

    def serve(connection):
        with connection:
            if answer != "nothing":
                connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            while not done.wait(0.05):
                if answer != "nothing":
                    try:
                        connection.sendall(b"x")
                    except OSError:
                        return

    def accept():
        while True:
            try:
                connection, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(connection,), daemon=True).start()

    monkeypatch.setattr(pack_release, "_LOOKUP_SECONDS", 0.5)
    with socket.create_server(("127.0.0.1", 0)) as server:
        threading.Thread(target=accept, daemon=True).start()
        http = pack_release._LimitedHttp(UrllibClient())
        began = time.monotonic()
        try:
            with pytest.raises((HttpError, OSError)):
                http.request("GET", f"http://127.0.0.1:{server.getsockname()[1]}/", max_bytes=1 << 20)
            assert time.monotonic() - began < 4
            time.sleep(max(0.0, began + 0.6 - time.monotonic()))
            with pytest.raises(TimeoutError, match="no answer within"):
                http.request("GET", "http://127.0.0.1/")
        finally:
            done.set()


def test_no_login_of_the_user_is_looked_up(monkeypatch):
    monkeypatch.setattr("core.http.default_client", lambda hosts: hosts)
    client = pack_release._registry_client()
    assert client.http._http == ["ghcr.io"]
    assert client._lookup("ghcr.io") is None
