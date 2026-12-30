"""The release of a query pack that fits the installed CodeQL CLI."""
import socket
import subprocess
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


PACK = "codeql/python-queries"
FAILED_ON_NEWEST = f"error (/home/user/.codeql/packages/{PACK}/1.9.2/.codeql/ext/filter.json:9,13-13)\nA fatal error occurred"


def _download(packages, **releases):
    for release, cli in releases.items():
        folder = packages / PACK / release.removeprefix("v").replace("_", ".")
        folder.mkdir(parents=True)
        (folder / "qlpack.yml").write_text(f"name: {PACK}\nbuildMetadata:\n  sha: abc\n  cliVersion: {cli}\n")


def _instead(packages, *, cli="2.23.8", stderr=FAILED_ON_NEWEST, ask_registry=False):
    return pack_release.instead_of_too_new(PACK, cli, stderr, packages=packages, ask_registry=ask_registry)


def test_a_downloaded_release_that_fits_replaces_one_that_is_too_new(tmp_path):
    _download(tmp_path, v1_6_0="2.22.1", v1_7_3="2.23.8", v1_9_2="2.27.6")
    _download(tmp_path, **{"1.7.3 x;y": "2.23.8"})
    found = _instead(tmp_path)
    assert found.release == "1.7.3"
    assert "2.23.8 failed with the newer codeql/python-queries 1.9.2. RAPTOR uses 1.7.3 instead" in found.notice


def test_the_registry_names_the_release_if_none_that_fits_is_downloaded(tmp_path, registry):
    registry()
    _download(tmp_path, v1_9_2="2.27.6")
    assert _instead(tmp_path, ask_registry=True).release == "1.7.3"


def test_without_another_release_the_user_still_learns_the_reason(tmp_path):
    _download(tmp_path, v1_9_2="2.27.6")
    found = _instead(tmp_path)
    assert found.release is None
    assert found.notice.endswith("1.9.2. Update CodeQL to use the newer queries")


@pytest.mark.parametrize("change", [{"cli": "2.27.6"}, {"cli": None}, {"stderr": "A fatal error occurred: out of memory"}])
def test_another_failure_changes_nothing(tmp_path, change):
    _download(tmp_path, v1_7_3="2.23.8", v1_9_2="2.27.6")
    assert _instead(tmp_path, **change) is None


def test_the_scan_is_repeated_with_the_release_that_fits(monkeypatch, tmp_path):
    from packages.codeql.query_runner import QueryRunner

    suites = []

    def run(command, **_options):
        suites.append(next(str(part) for part in command if str(part).startswith("codeql/")))
        return subprocess.CompletedProcess(command, 2, "", FAILED_ON_NEWEST if len(suites) == 1 else "out of memory")

    _download(tmp_path / ".codeql" / "packages", v1_7_3="2.23.8", v1_9_2="2.27.6")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("core.sandbox.run", run)
    monkeypatch.setattr(QueryRunner, "_codeql_version", lambda _self: "2.23.8")
    monkeypatch.setattr(QueryRunner, "_analysis_scope", lambda *_args, **_options: {})
    (tmp_path / "db").mkdir()
    runner = QueryRunner(codeql_cli="/opt/codeql/codeql")
    result = runner.run_suite(tmp_path / "db", "python", tmp_path / "out")
    path = "codeql-suites/python-security-and-quality.qls"
    assert suites == [f"{PACK}:{path}", f"{PACK}@1.7.3:{path}"]
    assert len(runner.notes) == 1
    assert any("1.9.2" in error for error in result.errors) and "out of memory" in result.errors


def test_a_replacement_that_must_be_downloaded_is_explained_once(monkeypatch, tmp_path):
    from packages.codeql.query_runner import QueryRunner

    answers = [(2, FAILED_ON_NEWEST), (2, f"Query pack {PACK}@1.7.3:codeql-suites/a.qls cannot be found."), (0, ""), (0, "")]
    commands = []

    def run(command, **_options):
        commands.append([str(part) for part in command])
        code, stderr = answers[len(commands) - 1]
        return subprocess.CompletedProcess(command, code, "", stderr)

    _download(tmp_path / ".codeql" / "packages", v1_9_2="2.27.6")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("core.sandbox.run", run)
    monkeypatch.setattr("packages.codeql.codeql_proxy_hosts.proxy_hosts_for_codeql", lambda _cli: ["ghcr.io"])
    monkeypatch.setattr(pack_release, "pack_for_cli", lambda pack, _version: f"{pack}@1.7.3")
    monkeypatch.setattr(QueryRunner, "_codeql_version", lambda _self: "2.23.8")
    for scope in ("_filesystem_scope", "_analysis_scope"):
        monkeypatch.setattr(QueryRunner, scope, lambda *_args, **_options: {})
    (tmp_path / "db").mkdir()
    runner = QueryRunner(codeql_cli="/opt/codeql/codeql")
    runner.run_suite(tmp_path / "db", "python", tmp_path / "out")
    assert len(commands) == 4 and commands[2][-1] == f"{PACK}@1.7.3"
    assert len(runner.notes) == 1 and "RAPTOR uses 1.7.3 instead" in runner.notes[0]
