"""The user sees why CodeQL failed, not Java's notices or the first words of a long output."""
import subprocess

import pytest

from packages.codeql import pack_release
from packages.codeql.error_text import error_text
from packages.codeql.query_runner import QueryRunner

JAVA = ("Picked up JAVA_TOOL_OPTIONS: -Dhttp.proxyHost=127.0.0.1 -Dhttp.proxyPort=45499 -Dhttps.proxyHost=127.0.0.1\n"
        "Picked up _JAVA_OPTIONS: -Djava.io.tmpdir=/tmp\n")
UNREADABLE = ("A fatal error occurred: Could not get manifest for codeql/python-queries@1.9.2. Response body: "
              + "x" * 2000 + '\n(eventual cause: UnrecognizedPropertyException "Unrecognized field")\n')
MISSING = JAVA + "A fatal error occurred: Query pack codeql/python-queries cannot be found. Check the spelling of the pack.\n"


def test_names_the_problem_and_its_cause():
    text = error_text(JAVA + UNREADABLE)
    assert text.startswith("A fatal error occurred: Could not get manifest for codeql/python-queries@1.9.2.")
    assert "UnrecognizedPropertyException" in text
    assert "Picked up" not in text and len(text) < 600


def test_keeps_the_end_of_a_long_output():
    text = error_text("".join(f"[{n}/900] compiling\n" for n in range(900)) + "A fatal error occurred: out of memory\n", limit=200)
    assert text.endswith("A fatal error occurred: out of memory")
    assert "[1/900]" not in text and len(text) <= 240


@pytest.mark.parametrize("stderr", [None, "", JAVA])
def test_nothing_to_say(stderr):
    assert error_text(stderr) == ""


def test_control_characters_do_not_reach_the_terminal():
    assert error_text("bad \x1b[31m name\n") == "bad \\x1b[31m name"


@pytest.fixture
def failed_scan(monkeypatch, tmp_path):
    """A scan whose query pack is missing and cannot be downloaded."""
    commands = []

    def run(command, **_options):
        commands.append([str(part) for part in command])
        download = "download" in commands[-1]
        return subprocess.CompletedProcess(command, 2, "", JAVA + UNREADABLE if download else MISSING)

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr("core.sandbox.run", run)
    monkeypatch.setattr("core.run.retry.time.sleep", lambda _seconds: None)
    monkeypatch.setattr("packages.codeql.codeql_proxy_hosts.proxy_hosts_for_codeql", lambda _cli: ["ghcr.io"])
    monkeypatch.setattr(pack_release, "pack_for_cli", lambda pack, _version: f"{pack}@1.7.3")
    monkeypatch.setattr(QueryRunner, "_codeql_version", lambda _self: "2.23.8")
    for scope in ("_filesystem_scope", "_analysis_scope"):
        monkeypatch.setattr(QueryRunner, scope, lambda *_args, **_options: {})
    database = tmp_path / "db"
    database.mkdir()
    result = QueryRunner(codeql_cli="/opt/my tools/codeql").run_suite(database, "python", tmp_path / "out")
    return result, commands


def test_a_failed_download_tells_what_to_do(failed_scan):
    result, commands = failed_scan
    text = "\n".join(result.errors)
    assert not result.success
    assert "could not download the query pack codeql/python-queries@1.7.3: A fatal error occurred" in text
    assert "'/opt/my tools/codeql' pack download codeql/python-queries@1.7.3" in text
    assert "Picked up" not in text and "Check the spelling" not in text
    assert sum("download" in command for command in commands) == 3
