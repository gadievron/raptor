"""Joern's one-shot launches read their inputs and nothing else.

The launches are real sandbox launches beside the session's models config; only
the Joern program itself is a small shell script.
"""

import os
from pathlib import Path

import pytest

from core.sandbox.tests.capability import requires_landlock, requires_mount
from core.security.config_location import ConfigLocationError
from packages.joern import client, prereqs, server
from packages.joern.client import GraphClient
from packages.joern.models import JoernCPG
from packages.joern.runner import build_cpg, run_query
from packages.joern.tunables import JoernTunables

# The refusal these tests guard against marks the process.
pytestmark = pytest.mark.fresh_process

_PROBE = """#!/bin/sh
for f in "{secret}" "{config}" "{source}"; do
    if cat "$f" >/dev/null 2>&1; then echo "read $f"; else echo "denied $f"; fi
done > "$TMPDIR/probe.txt"
cat "$TMPDIR/probe.txt"
(echo x > "{source}.new") 2>/dev/null && echo "wrote source"
exit 0
"""


@pytest.fixture
def joern(tmp_path, monkeypatch):
    config = Path(os.environ["RAPTOR_CONFIG"])
    assert config.is_file(), "the session runs beside a models config"
    source = tmp_path / "src" / "a.c"
    source.parent.mkdir()
    source.write_text("int main(void) { return 0; }\n")
    secret = tmp_path / "home" / "credentials"
    secret.parent.mkdir()
    secret.write_text("dummy")
    launcher = tmp_path / "install" / "joern"
    launcher.parent.mkdir()
    launcher.write_text(_PROBE.format(secret=secret, config=config, source=source))
    launcher.chmod(0o755)
    monkeypatch.setattr(prereqs, "_joern_path", lambda: str(launcher))
    monkeypatch.setattr("packages.joern.runner._joern_path", lambda: str(launcher))
    monkeypatch.setattr("packages.joern.runner._joern_parse_path", lambda: str(launcher))
    monkeypatch.setattr(prereqs, "_joern_parse_path", lambda: str(launcher))
    monkeypatch.setattr(prereqs, "_java_path", lambda: None)
    return source, secret, config


@requires_landlock
@requires_mount
def test_graph_build_reads_only_the_target(joern, tmp_path):
    source, secret, config = joern
    output = tmp_path / "graph"
    output.mkdir()
    build_cpg(source.parent, output_dir=output, languages=("c",), timeout=60)
    assert (output / "probe.txt").read_text().splitlines() == [
        f"denied {secret}", f"denied {config}", f"read {source}"]
    assert sorted(path.name for path in source.parent.iterdir()) == ["a.c"]


@requires_landlock
@requires_mount
def test_query_reads_only_the_graph_copy(joern, tmp_path):
    source, secret, config = joern
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")
    result = run_query(JoernCPG(path=graph, target=source.parent, languages=["c"]),
                       "cpg.method.l", timeout=60, heap_mb=256)
    assert result.errors == []
    assert result.raw_output.splitlines() == [
        f"denied {secret}", f"denied {config}", f"denied {source}"]


@requires_landlock
@pytest.mark.parametrize("probe", ["help", "version"])
def test_probes_read_only_the_installation(joern, tmp_path, monkeypatch, probe):
    source, secret, config = joern
    launcher = Path(prereqs._joern_path())
    expected = [f"denied {secret}", f"denied {config}", f"denied {source}"]
    seen = []
    real = server.run_guarded_probe

    def recording(command, environment):
        seen.append(real(command, environment))
        return seen[-1]

    monkeypatch.setattr(server, "run_guarded_probe", recording)
    monkeypatch.setattr(server, "_AUTH_SUPPORT_CACHE", {})
    monkeypatch.setattr(prereqs, "is_available", lambda: True)
    script = launcher.read_text()
    launcher.write_text(script.replace("exit 0", "echo --server-auth-username\necho 4.1.2\nexit 0"))
    if probe == "help":
        assert server._server_auth_supported(str(launcher)) is True
    else:
        assert prereqs.version() == "4.1.2"
    assert [line for line in seen[0].stdout.splitlines() if " " in line] == expected


def test_static_version_needs_no_probe(tmp_path, monkeypatch):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "io.joern.joern-cli-4.0.601.jar").touch()
    monkeypatch.setattr(prereqs, "is_available", lambda: True)
    monkeypatch.setattr(prereqs, "_joern_path", lambda: str(tmp_path / "joern"))
    monkeypatch.setattr(server, "run_guarded_probe",
                        lambda *a: pytest.fail("the version was in the jar name"))
    assert prereqs.version() == "4.0.601"


@pytest.fixture
def joern_in_home(joern, tmp_path, monkeypatch):
    """Joern's launcher is a plain file in the home folder that holds the secret."""
    source, secret, config = joern
    home = secret.parent
    launcher = home / "joern"
    launcher.write_text(Path(prereqs._joern_path()).read_text())
    launcher.chmod(0o755)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setattr(prereqs, "_joern_path", lambda: str(launcher))
    monkeypatch.setattr("packages.joern.runner._joern_path", lambda: str(launcher))
    return source, secret, launcher


@requires_landlock
@requires_mount
def test_one_shot_query_never_gets_the_home_folder(joern_in_home, tmp_path):
    source, secret, _launcher = joern_in_home
    graph = tmp_path / "cpg.bin"
    graph.write_bytes(b"graph")
    result = run_query(JoernCPG(path=graph, target=source.parent, languages=["c"]),
                       "cpg.method.l", timeout=60, heap_mb=256)
    assert f"read {secret}" not in result.raw_output
    assert result.errors, "a launcher that cannot be granted is not a clean run"


@requires_landlock
def test_server_guard_never_gets_the_home_folder(joern_in_home):
    _source, secret, _launcher = joern_in_home
    grants = server._guard_read_args()
    assert not any(secret.is_relative_to(path) for path in grants if path.startswith("/"))
    # The same guard and the same grants, with a program that can start.
    probe = server.run_guarded_probe(["/bin/cat", str(secret)], {"PATH": "/usr/bin:/bin"})
    assert probe.returncode != 0
    assert "dummy" not in probe.stdout
    assert "Permission denied" in probe.stderr


@pytest.mark.parametrize("place", ["config", "key", "account key"])
def test_server_refuses_a_grant_that_leads_to_a_credential(
        joern, tmp_path, monkeypatch, place):
    import pwd
    _source, _secret, config = joern
    data = tmp_path / "data"
    account = tmp_path / "account"
    for folder in (data, account / ".local" / "share"):
        (folder / "raptor").mkdir(parents=True)
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    entry = pwd.getpwuid(os.geteuid())
    fields = list(entry)
    fields[5] = str(account)
    monkeypatch.setattr(pwd, "getpwuid", lambda uid: pwd.struct_passwd(fields))
    granted = {"config": config.parent, "key": data,
               "account key": account / ".local"}[place]
    assert server._guard_read_args((str(tmp_path / "src"),))[-1] == str(tmp_path / "src")
    with pytest.raises(ConfigLocationError, match="would give access"):
        server._guard_read_args((str(granted),))
    link = tmp_path / "link"
    link.symlink_to(granted)
    with pytest.raises(ConfigLocationError, match="would give access"):
        server._guard_read_args((str(link),))


def test_client_checks_the_grants_before_it_asks_for_a_server(
        joern, monkeypatch, caplog):
    # Only this process knows RAPTOR_CONFIG: the shared controller does not.
    _source, _secret, config = joern
    monkeypatch.setattr(prereqs, "joern_tool_paths", lambda: [str(config.parent)])
    monkeypatch.setattr(client, "discover",
                        lambda *a: pytest.fail("a controller was started"))
    graph = GraphClient(tunables=JoernTunables(heap_mb=256))
    with pytest.raises(ConfigLocationError, match="models config"):
        graph.bind_graph(JoernCPG(path=config, target=config.parent))
    assert "Joern server not used" in caplog.text


def test_version_is_unknown_when_its_probe_is_refused(joern, monkeypatch, caplog):
    _source, _secret, config = joern
    monkeypatch.setattr(prereqs, "is_available", lambda: True)
    monkeypatch.setattr(prereqs, "joern_tool_paths", lambda: [str(config.parent)])
    assert prereqs.version() is None
    assert "joern version not read" in caplog.text
