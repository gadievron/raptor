"""A child launched beside live keys gets its own egress proxy and no other."""

import json
import os
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from core.sandbox._proxy_env import bridged_proxy_environment, child_proxy_environment
from core.sandbox.errors import SandboxSetupError

_ROOT = Path(__file__).resolve().parents[3]
_SECRET = "planted-proxy-password-5d1e"

# Child: report proxy-like settings, then try each way out.
_PROBE = r'''
import json, os, socket, sys
from urllib.parse import urlsplit
def connect(proxy, host):
    try:
        with socket.create_connection((proxy.hostname, proxy.port), 10) as s:
            s.settimeout(10)
            s.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
            return int(s.recv(200).split()[1])
    except OSError as error:
        return type(error).__name__
def direct(port):
    try:
        socket.create_connection(("127.0.0.1", port), 3).close()
        return "connected"
    except OSError:
        return "refused"
env = {k: v for k, v in os.environ.items() if "proxy" in k.lower() or "JAVA" in k}
url = os.environ.get("HTTPS_PROXY")
proxy = urlsplit(url) if url else None
print(json.dumps({
    "env": env, "all": dict(os.environ),
    "allowed": proxy and connect(proxy, "allowed.example"),
    "other": proxy and connect(proxy, "other.example"),
    "address": proxy and connect(proxy, "169.254.169.254"),
    "direct": direct(int(sys.argv[1])),
}))
'''

# Parent: a local upstream stands in for the network and records what it is asked.
_WORKER = r'''
import json, os, socket, sys, threading
probe, work, fault = sys.argv[1:4]
upstream = socket.create_server(("127.0.0.1", 0))
port = upstream.getsockname()[1]
asked = []
def serve():
    while True:
        conn, _ = upstream.accept()
        with conn:
            conn.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data:
                part = conn.recv(4096)
                if not part:
                    break
                data += part
            if data:
                asked.append(data.split(b"\r\n")[0].decode())
                conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
threading.Thread(target=serve, daemon=True).start()
# The operator's own proxy: used by the parent, never shown to the child.
ambient = f"http://127.0.0.1:{port}"
for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
    os.environ[name] = ambient
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "ambient-bypass.example"
from core.sandbox import run
from core.sandbox import proxy
from core.sandbox.python_paths import python_tool_paths
if fault == "lane-gone":
    bind = proxy.EgressProxy.bind_unix
    def lost(self, path, **options):
        bind(self, path, **options)
        os.unlink(path)
    proxy.EgressProxy.bind_unix = lost
hostile = f"http://caller:{sys.argv[4]}@127.0.0.1:{port}"
env = {"PATH": os.environ["PATH"], "HTTPS_PROXY": hostile, "https_proxy": hostile,
       "HTTP_PROXY": hostile, "http_proxy": hostile, "ALL_PROXY": hostile,
       "all_proxy": hostile, "NO_PROXY": "*", "no_proxy": "*",
       "JAVA_TOOL_OPTIONS": f"-Dhttp.proxyPassword={sys.argv[4]}"}
options = {} if fault == "no-proxy-asked" else {
    "use_egress_proxy": True, "proxy_hosts": ["allowed.example"]}
if not options:
    options = {"block_network": True}
if fault == "audit":
    options["audit"] = True
    # An unlisted host with a public address: only the allowlist can refuse it.
    lookup = socket.getaddrinfo
    socket.getaddrinfo = lambda host, *a, **k: lookup(
        "93.184.215.14" if host == "other.example" else host, *a, **k)
if fault == "bridge":
    path = os.path.join(sys.argv[5], "b.sock")
    service = socket.socket(socket.AF_UNIX)
    service.bind(path)
    service.listen()
    options["loopback_unix_bridges"] = {46001: path}
changed = {"shared-network": {"block_network": False}, "joined-network": {"inherit_netns": True},
           "backend-env": {"env": env}}.get(fault)
if changed:
    from core.sandbox import _spawn
    original = _spawn.run_sandboxed
    _spawn.run_sandboxed = lambda *a, **k: original(*a, **{**k, **changed})
done = run([sys.executable, "-c", probe, str(port)], target=work, output=work, cwd=work,
           env=env, restrict_reads=True, fake_home=True, capture_output=True, text=True,
           timeout=60, tool_paths=python_tool_paths(sys.executable), **options)
sys.stderr.write(done.stderr)
print(json.dumps({"child": json.loads(done.stdout), "asked": asked}))
'''


def _launch(tmp_path, fault="none", *, config=True, sockets=""):
    from core.sandbox import check_mount_available, check_net_available
    if sys.platform != "linux" or not (check_mount_available() and check_net_available()):
        pytest.skip("needs the Linux mount and network namespace sandbox")
    private, work = tmp_path / "private", tmp_path / "work"
    private.mkdir(mode=0o700)
    work.mkdir()
    models = private / "models.json"
    if config:
        models.write_text('{"models": []}')
        models.chmod(0o600)
    # A fresh process: guarded launches seal process-wide key state.
    return subprocess.run(
        [sys.executable, "-c", _WORKER, _PROBE, str(work), fault, _SECRET,
         str(sockets)],
        env={**os.environ, "RAPTOR_CONFIG": str(models), "PYTHONPATH": str(_ROOT)},
        cwd=_ROOT, capture_output=True, text=True, timeout=100, check=False)


def _report(done):
    assert done.returncode == 0, done.stderr[-2000:]
    return json.loads(done.stdout.strip().splitlines()[-1])


def test_child_reaches_only_allowed_hosts_through_its_own_proxy(tmp_path):
    seen = _report(_launch(tmp_path))
    child = seen["child"]
    assert child["allowed"] == 200
    assert child["other"] == 403 and child["address"] == 403
    assert child["direct"] == "refused"
    assert seen["asked"] == ["CONNECT allowed.example:443 HTTP/1.1"]


def test_audit_mode_still_denies_unlisted_hosts(tmp_path):
    seen = _report(_launch(tmp_path, "audit"))
    assert seen["child"]["allowed"] == 200
    assert seen["child"]["other"] == 403 and seen["child"]["address"] == 403
    assert seen["asked"] == ["CONNECT allowed.example:443 HTTP/1.1"]


@pytest.mark.parametrize("route", ["none", "backend-env"])
def test_caller_and_ambient_proxy_settings_stay_out(tmp_path, route):
    child = _report(_launch(tmp_path, route))["child"]
    port = int(child["env"]["HTTPS_PROXY"].rpartition(":")[2])
    assert child["env"] == child_proxy_environment(port)
    assert child["env"]["NO_PROXY"] == child["env"]["no_proxy"] == ""
    assert f"-Dhttps.proxyPort={port}" in child["env"]["JAVA_TOOL_OPTIONS"]
    everything = json.dumps(child["all"])
    assert _SECRET not in everything and "ambient-bypass" not in everything


def test_launch_without_a_proxy_gets_no_proxy_settings(tmp_path):
    seen = _report(_launch(tmp_path, "no-proxy-asked"))
    assert seen["child"]["env"] == {}
    assert seen["child"]["direct"] == "refused"
    assert _SECRET not in json.dumps(seen["child"]["all"])


def test_lost_proxy_refuses_the_launch(tmp_path):
    done = _launch(tmp_path, "lane-gone")
    assert done.returncode != 0 and done.stdout == ""
    assert "this launch's egress proxy is unavailable" in done.stderr


def test_bridged_loopback_service_is_the_only_bypass(tmp_path, short_sock_dir):
    child = _report(_launch(tmp_path, "bridge", sockets=short_sock_dir))["child"]
    assert child["env"]["NO_PROXY"] == child["env"]["no_proxy"] == "127.0.0.1,localhost"
    assert child["allowed"] == 200 and child["other"] == 403


@pytest.mark.parametrize("network", ["shared-network", "joined-network"])
def test_proxy_settings_need_the_childs_own_network(tmp_path, network):
    done = _launch(tmp_path, network)
    assert done.returncode != 0 and done.stdout == ""
    assert "require the egress proxy's private network bridge" in done.stderr


def test_config_does_not_change_the_generated_settings(tmp_path):
    for name in ("with", "without"):
        (tmp_path / name).mkdir()
    beside = _report(_launch(tmp_path / "with"))["child"]
    alone = _report(_launch(tmp_path / "without", config=False))["child"]
    assert beside["allowed"] == alone["allowed"] == 200
    assert set(beside["env"]) <= set(alone["env"])


@pytest.fixture
def owner(monkeypatch):
    """A real proxy standing in as this process's own."""
    from core.sandbox import proxy
    owned = proxy.EgressProxy(["allowed.example"])
    monkeypatch.setattr(proxy, "_instance", owned)
    try:
        yield owned
    finally:
        owned.stop(drain_timeout=0)


@pytest.fixture
def lane(owner, short_sock_dir):
    path = str(short_sock_dir / "lane.sock")
    owner.bind_unix(path)
    return path


def test_bridge_needs_a_private_network_and_the_own_lane(owner, lane, short_sock_dir):
    plain = short_sock_dir / "plain"
    plain.write_text("")
    link = short_sock_dir / "link"
    link.symlink_to(lane)
    assert bridged_proxy_environment(None, None, private_network=False) == {}
    assert bridged_proxy_environment(
        lane, 4000, private_network=True) == child_proxy_environment(4000)
    with socket.socket(socket.AF_UNIX) as foreign:
        foreign.bind(str(short_sock_dir / "foreign"))
        for path, port, private in [
            (lane, 4000, False), (lane, None, True), (None, 4000, True),
            (lane, 70000, True), (lane, "4000", True), (str(plain), 4000, True),
            (str(link), 4000, True), (str(short_sock_dir / "absent"), 4000, True),
            (str(short_sock_dir / "foreign"), 4000, True),
        ]:
            with pytest.raises(SandboxSetupError):
                bridged_proxy_environment(path, port, private_network=private)
    owner.stop(drain_timeout=0)
    with pytest.raises(SandboxSetupError):
        bridged_proxy_environment(lane, 4000, private_network=True)


@pytest.mark.parametrize("kind", ["file", "link"])
def test_replaced_lane_socket_is_refused(lane, kind):
    moved = lane + ".moved"
    os.rename(lane, moved)
    if kind == "file":
        Path(lane).write_text("")
    else:
        os.symlink(moved, lane)
    with pytest.raises(SandboxSetupError):
        bridged_proxy_environment(lane, 4000, private_network=True)


def test_own_lane_stops_being_lenient(owner, lane):
    assert owner.set_lane_audit(lane, True)
    bridged_proxy_environment(lane, 4000, private_network=True)
    assert owner._unix_lanes[lane].audit_log_only is False
    assert not owner.set_lane_audit(lane, True)
    assert owner._unix_lanes[lane].audit_log_only is False


def test_stopping_proxy_is_refused_while_its_socket_remains(owner, lane, monkeypatch):
    monkeypatch.setattr(owner, "_stopping", True)
    with pytest.raises(SandboxSetupError):
        bridged_proxy_environment(lane, 4000, private_network=True)
    assert os.path.exists(lane)
