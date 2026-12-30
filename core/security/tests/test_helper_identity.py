"""Which process a helper's pidfd may name; no sandbox history is touched."""

import os
import select
import subprocess
import sys
import types

import pytest

from core.security import _normal_launch_retirement as retirement
from core.security.tests.test_late_key_loaders import fresh  # noqa: F401 — fixture
from core.security.tests.test_proxied_launch_retirement import _run, one_key

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux launch protection")


@one_key
def test_the_namespace_init_is_no_helper(fresh):  # noqa: F811
    seen = _run(fresh, '''
        def look():
            pids, found = tree(), {}
            for name in ("init", "relay"):
                fd = os.pidfd_open(pids[name])
                found[name] = attempt(lambda: retirement._pidfd_current(
                    fd, retirement._fd_identity(fd), live_helper_of=pids["setup"]))
                os.close(fd)
            return found
        report(found=during(look, "connect(); up_until_told()")[1])
    ''')
    assert seen["found"]["relay"] is None, seen
    assert "helper outside the namespace required" in seen["found"]["init"], seen


def test_a_helper_that_ends_during_the_check_is_refused(monkeypatch):
    process = subprocess.Popen(["/bin/sleep", "60"])
    fd = os.pidfd_open(process.pid)
    try:
        identity, real = retirement._fd_identity(fd), retirement._parent_pid
        retirement._pidfd_current(fd, identity, live_helper_of=os.getpid())

        def ends(pid, terminal_type):  # The number may name another process now.
            parent = real(pid, terminal_type)
            process.kill()
            process.wait()
            return parent

        monkeypatch.setattr(retirement, "_parent_pid", ends)
        with pytest.raises(retirement.NativeRetirementRefused, match="already retired"):
            retirement._pidfd_current(fd, identity, live_helper_of=os.getpid())
    finally:
        os.close(fd)
        process.kill()
        process.wait()


@one_key
def test_a_parser_worker_that_read_the_target_ends_with_its_launch(fresh):  # noqa: F811
    seen = _run(fresh, '''
        def look():
            deadline = time.monotonic() + 30
            while not parser_jail._jail._served and time.monotonic() < deadline:
                time.sleep(0.02)
            return parser_jail._jail._served, parser_jail._jail._proc.pid
        code, (served, worker) = during(look, "peer = connect(); up_until_told()")
        report(code=code, served=served, left=alive(worker), loaded=attempt(load),
               later=launch("/bin/true", **PROXY).returncode)
    ''')
    assert seen["served"] is True, seen
    assert (seen["code"], seen["left"], seen["loaded"], seen["later"]) == (0, False, True, 0), seen


@one_key
@pytest.mark.parametrize("arrived", [True, False], ids=["bytes-read", "bytes-to-come"])
def test_bytes_that_arrive_after_a_launch_leave_no_worker_beside_a_new_key(fresh, arrived):  # noqa: F811
    seen = _run(fresh, f'''
        code = launch("/bin/true", **PROXY).returncode
        jail = parser_jail._jail
        jail.start()
        if {arrived}:
            jail.parse(b"CONNECT example.invalid:443 HTTP/1.1")  # Held back by the proxy until now.
        worker = jail._proc.pid
        real, left = mac._NormalKeyDenialRecord.pin, []
        def pin(self, *args):
            left.append(alive(worker))
            return real(self, *args)
        mac._NormalKeyDenialRecord.pin = pin
        loaded = attempt(load)
        report(code=code, left=left, loaded=loaded, later=launch("/bin/true", **PROXY).returncode)
    ''')
    assert (seen["code"], seen["left"], seen["loaded"], seen["later"]) == (0, [False], True, 0), seen


@one_key
def test_a_worker_that_cannot_be_ended_bars_a_new_key(fresh):  # noqa: F811
    seen = _run(fresh, '''
        code = launch("/bin/true", **PROXY).returncode
        jail = parser_jail._jail
        jail.parse(b"CONNECT example.invalid:443 HTTP/1.1")
        real, jail._reap_locked = jail._reap_locked, lambda _process: False
        outcome = attempt(load)
        jail._reap_locked = real
        jail.stop()
        report(code=code, outcome=outcome)
    ''')
    assert seen["code"] == 0 and seen["size"] is None, seen
    assert "Refused: " in str(seen["outcome"]) and "KeyBusyRefused" not in seen["outcome"], seen


@one_key
def test_a_launch_with_another_service_bridge_is_never_proven(fresh):  # noqa: F811
    seen = _run(fresh, '''
        folder = tempfile.TemporaryDirectory(dir="/tmp")  # A socket path is short.
        path = folder.name + "/s"
        service = socket.socket(socket.AF_UNIX)
        service.bind(path)
        service.listen()
        code = launch("/bin/true", **PROXY, loopback_unix_bridges={18080: path}).returncode
        report(code=code, outcome=attempt(load), failed=mac._NORMAL_DENIAL_FAILURE)
    ''')
    assert seen["code"] == 0 and seen["failed"] is True, seen
    assert "Refused: " in str(seen["outcome"]) and seen["size"] is None, seen


@one_key
def test_a_worker_that_could_read_the_key_folder_bars_new_keys(fresh):  # noqa: F811
    seen = _run(fresh, '''
        from core.sandbox import _parser_jail_child as child
        granted = child._readable_code_paths()
        before = parser_jail._keys_within_reach()
        child._readable_code_paths = lambda: [*granted, KEY.parent.parent]
        code = launch("/bin/true", **PROXY).returncode
        report(code=code, before=before, outcome=attempt(load))
    ''')
    assert (seen["code"], seen["before"]) == (0, False), seen
    assert "Refused: " in str(seen["outcome"]) and seen["size"] is None, seen


@pytest.mark.parametrize("error", [OSError, RuntimeError])
def test_a_key_folder_that_cannot_be_named_counts_as_within_reach(monkeypatch, error):
    from core.sandbox import parser_jail

    def unknown():
        raise error("not found")

    monkeypatch.delenv("XDG_DATA_HOME", raising=False)
    monkeypatch.setattr(parser_jail.Path, "home", unknown)
    assert parser_jail._keys_within_reach() is True


class _Poll:
    """A kernel answer that reports an end together with a fault."""

    def __init__(self, fault):
        self.fault = fault

    def register(self, fd, _events):
        self.fd = fd

    def unregister(self, _fd):
        pass

    def poll(self, _timeout):
        return [(self.fd, select.POLLIN | self.fault)]


@pytest.mark.parametrize("fault", [0, select.POLLERR, select.POLLNVAL], ids=["none", "error", "invalid"])
def test_an_end_reported_with_a_fault_proves_nothing(monkeypatch, fault):
    process = subprocess.Popen(["/bin/true"])
    fd = os.pidfd_open(process.pid)
    try:
        process.wait()
        identity = retirement._fd_identity(fd)
        monkeypatch.setattr(retirement, "select", types.SimpleNamespace(
            poll=lambda: _Poll(fault), POLLIN=select.POLLIN,
            POLLERR=select.POLLERR, POLLNVAL=select.POLLNVAL))
        launch = types.SimpleNamespace(require_current=lambda: None, fd=fd, fd_identity=identity,
                                       helpers={}, expected_helpers=set())
        assert retirement._Native.end_and_wait(launch, 5) is (fault == 0)
        if fault:
            with pytest.raises(retirement.NativeRetirementRefused, match="terminal observation"):
                retirement._pidfd_current(fd, identity, terminal=True)
        else:
            retirement._pidfd_current(fd, identity, terminal=True)
    finally:
        os.close(fd)
