"""The old LiteLLM config is hidden from every launch while it exists."""

from __future__ import annotations

import logging
import os
import subprocess
import sys

import pytest

from core.sandbox import _protected_paths as protected
from core.sandbox import mount_ns, probes, run, state
from core.sandbox.errors import SandboxSetupError
from core.sandbox.tests.capability import requires_mount

SECRET = "planted-dummy-value"


@pytest.fixture
def old(tmp_path, monkeypatch):
    home = tmp_path / "home"
    file = home / ".config/litellm/config.yaml"
    file.parent.mkdir(parents=True)
    file.write_text(SECRET)
    monkeypatch.setenv("HOME", str(home))
    state.reset_warn_once("_legacy_config_exposed_warned")
    yield file
    state.reset_warn_once("_legacy_config_exposed_warned")


def _launches(tmp_path, old):
    work, out = tmp_path / "work", tmp_path / "out"
    work.mkdir()
    out.mkdir()
    home = str(old.parents[2])
    return {
        "bare": {},
        "network-only": {"profile": "network-only"},
        "cwd in home": {"profile": "network-only", "cwd": home},
        "cwd in the directory": {"profile": "network-only", "cwd": str(old.parent)},
        "folders": {"target": str(work), "output": str(out)},
        "home as target": {"target": home, "output": str(out)},
        "home as target, reads restricted": {
            "target": home, "output": str(out), "restrict_reads": True},
        "home readable": {
            "target": str(work), "output": str(out), "readable_paths": [home]},
        "host view": {
            "target": home, "output": str(out), "skip_mount_ns": True},
        "host view, reads restricted": {
            "target": home, "output": str(out), "skip_mount_ns": True,
            "restrict_reads": True},
        "no pid namespace": {
            "target": home, "output": str(out), "skip_mount_ns": True,
            "skip_pid_ns": True},
        "rr": {"profile": "rr", "target": home, "output": str(out)},
        "debug": {"profile": "debug", "target": home, "output": str(out)},
    }


NAMES = ("bare", "network-only", "cwd in home", "cwd in the directory", "folders",
         "home as target", "home as target, reads restricted", "home readable",
         "host view", "host view, reads restricted", "no pid namespace",
         "rr", "debug")


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
@pytest.mark.parametrize("name", NAMES)
def test_no_launch_reads_the_file(tmp_path, old, name):
    options = _launches(tmp_path, old)[name]
    script = f'''echo ran; cat "{old}" config.yaml
umount "{old.parent}" "{old}"; cat "{old}"
unshare --user --map-root-user --mount sh -c 'umount "{old.parent}"; cat "{old}"'
for process in /proc/[0-9]*; do cat "$process/root{old}"; done'''
    result = run(["/bin/sh", "-c", script], capture_output=True, text=True, **options)
    assert "ran" in result.stdout
    assert SECRET not in result.stdout + result.stderr
    assert "legacy_config_exposed" not in result.sandbox_info
    assert old.read_text() == SECRET


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
def test_a_file_reached_through_a_link_is_hidden_at_its_real_place(tmp_path, old):
    real = tmp_path / "elsewhere/litellm.yaml"
    real.parent.mkdir()
    old.rename(real)
    old.symlink_to(real)
    result = run(["/bin/sh", "-c", f'echo ran; cat "{old}" "{real}"'],
                 profile="network-only", capture_output=True, text=True)
    assert "ran" in result.stdout and SECRET not in result.stdout
    out = tmp_path / "out"
    out.mkdir()
    result = run(["/bin/sh", "-c", f'echo ran; cat "{real}"'], target=str(real.parent),
                 output=str(out), capture_output=True, text=True)
    assert "ran" in result.stdout and SECRET not in result.stdout


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
def test_a_view_of_the_file_alone_is_hidden(tmp_path, old):
    work, out = tmp_path / "work", tmp_path / "out"
    work.mkdir()
    out.mkdir()
    result = run(["/bin/sh", "-c", "echo ran; cat /etc/hosts"], target=str(work),
                 output=str(out), etc_overlay={"/etc/hosts": str(old)},
                 capture_output=True, text=True)
    assert "ran" in result.stdout and SECRET not in result.stdout


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
def test_saving_the_file_during_a_run_does_not_uncover_it(tmp_path, old):
    ready, go = tmp_path / "ready", tmp_path / "go"
    script = f'touch "{ready}"; while [ ! -e "{go}" ]; do sleep 0.05; done; echo ran; cat "{old}"'
    import threading
    import time

    def save():
        deadline = time.monotonic() + 30
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.02)
        fresh = old.with_name("new")
        fresh.write_text(SECRET)
        fresh.rename(old)
        go.touch()

    thread = threading.Thread(target=save)
    thread.start()
    result = run(["/bin/sh", "-c", script], profile="network-only",
                 capture_output=True, text=True, timeout=60)
    thread.join()
    assert "ran" in result.stdout and SECRET not in result.stdout


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
def test_the_target_cannot_mount_but_can_trace(old):
    result = run(["/bin/grep", "CapBnd", "/proc/self/status"], profile="network-only",
                 capture_output=True, text=True)
    bounding = int(result.stdout.split()[1], 16)
    assert not bounding & 1 << 21 and bounding & 1 << 19


_TRACE = """
import ctypes, os, sys
libc = ctypes.CDLL(None)
libc.ptrace.argtypes = [ctypes.c_long] * 4
read, write = os.pipe()
if os.fork() == 0:
    sibling = os.fork()  # Not a descendant once its parent is gone.
    if sibling == 0:
        os.execv("/bin/sleep", ["sleep", "20"])
    os.write(write, str(sibling).encode())
    os._exit(0)
os.wait()
sibling = int(os.read(read, 20))
def opens(path):
    try:
        os.close(os.open(path, os.O_RDONLY))
        return True
    except OSError:
        return False
def reachable(pid):
    attached = libc.ptrace(0x4206, pid, 0, 0) == 0  # PTRACE_SEIZE
    return attached, opens(f"/proc/{pid}/mem"), opens(f"/proc/{pid}/root/")
helper = os.getppid()
capabilities = next(line for line in open(f"/proc/{helper}/status") if line.startswith("CapPrm"))
print(reachable(sibling), reachable(helper), bool(int(capabilities.split()[1], 16) & 1 << 21))
os.kill(sibling, 9)
"""


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
@pytest.mark.parametrize("options", [
    {}, {"skip_mount_ns": True, "skip_pid_ns": True}], ids=["pid namespace", "none"])
def test_a_debugger_reaches_siblings_but_not_the_helpers(tmp_path, old, options):
    out = tmp_path / "out"
    out.mkdir()
    result = run(["/usr/bin/python3", "-I", "-c", _TRACE], profile="debug",
                 target=str(tmp_path), output=str(out), capture_output=True, text=True, **options)
    # The helper still has CAP_SYS_ADMIN, so it must stay out of reach.
    assert result.stdout.strip() == "(True, True, True) (False, False, False) True", result.stderr


@requires_mount
def test_no_ambient_capability_survives():
    script = """
import ctypes, os
from core.sandbox._rr_caps import _Data, _Header
from core.sandbox.mount_ns import drop_mount_capabilities
libc = ctypes.CDLL(None, use_errno=True)
user = os.getuid()
os.unshare(os.CLONE_NEWUSER)
open("/proc/self/uid_map", "w").write(f"{user or 1000} {user} 1")
header, data = _Header(0x20080522, 0), (_Data * 2)()
assert libc.capget(ctypes.byref(header), data) == 0
data[0].inheritable = data[0].permitted
assert libc.capset(ctypes.byref(header), data) == 0
assert libc.prctl(47, 2, 21, 0, 0) == 0
drop_mount_capabilities(libc.prctl)
os.execv("/bin/grep", ["grep", "CapEff", "/proc/self/status"])
"""
    result = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert not int(result.stdout.split()[1], 16) & 1 << 21


@pytest.mark.parametrize("operation", [24, 47])
def test_a_refused_capability_step_stops_the_launch(operation):
    with pytest.raises(OSError, match="cannot be"):
        mount_ns.drop_mount_capabilities(lambda number, *_: -1 if number == operation else 0)


@pytest.mark.linux_native
@pytest.mark.parametrize("part", ["file", "directory"])
def test_a_mount_that_does_not_cover_is_noticed(old, monkeypatch, part):
    monkeypatch.setattr(mount_ns, "_mount", lambda *_: None)
    place = old if part == "file" else old.parent
    info = place.stat()
    with pytest.raises(mount_ns.HiddenConfigError, match="still visible"):
        mount_ns.cover_config(str(place), (info.st_dev, info.st_ino))


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
def test_nothing_changes_without_the_file(old):
    old.unlink()
    result = run(["/bin/grep", "CapBnd", "/proc/self/status"], profile="network-only",
                 capture_output=True, text=True)
    assert int(result.stdout.split()[1], 16) & 1 << 21


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
@pytest.mark.parametrize("which", ["file", "directory", "home"])
@pytest.mark.parametrize("how", ["stdin", "pass_fds"])
def test_open_files_that_lead_around_the_cover_are_refused(old, which, how):
    path = {"file": old, "directory": old.parent, "home": old.parents[2]}[which]
    descriptor = os.open(path, os.O_RDONLY)
    try:
        value = descriptor if how == "stdin" else (descriptor,)
        with pytest.raises(SandboxSetupError, match="old LiteLLM config"):
            run(["/bin/true"], profile="network-only", **{how: value})
    finally:
        os.close(descriptor)


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
@pytest.mark.parametrize("private_root", [False, True])
def test_a_failed_cover_stops_the_launch(tmp_path, old, monkeypatch, private_root):
    def fail(*_args):
        raise mount_ns.HiddenConfigError(1, "the old LiteLLM config cannot be hidden")
    from core.sandbox import _spawn
    # Only the first attempt fails: a second, weaker launch must not follow.
    monkeypatch.setattr(mount_ns if private_root else _spawn, "cover_config", fail)
    ran = tmp_path / "out/ran"
    ran.parent.mkdir()
    options = ({"target": str(old.parents[2]), "output": str(ran.parent)}
               if private_root else {"profile": "network-only"})
    with pytest.raises(SandboxSetupError, match="cannot be hidden"):
        run(["/bin/touch", str(ran)], **options)
    assert not ran.exists()


@pytest.mark.linux_native
@pytest.mark.credential_free_process
@requires_mount
def test_a_run_started_inside_the_directory_does_not_read_the_file(old, monkeypatch):
    monkeypatch.chdir(old.parent)
    result = run(["/bin/sh", "-c", "echo ran; cat config.yaml"], profile="network-only",
                 capture_output=True, text=True)
    assert "ran" in result.stdout and SECRET not in result.stdout


@pytest.mark.linux_native
def test_a_replaced_directory_is_not_accepted(old):
    with pytest.raises(mount_ns.HiddenConfigError, match="replaced"):
        mount_ns.cover_config(str(old.parent), (0, 0))


@pytest.mark.linux_native
@pytest.mark.credential_free_process
def test_an_uncertain_location_stops_the_launch(old):
    old.unlink()
    old.symlink_to(old)
    with pytest.raises(SandboxSetupError, match="cannot check whether"):
        # Without network namespaces the launch would be refused for that instead.
        run(["/bin/true"], profile="network-only", degraded_net_deny=False)


@pytest.mark.linux_native
@pytest.mark.credential_free_process
def test_a_host_without_private_mounts_reports_the_exposure(old, monkeypatch, caplog):
    monkeypatch.setattr(probes, "check_mount_available", lambda: False)
    with caplog.at_level(logging.WARNING):
        result = run(["/bin/cat", str(old)], profile="network-only",
                     degraded_net_deny=False,  # Only used without network namespaces.
                     capture_output=True, text=True)
    assert result.stdout == SECRET
    assert result.sandbox_info["legacy_config_exposed"] is True
    assert "can read the old LiteLLM config" in caplog.text
    assert SECRET not in caplog.text


@pytest.mark.linux_native
@pytest.mark.credential_free_process
def test_a_disabled_sandbox_reports_the_exposure(old, caplog):
    with caplog.at_level(logging.WARNING):
        result = run(["/bin/true"], profile="none")
    assert result.sandbox_info["legacy_config_exposed"] is True
    assert "no private mounts" in caplog.text


def test_a_read_allowlist_without_the_file_is_not_an_exposure(old, tmp_path):
    hidden = protected.legacy_config_to_hide()
    report = protected.report_exposed_legacy_config
    assert not report(hidden, "reason", [str(tmp_path / "work"), "/usr"])
    assert report(hidden, "reason", [str(old.parents[2])])
    assert report(hidden, "reason", None)


def test_seatbelt_denies_the_directory_without_read_restriction(old):
    from core.sandbox import seatbelt
    profile = seatbelt.build_profile(
        target=None, output=None, block_network=True, allowed_tcp_ports=None,
        restrict_reads=False)
    assert f'(deny file-read-data (subpath "{old.parent.resolve()}"))' in profile
    assert f'(deny file-write* (literal "{old.resolve()}"))' in profile
