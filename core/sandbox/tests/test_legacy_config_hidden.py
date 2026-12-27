"""The old LiteLLM config is hidden from every launch while it exists."""

from __future__ import annotations

import logging
import os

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
    }


NAMES = ("bare", "network-only", "cwd in home", "cwd in the directory", "folders",
         "home as target", "home as target, reads restricted", "home readable",
         "host view", "host view, reads restricted", "no pid namespace")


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


@requires_mount
def test_a_view_of_the_file_alone_is_hidden(tmp_path, old):
    work, out = tmp_path / "work", tmp_path / "out"
    work.mkdir()
    out.mkdir()
    result = run(["/bin/sh", "-c", "echo ran; cat /etc/hosts"], target=str(work),
                 output=str(out), etc_overlay={"/etc/hosts": str(old)},
                 capture_output=True, text=True)
    assert "ran" in result.stdout and SECRET not in result.stdout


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


@requires_mount
def test_the_target_cannot_mount_or_unmount(old):
    result = run(["/bin/grep", "CapBnd", "/proc/self/status"], profile="network-only",
                 capture_output=True, text=True)
    bounding = int(result.stdout.split()[1], 16)
    assert not bounding & (1 << 21 | 1 << 19)


@requires_mount
def test_nothing_changes_without_the_file(old):
    old.unlink()
    result = run(["/bin/grep", "CapBnd", "/proc/self/status"], profile="network-only",
                 capture_output=True, text=True)
    assert int(result.stdout.split()[1], 16) & 1 << 21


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


@requires_mount
def test_a_run_started_inside_the_directory_does_not_read_the_file(old, monkeypatch):
    monkeypatch.chdir(old.parent)
    result = run(["/bin/sh", "-c", "echo ran; cat config.yaml"], profile="network-only",
                 capture_output=True, text=True)
    assert "ran" in result.stdout and SECRET not in result.stdout


def test_a_replaced_directory_is_not_accepted(old):
    with pytest.raises(mount_ns.HiddenConfigError, match="replaced"):
        mount_ns.cover_config(str(old.parent), (0, 0))


def test_an_uncertain_location_stops_the_launch(old):
    old.unlink()
    old.symlink_to(old)
    with pytest.raises(SandboxSetupError, match="cannot be checked"):
        run(["/bin/true"], profile="network-only")


def test_a_host_without_private_mounts_reports_the_exposure(old, monkeypatch, caplog):
    monkeypatch.setattr(probes, "check_mount_available", lambda: False)
    with caplog.at_level(logging.WARNING):
        result = run(["/bin/cat", str(old)], profile="network-only",
                     capture_output=True, text=True)
    assert result.stdout == SECRET
    assert result.sandbox_info["legacy_config_exposed"] is True
    assert "can read the old LiteLLM config" in caplog.text
    assert SECRET not in caplog.text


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
