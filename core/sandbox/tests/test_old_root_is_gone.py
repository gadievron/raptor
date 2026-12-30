"""The host's files must be gone from a sandbox before its command starts."""

import ctypes
import errno
import sys

import pytest

from core.sandbox import context, mount_ns
from core.sandbox.errors import SandboxSetupError
from core.sandbox.tests.test_private_view_message import python  # noqa: F401 -- fixture

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="mount namespaces")


@pytest.fixture
def run(tmp_path, mount_view):
    def start(code, **options):
        return context.run(
            ["/bin/sh", "-c", code], target=str(tmp_path), output=str(tmp_path),
            block_network=True, restrict_reads=True, capture_output=True, text=True, timeout=60, **options)
    return start


@pytest.mark.fresh_process  # A sandbox start ends key loading for its process.
def test_the_old_root_is_gone_in_a_real_sandbox(run):
    done = run("ls -d /.oldroot || echo gone")
    assert done.sandbox_info["containment_tier"] == "mount-ns"
    assert done.stdout == "gone\n"


@pytest.mark.fresh_process  # The refused start leaves the process key state failed.
@pytest.mark.parametrize("answer, reason", [
    (-1, "could not be taken out of the sandbox"),
    (0, "are still visible in the sandbox"),  # says that it worked, but did nothing
])
def test_a_kept_old_root_stops_the_command_before_it_starts(
        run, monkeypatch, tmp_path, answer, reason):
    def umount2(_target, _flags):
        ctypes.set_errno(errno.EPERM)
        return answer
    monkeypatch.setattr(mount_ns._libc, "umount2", umount2)
    with pytest.raises(SandboxSetupError, match=reason):
        run(f"touch {tmp_path}/started")
    assert not (tmp_path / "started").exists()


def test_another_folder_of_that_name_is_no_old_root(monkeypatch, tmp_path):
    """An image that is used read-only can bring one along."""
    monkeypatch.setattr(mount_ns, "_umount", lambda *_a: None)
    monkeypatch.setattr(mount_ns.os, "rmdir", lambda _path: None)
    own, old = mount_ns._identity(str(tmp_path)), mount_ns._identity("/")
    monkeypatch.setattr(mount_ns, "_identity", lambda _path: own)
    mount_ns._remove_old_root(old)
    with pytest.raises(mount_ns.UnsafeViewError):
        mount_ns._remove_old_root(own)


def test_an_overlay_that_stays_writable_stops_the_command(python, mount_view, tmp_path):  # noqa: F811
    """Without a config, because no overlay is allowed beside one."""
    done = python("""
import errno, sys
from core.sandbox import mount_ns, run
from core.sandbox.errors import SandboxSetupError
work, real = sys.argv[1], mount_ns._mount
open(work + "/hosts", "w").write("own")
def refuse(target, _flags=0):
    raise OSError(errno.EPERM, "Operation not permitted", target)
def mount(origin, target, kind, flags, data=None):
    if origin == work + "/hosts" and flags & mount_ns.MS_REMOUNT:
        refuse(target)
    return real(origin, target, kind, flags, data)
mount_ns._mount, mount_ns._umount = mount, refuse
try:
    run(["/usr/bin/touch", work + "/started"], target=work, output=work,
        capture_output=True, etc_overlay={"/etc/hosts": work + "/hosts"})
except SandboxSetupError as error:
    print("REFUSED", error)
""", tmp_path / "work", config=False)
    assert "stays writable" in done.stdout, done.stdout + done.stderr[-2000:]
    assert not (tmp_path / "work" / "started").exists()
