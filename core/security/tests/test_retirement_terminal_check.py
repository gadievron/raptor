"""The central retirement fact: the kernel says the namespace's first process is dead.

A launch may be recorded as fully retired only then, because the kernel ends
every other process of the namespace before reporting that one dead. These
tests give the real check a real namespace, alive and then dead.
"""

import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import time

import pytest

from core.security import _normal_launch_retirement as retirement, mac_key

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux PID namespaces"),
    pytest.mark.fresh_process,  # Records a launch history.
]


@pytest.fixture
def namespace():
    """A live first process of its own PID namespace: (pidfd, end it)."""
    if shutil.which("unshare") is None:
        pytest.skip("unshare is not installed")
    holder = subprocess.Popen(
        ["unshare", "--user", "--map-root-user", "--pid", "--fork", "--kill-child",
         "sleep", "120"], stdin=subprocess.DEVNULL, stderr=subprocess.PIPE)
    children = Path(f"/proc/{holder.pid}/task/{holder.pid}/children")
    pidfd = None
    try:
        deadline = time.monotonic() + 20
        while pidfd is None:
            if holder.poll() is not None:
                pytest.skip(f"no user namespace here: {holder.stderr.read()!r}")
            assert time.monotonic() < deadline
            for name in children.read_text().split():
                if Path(f"/proc/{name}/comm").read_text() == "sleep\n":
                    pid, pidfd = int(name), os.pidfd_open(int(name))
            time.sleep(0.01)

        def end():
            os.kill(pid, 9)
            assert select.select([pidfd], [], [], 20)[0]

        yield pidfd, end
    finally:
        holder.kill()
        holder.wait()
        holder.stderr.close()
        if pidfd is not None:
            try:
                os.close(pidfd)
            except OSError:
                pass  # The record under test took ownership and closed it.


def test_live_first_process_is_not_terminal(namespace):
    pidfd, end = namespace
    identity = retirement._fd_identity(pidfd)
    retirement._pidfd_current(pidfd, identity, live_init=True)  # The genuine article.
    with pytest.raises(retirement.NativeRetirementRefused, match="no kernel terminal observation"):
        retirement._pidfd_current(pidfd, identity, terminal=True)
    end()
    retirement._pidfd_current(pidfd, identity, terminal=True)


@pytest.mark.parametrize("alive", [True, False], ids=["alive", "dead"])
def test_only_a_dead_namespace_completes_a_launch_record(namespace, alive):
    pidfd, end = namespace
    with mac_key.normal_key_launch_epoch() as epoch:
        entry = retirement._begin_original_dispatch(
            epoch, mac_key._normal_launch_credentials(), None)
        record = retirement._current_native_owner()
        retirement.note_original_native_context_entry()
        record.attach_namespace_init_fd(pidfd)
        if alive:
            with pytest.raises(retirement.NativeRetirementRefused):
                record.complete_native_cleanup()
        else:
            end()
            record.complete_native_cleanup()
        assert record.subtree_terminal is not alive
        try:
            entry.close()
        except retirement.NativeRetirementRefused:
            assert alive
    assert retirement._UNKNOWN_HISTORY is alive
    assert entry.dispatch.coverage == ("UNKNOWN" if alive else "PENDING_LEASE")


@pytest.mark.parametrize("alive", [True, False], ids=["alive", "dead"])
def test_a_live_helper_keeps_a_launch_record_from_completing(namespace, alive):
    pidfd, end = namespace
    helper = subprocess.Popen(["sleep", "120"], stdin=subprocess.DEVNULL)
    helper_fd = os.pidfd_open(helper.pid)
    try:
        with mac_key.normal_key_launch_epoch() as epoch:
            entry = retirement._begin_original_dispatch(
                epoch, mac_key._normal_launch_credentials(), None)
            record = retirement._current_native_owner()
            retirement.note_original_native_context_entry()
            record.attach_namespace_init_fd(pidfd)
            record.expect_helper("relay")
            record.attach_helper_fd("relay", helper_fd, os.getpid())
            end()  # The namespace is gone either way.
            if alive:
                with pytest.raises(retirement.NativeRetirementRefused,
                                   match="no kernel terminal observation"):
                    record.complete_native_cleanup()
            else:
                helper.kill()
                assert select.select([helper_fd], [], [], 20)[0]
                record.complete_native_cleanup()
            assert record.subtree_terminal is not alive
            try:
                entry.close()
            except retirement.NativeRetirementRefused:
                assert alive
        assert retirement._UNKNOWN_HISTORY is alive
    finally:
        helper.kill()
        helper.wait()
        try:
            os.close(helper_fd)
        except OSError:
            pass  # The record under test took ownership and closed it.
