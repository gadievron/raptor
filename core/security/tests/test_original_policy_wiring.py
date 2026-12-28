"""Original preparation/negative FD mechanics; no native confinement proof."""

import os

import pytest

from core.security import _journal_grant_exclusions as grants
from core.security.tests.test_original_journal_execution_entry_controls import (
    isolated_uninstalled_entry_state as isolated_uninstalled_entry_state,
)


def observed_deny_snapshot(tmp_path, private_leaf=None):
    """Four nonempty observed groups; not a producer or root permission."""
    key = private_leaf or tmp_path / "other-private"
    if private_leaf is None:
        key.write_bytes(b"synthetic-private")
    key_root = tmp_path / "other-key-directory"
    key_root.mkdir()
    config = tmp_path / "other-registration"
    config.write_bytes(b"synthetic-registration")
    config_root = tmp_path / "other-config-directory"
    config_root.mkdir()

    def identity(path):
        info = path.stat()
        return info.st_dev, info.st_ino

    return tuple((identity(path),) for path in (key, key_root, config, config_root))


@pytest.mark.parametrize("value", [False, (), {}, "ready"])
def test_final_builder_rejects_policy_data_before_kernel_probe(value, monkeypatch):
    from core.sandbox import landlock

    probes = []

    def forbidden(*args, **kwargs):
        probes.append(True)
        raise AssertionError("invalid policy reached a kernel/loader probe")

    monkeypatch.setattr(landlock, "_get_landlock_abi", forbidden)
    monkeypatch.setattr(landlock.ctypes.util, "find_library", forbidden)
    with pytest.raises(grants.OriginalGrantExclusionRefused, match="prepared policy object"):
        landlock._make_landlock_preexec([], readable_paths=[], _original_grant_policy=value)
    assert probes == []


@pytest.mark.usefixtures("isolated_uninstalled_entry_state")
def test_actual_native_entry_prepares_before_endpoint_conversion(monkeypatch):
    from core.sandbox import _spawn

    events = []
    prepare = grants.prepare_original_grant_policy

    def observe_prepare():
        events.append("prepare")
        result = prepare()  # Genuine unowned producer: no root authority.
        assert result is None
        return result

    class ReachedInput(RuntimeError):
        pass

    class Endpoint(int):
        def __int__(self):
            events.append("input")
            raise ReachedInput("stopped before native resources")

    monkeypatch.setattr(grants, "prepare_original_grant_policy", observe_prepare)
    with pytest.raises(ReachedInput):
        _spawn.run_sandboxed(
            ["never-launched"], target=None, output=None,
            block_network=True, nproc_limit=1, limits={}, writable_paths=(),
            readable_paths=None, allowed_tcp_ports=None, seccomp_profile=None,
            seccomp_block_udp=True, env={}, cwd=None, timeout=1,
            max_capture_bytes=Endpoint(1),
        )
    assert events == ["prepare", "input"]


def test_final_installed_endpoint_check_precedes_descriptor_sweep(monkeypatch):
    from core.sandbox import _spawn

    events = []
    fault = grants.OriginalGrantExclusionRefused("synthetic final endpoint denial")

    def deny(fd):
        events.append(("check", fd))
        raise fault

    def forbidden(*args):
        events.append(("sweep", args))
        raise AssertionError("denied endpoint reached sweep")

    monkeypatch.setattr(_spawn, "_close_fds_except", forbidden)
    with pytest.raises(grants.OriginalGrantExclusionRefused) as caught:
        _spawn._prepare_exec_fds((), 1, original_owner_check=deny)
    assert caught.value is fault
    assert events == [("check", 0)]


@pytest.mark.linux_native
def test_actual_checked_anchor_refuses_observed_inode_without_payload_read(tmp_path, monkeypatch):
    path = tmp_path / "synthetic-private"
    path.write_bytes(b"not a real key")
    # Negative mechanical observations only; never supplied to a policy
    # preparer/consumer or used as root or launch permission.
    snapshot = observed_deny_snapshot(tmp_path, private_leaf=path)
    reads = []

    def forbidden(*args):
        reads.append(args)
        raise AssertionError("anchor check read content")

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", forbidden)
        patch.setattr(os, "pread", forbidden)
        with pytest.raises(grants.OriginalGrantExclusionRefused, match="private journal material"):
            grants.open_original_checked_grant(
                str(path), snapshot, read_or_exec=True, write=False,
            )
    assert reads == []


@pytest.mark.linux_native
def test_checked_walk_returns_actual_ordinary_anchor_not_a_policy_grant(tmp_path):
    path = tmp_path / "ordinary"
    path.write_bytes(b"ordinary data")
    expected = path.stat()
    fd, is_directory = grants.open_original_checked_grant(
        str(path), observed_deny_snapshot(tmp_path), read_or_exec=True, write=False,
    )
    try:
        actual = os.fstat(fd)
        assert (actual.st_dev, actual.st_ino) == (expected.st_dev, expected.st_ino)
        assert not is_directory
    finally:
        os.close(fd)


@pytest.mark.usefixtures("isolated_uninstalled_entry_state")
def test_original_negative_refusal_precedes_key_epoch_preparation(monkeypatch):
    from core.security import mac_key
    from core.sandbox import _spawn
    from core.startup._journal_initial_origin import (
        InitialJournalOriginRefused, _begin_original_selection,
        original_journal_invocation,
    )

    events = []

    def forbidden_epoch():
        events.append("epoch")
        raise AssertionError("negative refusal reached key revalidation preparation")

    monkeypatch.setattr(mac_key, "normal_key_launch_epoch", forbidden_epoch)
    with original_journal_invocation():
        _begin_original_selection()  # Genuine incomplete selection, no key/config lookup.
        with pytest.raises(InitialJournalOriginRefused):
            _spawn.run_sandboxed(
                ["never-launched"], target=None, output=None,
                block_network=True, nproc_limit=1, limits={}, writable_paths=(),
                readable_paths=None, allowed_tcp_ports=None, seccomp_profile=None,
                seccomp_block_udp=True, env={}, cwd=None, timeout=1,
                max_capture_bytes=1,
            )
    assert events == []
