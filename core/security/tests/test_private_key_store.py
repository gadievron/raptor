"""Real-FD inventory mechanics, not account/selector/enrollment authority."""

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from core.security import _private_key_store as store
from core.security import mac_key
from core.security.tests.test_key_metadata_enrollment import metadata_owner as metadata_owner

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


@pytest.fixture
def inventory(tmp_path, metadata_owner):
    source_root = Path(__file__).resolve().parents[3]
    assert Path(store.__file__).resolve() == source_root / "core/security/_private_key_store.py"
    assert Path(mac_key.__file__).resolve() == source_root / "core/security/mac_key.py"
    assert store._STORE is None
    root = tmp_path / "data" / "raptor"
    root.mkdir(parents=True, mode=0o700)
    root.parent.chmod(0o700)
    # This supplies mechanics only: neither acquire() nor the original
    # installer is called, and this object is never installed as _STORE.
    origin = SimpleNamespace(
        data_home=str(root.parent), uid=os.getuid(), gid=os.getgid(),
        pid=os.getpid(), environment=(os.environ.get("HOME"), os.environ.get("XDG_DATA_HOME")),
    )
    owner = store._SelectedStoreDenial(origin, "synthetic-registration")
    fd = owner._open(str(root), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    owner.store_fd = fd
    try:
        yield owner, root, fd
    finally:
        assert mac_key._retire_key_fd_records(owner.records) == []
        assert all(r["attempted"] and r["child_token"].state == "closed" for r in owner.records)


def _private_file(path):
    path.write_bytes(b"unread-synthetic-material")
    path.chmod(0o600)
    return path


def test_unread_inventory_pins_actual_objects_without_content_reads(inventory, monkeypatch):
    owner, root, fd = inventory
    key = _private_file(root / "unread.key")
    directory = root / "nested"
    directory.mkdir(mode=0o700)
    nested = _private_file(directory / "second.key")
    expected = {store._identity(os.stat(path)) for path in (key, nested)}
    reads = []

    def forbidden(*args):
        reads.append(args)
        raise AssertionError("metadata inventory read key content")

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", forbidden)
        patch.setattr(os, "pread", forbidden)
        owner._inventory(fd)
        owner._require_inventory_current()
    assert reads == []
    assert {identity for _fd, identity in owner.files} == expected
    assert all(store._identity(os.fstat(leaf)) == identity for leaf, identity in owner.files)
    assert all(r["child_token"].adopted for r in owner.records)


@pytest.mark.parametrize("kind", ["public", "hardlink", "symlink"])
def test_unsafe_unread_leaf_refuses_without_reading(inventory, monkeypatch, kind):
    owner, root, fd = inventory
    key = _private_file(root / "unread.key")
    if kind == "public":
        key.chmod(0o640)
    elif kind == "hardlink":
        os.link(key, root / "alias")
    else:
        (root / "alias").symlink_to(key.name)
    reads = []

    def forbidden(*args):
        reads.append(args)
        raise AssertionError("unsafe leaf read")

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", forbidden)
        patch.setattr(os, "pread", forbidden)
        with pytest.raises(mac_key.ExistingKeyRefused, match="unsafe or aliased"):
            owner._inventory(fd)
    assert reads == []


@pytest.mark.parametrize("mutation", ["add", "remove", "replace"])
def test_observed_membership_mutation_refuses(inventory, mutation):
    owner, root, fd = inventory
    key = _private_file(root / "unread.key")
    owner._inventory(fd)
    if mutation == "add":
        _private_file(root / "new.key")
    elif mutation == "remove":
        key.unlink()
    else:
        replacement = _private_file(root / "replacement")
        replacement.replace(key)
    with pytest.raises(mac_key.ExistingKeyRefused, match="membership changed"):
        owner._require_inventory_current()


@pytest.mark.parametrize("entries", [2, 3])
def test_streaming_entry_budget_boundary(inventory, monkeypatch, entries):
    owner, root, fd = inventory
    # Exercise the original bound before opening the excess entry. This is
    # a scaled unit boundary, not a 128-FD resource qualification.
    monkeypatch.setattr(store, "_ENTRY_CAP", 2)
    for index in range(entries):
        _private_file(root / f"key-{index}")
    if entries == 2:
        owner._inventory(fd)
        assert len(owner.files) == 2
    else:
        with pytest.raises(mac_key.ExistingKeyRefused, match="entry count exceeds"):
            owner._inventory(fd)
        assert len(owner.records) == 3  # Root plus two accepted leaf handles.


@pytest.mark.parametrize("children", [1, 2])
def test_directory_budget_charged_before_second_directory_open(inventory, monkeypatch, children):
    owner, root, fd = inventory
    monkeypatch.setattr(store, "_DIRECTORY_CAP", 2)
    for index in range(children):
        (root / f"directory-{index}").mkdir(mode=0o700)
    if children == 1:
        owner._inventory(fd)
        assert len(owner.directories) == 2
    else:
        with pytest.raises(mac_key.ExistingKeyRefused, match="directory count exceeds"):
            owner._inventory(fd)
        # The excess entry has O_PATH metadata, but never a second directory
        # descriptor or queued traversal. All accepted tokens retire normally.
        assert len(owner.records) == 4


def test_private_leaf_mode_drift_refuses_without_a_directory_change(inventory):
    owner, root, fd = inventory
    key = _private_file(root / "unread.key")
    owner._inventory(fd)
    directory_before = store._directory_stamp(os.fstat(fd))
    key.chmod(0o640)
    assert store._directory_stamp(os.fstat(fd)) == directory_before
    with pytest.raises(mac_key.ExistingKeyRefused, match="unsafe or aliased"):
        owner._require_inventory_current()
