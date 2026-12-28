"""Owned ordinary-FD registry partition controls.

Cases check Python at-fork callback registration and temporary descriptor
partitions without forking or key/config/NSS/provider/backend operations."""

import os
import pytest

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


def _identity(fd):
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


@pytest.mark.fresh_process  # Needs an interpreter that never held a key.
def test_owned_registry_partition_preserves_outer_fd(tmp_path_factory):
    from core.security import _journal_child_descriptors as descriptors

    # Refuse a reused/hooked/uncertain interpreter BEFORE private filesystem
    # setup or state mutation. Never reset flags or pretend to unregister.
    assert descriptors._HOOK_READY is False
    assert descriptors._HOOK_ATTEMPTED is False
    assert descriptors._FORK_CHILD is False
    assert descriptors._FORK_DEPTH == 0
    assert descriptors._MUTATION_DEPTH == 0
    assert descriptors._UNCERTAIN is False
    assert not descriptors._ACTIVE
    assert descriptors._CURRENT.get() is None

    root = tmp_path_factory.mktemp("owned-registry-partition")
    os.chmod(root, 0o700)
    scope = descriptors.DescriptorScope()
    scope.enter()  # Genuine registration; no mock, bypass or actual fork.
    try:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW

        # Normal original consumer closes its adopted child. The partition
        # leaves the earlier allocator-owned artifact FD open and active.
        outer = scope.open(root / "outer-a", flags, 0o600)
        outer_identity = _identity(outer.fd)
        partition = scope._begin_allocation_partition()
        child = scope.open(root / "child-a", flags, 0o600)
        scope.adopt(child)
        scope.begin_original_close(child)
        try:
            os.close(child.fd)
        except BaseException as error:
            scope.finish_original_close(child, error=error)
            raise
        scope.finish_original_close(child)
        assert child.state == "closed"
        assert partition.flush_unadopted() == []
        assert partition.finish() == []
        assert _identity(outer.fd) == outer_identity
        scope.require_active()
        scope.close(outer)

        # A newly allocated unadopted positive is a reported failure even
        # though original cleanup retires it. Prefix FD is still untouched.
        outer = scope.open(root / "outer-b", flags, 0o600)
        outer_identity = _identity(outer.fd)
        partition = scope._begin_allocation_partition()
        child = scope.open(root / "child-b", flags, 0o600)
        faults = partition.flush_unadopted()
        assert len(faults) == 1
        assert isinstance(faults[0], descriptors.DescriptorCustodyRefused)
        assert str(faults[0]) == "unadopted original partition allocation remained live"
        assert child.state == "closed"
        assert partition.finish() == []  # Flush fault not duplicated.
        assert _identity(outer.fd) == outer_identity
        assert scope._flush_started is False
        scope.require_active()
        scope.close(outer)

        # Nested partitions are refused without consuming the outer FD.
        # Finishing the first permits a subsequent lexical partition.
        outer = scope.open(root / "outer-c", flags, 0o600)
        outer_identity = _identity(outer.fd)
        partition = scope._begin_allocation_partition()
        with pytest.raises(descriptors.DescriptorCustodyRefused,
                           match="^one original allocation partition required$"):
            scope._begin_allocation_partition()
        assert _identity(outer.fd) == outer_identity
        assert partition.flush_unadopted() == []
        assert partition.finish() == []
        subsequent = scope._begin_allocation_partition()
        assert subsequent.flush_unadopted() == []
        assert subsequent.finish() == []
        assert _identity(outer.fd) == outer_identity
        scope.close(outer)
    finally:
        faults = scope.retire()
    assert faults == []
    assert scope.closed is True
    assert not descriptors._ACTIVE
    assert descriptors._CURRENT.get() is None
    # Genuine process hook remains installed. No false metadata restoration.
    assert descriptors._HOOK_READY is True
    assert descriptors._HOOK_ATTEMPTED is True
