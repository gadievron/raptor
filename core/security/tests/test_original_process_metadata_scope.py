"""Mechanical metadata lifetime only; no key/root enrollment or child launch."""
import os

import pytest

from core.security import _journal_child_descriptors as descriptors

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


def _original_consumer_close(scope, token):
    scope.begin_original_close(token)
    error = None
    try:
        os.close(token.fd)
    except BaseException as caught:
        error = caught
        raise
    finally:
        scope.finish_original_close(token, error=error)


@pytest.mark.parametrize("allocate_inside", [False, True])
def test_original_metadata_lifetime_preserves_lexical_material_owner(tmp_path, allocate_inside):
    path = tmp_path / "synthetic-data"
    path.write_bytes(b"not a key")
    assert descriptors.active_scope() is None
    metadata = descriptors._ProcessMetadataScope().enter()
    token = None
    lexical = None
    try:
        if not allocate_inside:
            token = metadata.open(path, os.O_RDONLY)
            identity = os.fstat(token.fd)
            metadata.adopt(token)
        lexical = descriptors.DescriptorScope().enter()
        assert descriptors.active_scope() is lexical
        if allocate_inside:
            token = metadata.open(path, os.O_RDONLY)
            identity = os.fstat(token.fd)
            metadata.adopt(token)
        assert descriptors.active_scope() is lexical
        assert token.scope is metadata
        assert token not in lexical.records
        own = lexical.open(path, os.O_RDONLY)
        lexical.close(own)
        assert lexical.retire() == []
        lexical = None
        assert descriptors.active_scope() is None
        current = os.fstat(token.fd)
        assert (current.st_dev, current.st_ino) == (identity.st_dev, identity.st_ino)
        assert metadata in descriptors._ACTIVE
        _original_consumer_close(metadata, token)
        token = None
        assert metadata.retire() == []
        assert metadata not in descriptors._ACTIVE
        assert descriptors.active_scope() is None
    finally:
        if lexical is not None and not lexical.closed:
            lexical.retire()
        if token is not None and token.state == "open":
            _original_consumer_close(metadata, token)
        if not metadata.closed:
            metadata.retire()


def test_original_metadata_installation_does_not_replace_active_material():
    lexical = descriptors.DescriptorScope().enter()
    metadata = descriptors._ProcessMetadataScope()
    try:
        with pytest.raises(descriptors.DescriptorCustodyRefused):
            metadata.enter()
        assert descriptors.active_scope() is lexical
        assert metadata not in descriptors._ACTIVE
    finally:
        assert lexical.retire() == []


def test_original_metadata_retired_owner_cannot_reopen_or_borrow(tmp_path):
    metadata = descriptors._ProcessMetadataScope().enter()
    with pytest.raises(descriptors.DescriptorCustodyRefused):
        metadata._begin_allocation_partition()
    assert metadata.retire() == []
    with pytest.raises(descriptors.DescriptorCustodyRefused):
        metadata.open(tmp_path / "unused", os.O_RDONLY)
    assert descriptors.active_scope() is None
