"""Synthetic metadata controls for first-launch configuration custody."""
import errno
import os

import pytest

from core.security.tests.test_key_metadata_enrollment import metadata_owner as metadata_owner

pytestmark = pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py


@pytest.fixture(autouse=True)
def finite_original_state():
    from core.security import mac_key, _private_key_store as store
    from core.startup import _journal_initial_origin as origin

    def idle():
        assert store._STORE is None and not store._FAILURE
        assert origin._CURRENT.get() is None
        assert mac_key._NORMAL_METADATA_SCOPE is None
        assert not mac_key._NORMAL_DENIAL_RECORDS
        assert not tuple(mac_key._RETAINED_KEYS)
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert not mac_key._NORMAL_DENIAL_PREPARING
        assert not mac_key._NORMAL_DENIAL_IMPORT_PENDING

    idle()
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    yield
    idle()


def test_unread_existing_current_config_enters_first_actual_epoch_without_payload(
    tmp_path, metadata_owner, monkeypatch,
):
    from core.llm import detection
    from core.security import mac_key
    from core.sandbox import _protected_paths
    from core.sandbox.errors import SandboxSetupError
    from core.testing.module_bindings import patch_module_attribute

    path = tmp_path / "models.json"
    path.write_bytes(b"synthetic unread config payload")
    path.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    assert detection._models_config_path() == path
    assert not mac_key._NORMAL_DENIAL_RECORDS
    reads = []

    def forbidden(*args):
        reads.append(True)
        raise AssertionError("metadata registration consumed payload")

    patch_module_attribute(monkeypatch, mac_key, "os", "read", forbidden)
    with mac_key.normal_key_launch_epoch():
        identities = mac_key.existing_key_launch_exclusions()
        info = path.stat()
        identity = mac_key._retained_fd_identity(info)
        assert identity in identities
        assert identity in mac_key._NORMAL_DENIAL_RECORDS
        fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
        try:
            with pytest.raises(SandboxSetupError, match="protected key custody"):
                _protected_paths.require_key_descriptor_exclusion([fd], identities)
            os.fstat(fd)
        finally:
            os.close(fd)
    assert reads == [] and not mac_key._NORMAL_DENIAL_FAILURE


def test_genuinely_absent_unowned_config_needs_no_metadata_allocator(
    tmp_path, monkeypatch,
):
    from core.llm import detection
    from core.security import mac_key
    path = tmp_path / "absent-models.json"
    assert not path.exists()
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    assert detection._models_config_path() == path
    called = []

    def forbidden(*args, **kwargs):
        called.append(True)
        raise AssertionError("absence allocated descriptor custody")

    monkeypatch.setattr(mac_key, "_original_process_metadata_scope", forbidden)
    with mac_key.normal_key_launch_epoch():
        assert mac_key.existing_key_launch_exclusions() == frozenset()
    assert called == [] and not mac_key._NORMAL_DENIAL_FAILURE
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not path.exists()


@pytest.mark.fresh_process
@pytest.mark.parametrize("kind", ["permission", "non-enoent-file-not-found"])
def test_nonabsence_stat_fault_is_not_optional_absence(tmp_path, monkeypatch, kind):
    from core.llm import detection
    from core.security import mac_key
    from core.testing.module_bindings import patch_module_attribute

    path = tmp_path / "models.json"
    path.write_bytes(b"self-authored synthetic payload")
    path.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    assert detection._models_config_path() == path
    failure = (PermissionError if kind == "permission" else FileNotFoundError)(
        errno.EACCES, "synthetic nonabsence metadata fault", str(path))
    actual_stat = os.stat
    allocations = []

    def failing(name, *args, **kwargs):
        if os.fspath(name) == os.fspath(path):
            raise failure
        return actual_stat(name, *args, **kwargs)

    def forbidden(*args, **kwargs):
        allocations.append(True)
        raise AssertionError("fault bypassed no-resource presence check")

    patch_module_attribute(monkeypatch, mac_key, "os", "stat", failing)
    monkeypatch.setattr(mac_key, "_original_process_metadata_scope", forbidden)
    with pytest.raises(type(failure)) as caught:
        with mac_key.normal_key_launch_epoch():
            pytest.fail("nonabsence metadata fault admitted an epoch")
    assert caught.value is failure
    assert mac_key._NORMAL_DENIAL_FAILURE and allocations == []


@pytest.mark.fresh_process
@pytest.mark.parametrize("mode", [0o644, 0o660])
def test_existing_unsafe_unread_config_refuses_first_epoch(
    tmp_path, metadata_owner, monkeypatch, mode,
):
    from core.security import mac_key
    path = tmp_path / "models.json"
    path.write_bytes(b"synthetic unread config")
    path.chmod(mode)
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    with pytest.raises(mac_key.ExistingKeyRefused):
        with mac_key.normal_key_launch_epoch():
            pytest.fail("unsafe existing config admitted the first epoch")
    assert mac_key._NORMAL_DENIAL_FAILURE
