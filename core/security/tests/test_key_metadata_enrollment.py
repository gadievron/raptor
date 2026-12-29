"""Synthetic FD/token composition, without selector or launch qualification."""

import errno
import os
import stat
from pathlib import Path

import pytest

from core.security import _journal_child_descriptors as descriptors
from core.security import mac_key


@pytest.fixture
def metadata_owner(tmp_path: Path):
    mac_key._normal_denial_process()
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert descriptors.active_scope() is None
    assert not descriptors._ACTIVE and not descriptors._UNCERTAIN
    assert mac_key._NORMAL_DENIAL_CALLBACK is None
    assert not mac_key._NORMAL_DENIAL_PREPARING
    assert not mac_key._NORMAL_DENIAL_IMPORT_PENDING
    assert not tuple(mac_key._RETAINED_KEYS)
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert mac_key._NORMAL_PARENT_DATA.get() is None
    from core.llm.budget_errors import LLMBudgetExceededError
    root_info = os.stat(tmp_path, follow_symlinks=False)
    assert stat.S_ISDIR(root_info.st_mode)
    assert root_info.st_uid == os.geteuid()
    assert stat.S_IMODE(root_info.st_mode) & 0o077 == 0
    root_identity = mac_key._retained_fd_identity(root_info)
    owner_identity = mac_key._parent_owner_state()
    credentials = mac_key._normal_launch_credentials()
    registry = mac_key._NORMAL_DENIAL_RECORDS
    scope: descriptors._ProcessMetadataScope = mac_key._original_process_metadata_scope()
    yield scope
    scope.require_cleanup_owner()
    assert mac_key._parent_owner_identity_matches(owner_identity)
    assert mac_key._normal_launch_credentials() == credentials
    with mac_key._NORMAL_DENIAL_LOCK, descriptors._MUTATION_LOCK:
        assert mac_key._NORMAL_METADATA_SCOPE is scope
        assert mac_key._NORMAL_DENIAL_RECORDS is registry
        assert descriptors._UNCERTAIN is False
        assert descriptors.active_scope() is None
        assert descriptors._ACTIVE == {scope}
        assert mac_key._NORMAL_DENIAL_ACTIVE is None
        assert mac_key._NORMAL_DENIAL_CALLBACK is None
        assert not mac_key._NORMAL_DENIAL_PREPARING
        assert not mac_key._NORMAL_DENIAL_IMPORT_PENDING
        assert not tuple(mac_key._RETAINED_KEYS)
        assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
        assert mac_key._NORMAL_PARENT_DATA.get() is None
        terminal_state = (mac_key._NORMAL_DENIAL_FAILURE,
                          mac_key._NORMAL_DENIAL_SEALED, descriptors._UNCERTAIN)
        assert all(type(value) is bool for value in terminal_state)
        owned = tuple(registry.items())
        tokens = []
        closed_tokens = []
        for token in scope.records:
            assert type(token) is descriptors._Descriptor and token.scope is scope
            if token.state == "closed":
                assert token.close_attempted and type(token.fd) is int
                closed_tokens.append(token)
        for identity, owner in owned:
            assert type(owner) is mac_key._NormalKeyDenialRecord
            assert type(owner.key_fd) is int and type(owner.parent_fd) is int
            owner.require_current()
            assert owner.identity == identity
            assert any(component_identity == root_identity
                       for _, _, _, component_identity in owner.links[:-1])
            for record in owner.records:
                token = record["child_token"]
                assert token.scope is scope
                assert token.state == "open" and token.adopted
                assert not token.close_attempted
                assert token.fd == record["fd"]
                tokens.append(token)
        assert len({id(token) for token in tokens}) == len(tokens)
        assert len(scope.records) == len(tokens) + len(closed_tokens)
        assert {id(token) for token in scope.records} == {
            id(token) for token in tokens + closed_tokens}
        faults = []
        for _, owner in owned:
            faults.extend(mac_key._retire_key_fd_records(owner.records))
        faults.extend(scope.retire())
        mac_key._finish_parent_context(None, faults, LLMBudgetExceededError)
        assert faults == []
        assert scope.closed and scope not in descriptors._ACTIVE
        assert len(scope.records) == len(closed_tokens)
        assert {id(token) for token in scope.records} == {id(token) for token in closed_tokens}
        assert all(token.state == "closed" for token in closed_tokens)
        assert all(token.state == "closed" for token in tokens)
        assert terminal_state == (mac_key._NORMAL_DENIAL_FAILURE,
                                  mac_key._NORMAL_DENIAL_SEALED, descriptors._UNCERTAIN)
        for identity, owner in owned:
            assert registry.get(identity) is owner
            del registry[identity]
        assert not registry
        assert mac_key._NORMAL_METADATA_SCOPE is scope
        mac_key._NORMAL_METADATA_SCOPE = None


@pytest.fixture
def synthetic_models(tmp_path, monkeypatch):
    path = tmp_path / "models.json"
    path.write_bytes(b'{"models": []}')
    path.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(path))
    return path


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_original_metadata_fd_outlives_material(tmp_path, metadata_owner):
    path = tmp_path / "synthetic"
    path.write_bytes(b"not-a-secret")
    records = []
    lexical = descriptors.DescriptorScope().enter()
    try:
        fd = mac_key._acquire_key_fd_record(records, lambda: os.open(path, os.O_RDONLY))
        token = records[0]["child_token"]
        assert token.scope is metadata_owner
        assert token.adopted and token.state == "open"
        assert token not in lexical.records
        assert descriptors.active_scope() is lexical
    finally:
        assert lexical.retire() == []
    assert os.read(fd, 100) == b"not-a-secret"
    assert mac_key._retire_key_fd_records(records) == []
    assert token.state == "closed"
    assert mac_key._retire_key_fd_records(records) == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_first_fstat_fault_retires_allocator_positive(tmp_path, metadata_owner, monkeypatch):
    path = tmp_path / "synthetic"
    path.write_bytes(b"not-a-secret")
    actual_fstat = os.fstat
    opened = []
    terminal = KeyboardInterrupt("synthetic first metadata fault")

    def acquire():
        fd = os.open(path, os.O_RDONLY)
        opened.append(fd)
        return fd

    def fail_first(fd):
        if opened and fd == opened[0]:
            raise terminal
        return actual_fstat(fd)

    records = []
    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", fail_first)
        with pytest.raises(KeyboardInterrupt) as caught:
            mac_key._acquire_key_fd_record(records, acquire)
    assert caught.value is terminal
    assert len(opened) == 1
    assert records[0]["child_token"].state == "closed"
    assert not records[0]["child_token"].adopted
    with pytest.raises(OSError) as caught:
        actual_fstat(opened[0])
    assert caught.value.errno == errno.EBADF
    assert mac_key._retire_key_fd_records(records) == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_consumed_fd_registered_before_read(tmp_path, metadata_owner, monkeypatch):
    path = tmp_path / "synthetic.key"
    material = b"s" * 32
    path.write_bytes(material)
    path.chmod(0o600)
    actual_read = os.read
    observed = []

    def inspect(fd, size):
        identity = mac_key._retained_fd_identity(os.fstat(fd))
        owner = mac_key._NORMAL_DENIAL_RECORDS[identity]
        token = next(r["child_token"] for r in owner.records if r["fd"] == owner.key_fd)
        assert token.scope is metadata_owner and token.adopted
        owner.require_current()
        observed.append(identity)
        return actual_read(fd, size)

    with monkeypatch.context() as patch:
        patch.setattr(os, "read", inspect)
        assert mac_key.read_existing_key(path, key_len=32, warn=lambda *args: None) == material
    assert observed and len(set(observed)) == 1


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_creator_registered_before_write(tmp_path, metadata_owner, monkeypatch):
    path = tmp_path / "synthetic.key"
    actual_write = os.write
    observed = []

    def inspect(fd, value):
        identity = mac_key._retained_fd_identity(os.fstat(fd))
        assert mac_key._NORMAL_DENIAL_RECORDS[identity].identity == identity
        observed.append(identity)
        return actual_write(fd, value)

    with monkeypatch.context() as patch:
        patch.setattr(os, "write", inspect)
        patch.setattr(mac_key.secrets, "token_bytes", lambda length: b"s" * length)
        assert mac_key.load_or_create_key(path, key_len=32, warn=lambda *args: None) == b"s" * 32
    assert observed


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_installation_cannot_replace_material_scope():
    assert mac_key._NORMAL_METADATA_SCOPE is None
    lexical = descriptors.DescriptorScope().enter()
    try:
        with pytest.raises(descriptors.DescriptorCustodyRefused):
            mac_key._original_process_metadata_scope()
        assert mac_key._NORMAL_METADATA_SCOPE is None
        assert descriptors.active_scope() is lexical
    finally:
        assert lexical.retire() == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_retained_actual_fd_checked_before_pread(tmp_path, metadata_owner, monkeypatch):
    path = tmp_path / "synthetic.key"
    path.write_bytes(b"s" * 32)
    path.chmod(0o600)
    original_pread = os.pread
    observed = []
    lexical = descriptors.DescriptorScope().enter()
    value = mac_key.prepare_existing_key(path, key_len=32, descriptor_scope=lexical)

    def inspect(fd, size, offset):
        identity = mac_key._retained_fd_identity(os.fstat(fd))
        assert identity in mac_key._NORMAL_DENIAL_RECORDS
        observed.append(identity)
        return original_pread(fd, size, offset)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "pread", inspect)
            assert value.acquire() is None
            assert value.require_current() is None
        assert len(observed) >= 2
    finally:
        assert value.close_owned() == []
        assert lexical.retire() == []


@pytest.mark.fresh_process
@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_sealed_unknown_retained_fd_never_read(tmp_path, metadata_owner, monkeypatch):
    path = tmp_path / "synthetic.key"
    path.write_bytes(b"s" * 32)
    path.chmod(0o600)
    lexical = descriptors.DescriptorScope().enter()
    value = mac_key.prepare_existing_key(path, key_len=32, descriptor_scope=lexical)
    reads = []
    mac_key._NORMAL_DENIAL_SEALED = True

    def forbidden(*args):
        reads.append(args)
        raise AssertionError("unknown sealed object read")

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "pread", forbidden)
            with pytest.raises(mac_key.ExistingKeyRefused):
                value.acquire()
        assert reads == []
    finally:
        assert value.close_owned() == []
        assert lexical.retire() == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
@pytest.mark.parametrize("which", ["key", "parent", "duplicate"])
def test_actual_epoch_refuses_forwarded_key_capability(
    tmp_path, metadata_owner, synthetic_models, which,
):
    from core.sandbox import _protected_paths
    from core.sandbox.errors import SandboxSetupError

    path = tmp_path / "synthetic.key"
    path.write_bytes(b"s" * 32)
    path.chmod(0o600)
    assert mac_key.read_existing_key(path, key_len=32, warn=lambda *args: None) == b"s" * 32
    fd = os.open(path.parent if which == "parent" else path, os.O_RDONLY)
    if which == "duplicate":
        duplicate = os.dup(fd)
        os.close(fd)
        fd = duplicate
    try:
        with mac_key.normal_key_launch_epoch():
            identities = mac_key.existing_key_launch_exclusions()
            with pytest.raises(SandboxSetupError, match="protected key custody"):
                _protected_paths.require_key_descriptor_exclusion([fd], identities)
            os.fstat(fd)  # Admission never takes the caller's close ownership.
    finally:
        os.close(fd)


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_retained_consistency_check_inside_original_epoch(
    tmp_path, metadata_owner, synthetic_models,
):
    path = tmp_path / "synthetic.key"
    path.write_bytes(b"s" * 32)
    path.chmod(0o600)
    lexical = descriptors.DescriptorScope().enter()
    value = mac_key.prepare_existing_key(path, key_len=32, descriptor_scope=lexical)
    try:
        assert value.acquire() is None
        with mac_key.normal_key_launch_epoch():
            assert value.require_current() is None
            assert mac_key._retained_fd_identity(os.fstat(value._key_fd)) in mac_key.existing_key_launch_exclusions()
    finally:
        assert value.close_owned() == []
        assert lexical.retire() == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_original_epoch_distinguishes_unrelated_borrowed_data(
    tmp_path, metadata_owner, synthetic_models,
):
    key = tmp_path / "synthetic.key"
    key.write_bytes(b"s" * 32)
    key.chmod(0o600)
    assert mac_key.read_existing_key(key, key_len=32, warn=lambda *args: None) == b"s" * 32
    data = tmp_path / "data"
    data.write_bytes(b"ordinary")
    fd = os.open(data, os.O_RDONLY)
    try:
        with mac_key.normal_key_launch_epoch():
            identities = mac_key.existing_key_launch_exclusions()
            assert mac_key._retained_fd_identity(os.fstat(fd)) not in identities
            assert os.read(fd, 8) == b"ordinary"
    finally:
        os.close(fd)


@pytest.mark.fresh_process
@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_original_strict_reader_reuses_known_object_after_sealing(
    tmp_path, metadata_owner, monkeypatch,
):
    path = tmp_path / "synthetic.key"
    path.write_bytes(b"s" * 32)
    path.chmod(0o600)
    assert mac_key.read_existing_key(path, key_len=32, warn=lambda *args: None) == b"s" * 32
    mac_key._NORMAL_DENIAL_SEALED = True
    lexical = descriptors.DescriptorScope().enter()
    try:
        assert mac_key.load_or_create_key(
            path, key_len=32, warn=lambda *args: None,
            cooperative_material=True, descriptor_scope=lexical,
        ) == b"s" * 32
        assert not mac_key._NORMAL_DENIAL_FAILURE
    finally:
        assert lexical.retire() == []


@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
def test_original_strict_malformed_key_does_not_attempt_creation(
    tmp_path, metadata_owner, monkeypatch,
):
    path = tmp_path / "synthetic.key"
    path.write_bytes(b"s" * 31)
    path.chmod(0o600)
    original_open = os.open
    flags_seen = []
    warnings = []

    def observe_open(name, flags, *args, **kwargs):
        flags_seen.append(flags)
        return original_open(name, flags, *args, **kwargs)

    def forbidden(*args):
        raise AssertionError("malformed material reached key generation")

    lexical = descriptors.DescriptorScope().enter()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "open", observe_open)
            patch.setattr(mac_key.secrets, "token_bytes", forbidden)
            assert mac_key.load_or_create_key(
                path, key_len=32, warn=lambda *args: warnings.append(args),
                cooperative_material=True, descriptor_scope=lexical,
            ) is None
        assert warnings and flags_seen
        assert not any(flags & os.O_CREAT for flags in flags_seen)
        assert path.read_bytes() == b"s" * 31
    finally:
        assert lexical.retire() == []


@pytest.mark.fresh_process
@pytest.mark.linux_native  # macOS keeps no such record: test_key_custody_on_macos.py
@pytest.mark.parametrize("error_type", [RuntimeError, KeyboardInterrupt])
def test_installer_initialization_fault_remains_sticky(
    tmp_path, metadata_owner, monkeypatch, error_type,
):
    from core.security import _private_key_store as store

    assert store._STORE is None
    assert store._FAILURE is False
    fault = error_type("synthetic metadata initialization fault")
    reads = []

    def fail():
        raise fault

    def forbidden(*args, **kwargs):
        reads.append(True)
        raise AssertionError("failed enrollment reached key bytes")

    with monkeypatch.context() as patch:
        patch.setattr(mac_key, "_original_process_metadata_scope", fail)
        with pytest.raises(error_type) as caught:
            store.install_original_private_store_denial()
    assert caught.value is fault
    assert store._FAILURE
    with pytest.raises(mac_key.ExistingKeyRefused, match="uncertain"):
        store.selected_store_launch_exclusions()
    with monkeypatch.context() as patch:
        patch.setattr(mac_key, "_legacy_read_existing_key", forbidden)
        with pytest.raises(mac_key.ExistingKeyRefused):
            mac_key.read_existing_key(tmp_path / "not-read.key", key_len=32, warn=forbidden)
    assert reads == []


@pytest.mark.fresh_process  # Leaves the failure behind: nothing may clear it.
def test_original_metadata_fixture_refuses_prior_sticky_failure(
    request: pytest.FixtureRequest,
):
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    mac_key._NORMAL_DENIAL_FAILURE = True
    with pytest.raises((AssertionError, mac_key.ExistingKeyRefused)):
        request.getfixturevalue("metadata_owner")
    assert mac_key._NORMAL_DENIAL_FAILURE is True
