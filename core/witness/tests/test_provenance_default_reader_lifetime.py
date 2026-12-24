"""Original witness reader contract; EACH expanded node needs a fresh process."""
import os
import stat
import sys

import pytest

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key denial lifetime")
_USED_PIDS = set()


@pytest.fixture
def witness_key_case(tmp_path, monkeypatch):
    from core.security import mac_key as mac
    from core.witness import provenance as prov

    pid = os.getpid()
    assert pid not in _USED_PIDS, "run each expanded selector in its own fresh process"
    _USED_PIDS.add(pid)
    mac._normal_denial_process()
    assert mac._NORMAL_DENIAL_ACTIVE is None
    assert mac._NORMAL_DENIAL_SEALED is False
    assert mac._NORMAL_DENIAL_FAILURE is False
    assert mac._NORMAL_DENIAL_IMPORT_PENDING is False
    assert mac._NORMAL_DENIAL_PREPARING is False
    assert mac._NORMAL_DENIAL_CALLBACK is None
    assert mac._NORMAL_METADATA_SCOPE is None
    assert not mac._NORMAL_DENIAL_RECORDS
    assert mac._NORMAL_MATERIAL_CUSTODY.get() is None
    assert mac._NORMAL_PARENT_DATA.get() is None
    assert not mac._RETAINED_KEYS
    data = tmp_path / "owned-data"
    data.mkdir(mode=0o700)
    parent = data / "raptor"
    parent.mkdir(mode=0o700)
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    path = parent / "witness-mac.key"
    assert prov._key_path() == path and not path.exists()
    # No teardown resets or generic metadata close. The original process owner
    # retires this isolated selector's lifetime; sealed/fault state stays sticky.
    return prov, mac, path


def test_original_known_witness_key_still_mints_after_monotonic_seal(witness_key_case):
    prov, mac, path = witness_key_case
    content = b"K" * 32
    path.write_bytes(content)
    path.chmod(0o600)
    assert prov._load_or_create_key() == content
    identity = mac._retained_fd_identity(path.stat(follow_symlinks=False))
    assert set(mac._NORMAL_DENIAL_RECORDS) == {identity}
    owner = mac._NORMAL_DENIAL_RECORDS[identity]
    owner.require_current()
    mac._NORMAL_DENIAL_SEALED = True  # State-only unit seam, NOT native/terminal proof.
    assert prov._load_or_create_key() == content
    fields = {"kind": "witness-execution", "synthetic": "reader-contract"}
    token = prov.mint(fields)
    assert type(token) is str and len(token) == 64
    assert prov.verify(fields, token) is True
    assert prov.verify({**fields, "synthetic": "changed"}, token) is False
    assert set(mac._NORMAL_DENIAL_RECORDS) == {identity}
    assert mac._NORMAL_DENIAL_RECORDS[identity] is owner
    owner.require_current()
    assert mac._NORMAL_DENIAL_FAILURE is False
    assert mac._NORMAL_DENIAL_SEALED is True


def test_dynamic_opaque_witness_reader_is_not_entered_after_seal(witness_key_case, monkeypatch):
    prov, mac, path = witness_key_case
    assert prov._load_or_create_key() is not None
    before = path.stat(follow_symlinks=False)
    mac._NORMAL_DENIAL_SEALED = True
    calls = []

    def opaque(candidate):
        calls.append(candidate)
        return b"O" * 32

    monkeypatch.setattr(prov, "_read_existing_key", opaque)
    with pytest.raises(mac.ExistingKeyRefused,
                       match="custom key reader requires verified child retirement"):
        prov._load_or_create_key()
    assert calls == []
    assert mac._NORMAL_DENIAL_CALLBACK is None
    assert mac._NORMAL_DENIAL_SEALED is True
    after = path.stat(follow_symlinks=False)
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)


def test_dynamic_delegating_witness_reader_remains_used_before_seal(witness_key_case, monkeypatch):
    prov, mac, path = witness_key_case
    content = b"D" * 32
    path.write_bytes(content)
    path.chmod(0o600)
    original_reader = prov._read_existing_key
    calls = []

    def delegate(candidate):
        calls.append(candidate)
        return original_reader(candidate)

    monkeypatch.setattr(prov, "_read_existing_key", delegate)
    assert prov._load_or_create_key() == content
    assert calls == [path]
    assert mac._NORMAL_DENIAL_CALLBACK is None
    assert mac._NORMAL_DENIAL_FAILURE is False
    identity = mac._retained_fd_identity(path.stat(follow_symlinks=False))
    mac._NORMAL_DENIAL_RECORDS[identity].require_current()


@pytest.mark.parametrize("kind", ("new", "replacement"))
def test_unpublished_witness_identity_is_refused_after_seal(witness_key_case, kind):
    prov, mac, path = witness_key_case
    old_identity = None
    if kind == "replacement":
        assert prov._load_or_create_key() is not None
        old_identity = mac._retained_fd_identity(path.stat(follow_symlinks=False))
    mac._NORMAL_DENIAL_SEALED = True
    content = b"N" * 32
    replacement = path.with_name("owned-replacement")
    replacement.write_bytes(content)
    replacement.chmod(0o600)
    replacement.replace(path)  # Owned synthetic external namespace change.
    before = path.stat(follow_symlinks=False)
    identity = mac._retained_fd_identity(before)
    assert identity != old_identity
    with pytest.raises(mac.ExistingKeyRefused,
                       match="new key identity requires verified child retirement"):
        prov._load_or_create_key()
    assert mac._NORMAL_DENIAL_SEALED is True
    assert mac._NORMAL_DENIAL_FAILURE is True
    assert identity not in mac._NORMAL_DENIAL_RECORDS
    assert set(mac._NORMAL_DENIAL_RECORDS) == ({old_identity} if old_identity else set())
    after = path.stat(follow_symlinks=False)
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert path.read_bytes() == content


def test_symlink_witness_key_refuses_without_rekey(witness_key_case):
    prov, _mac, path = witness_key_case
    target = path.with_name("owned-target")
    content = b"S" * 32
    target.write_bytes(content)
    target.chmod(0o600)
    path.symlink_to(target)
    before = path.lstat()
    assert prov._load_or_create_key() is None
    after = path.lstat()
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert stat.S_ISLNK(after.st_mode) and os.readlink(path) == str(target)
    assert target.read_bytes() == content


@pytest.mark.parametrize("mode", (0o604, 0o640, 0o660))
def test_permissive_witness_key_refuses_without_rekey(witness_key_case, mode):
    prov, _mac, path = witness_key_case
    content = b"P" * 32
    path.write_bytes(content)
    path.chmod(mode)
    before = path.stat(follow_symlinks=False)
    assert prov._load_or_create_key() is None
    after = path.stat(follow_symlinks=False)
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert stat.S_IMODE(after.st_mode) == mode
    assert path.read_bytes() == content
