"""Component controls for original checklist purpose preparation.

Each collected case requires its own fresh interpreter lifetime. Deliberate
late/uncertain-state injections move only toward refusal and are never reset.
Parent must bind and run these exact nodes separately with the normal guards,
owned safe basetemp, origins, complete POST and actual worker retirement.

These are API controls, not proof of a production caller's pre-first-child
boundary, native confinement, or descendant retirement. No child is launched.
"""

import os
import sys
import stat

import pytest


pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key custody controls")
_USED_PIDS = set()


@pytest.fixture
def preparation_case(tmp_path, monkeypatch):
    pid = os.getpid()
    assert pid not in _USED_PIDS, "each preparation case requires a fresh process"
    _USED_PIDS.add(pid)

    from core.inventory import checklist_frame_mac as frame
    from core.security import mac_key
    mac_key._normal_denial_process()  # PID before any original mutex use.
    from core.security import _journal_child_descriptors as descriptors
    from core.security import _private_key_store as store
    from core.security import _journal_native_route as route
    from core.startup import _journal_initial_origin as origin
    from core.coverage import journal_mac

    assert store._STORE is None and store._FAILURE is False
    assert origin._CURRENT.get() is None
    assert route._PREPARATION.get() is None and route._ROUTE.get() is None
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
    assert mac_key._NORMAL_DENIAL_PREPARING is False
    assert mac_key._NORMAL_DENIAL_CALLBACK is None
    assert mac_key._NORMAL_METADATA_SCOPE is None
    assert not mac_key._NORMAL_DENIAL_RECORDS and not mac_key._RETAINED_KEYS
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert mac_key._NORMAL_PARENT_DATA.get() is None
    assert descriptors.active_scope() is None and not descriptors._ACTIVE
    assert descriptors._UNCERTAIN is False
    assert journal_mac._JOURNAL_MATERIAL.get() is None
    assert journal_mac._EXISTING_VERIFICATION.get() is None

    home = tmp_path / "home"
    data = tmp_path / "data"
    home.mkdir(mode=0o700)
    data.mkdir(mode=0o700)
    (home / ".config").mkdir(mode=0o700)
    config = home / ".config" / "raptor"
    config.mkdir(mode=0o700)
    models = config / "models.json"
    models.write_bytes(b"{}\n")
    models.chmod(0o600)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_DATA_HOME", str(data))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("RAPTOR_CONFIG", str(models))
    path = data / "raptor" / "checklist-frame-mac.key"
    assert frame._key_path() == path  # Refuse any ambient/cached locator mismatch before use.
    assert not path.exists()
    # No finalizer clears seal/failure/registry/scope state. The fresh worker
    # is retired by Parent after this case, including expected refusal cases.
    return frame, mac_key, path


def test_preparation_creates_original_owned_metadata_after_normal_entry(preparation_case, monkeypatch):
    cm, mac, path = preparation_case
    from core.coverage import journal_mac

    original_material = journal_mac._journal_material_use
    events = []
    markers = []
    leases = []

    def observed_material(*args, **kwargs):
        marker = mac._NORMAL_MATERIAL_CUSTODY.get()
        assert type(marker) is mac._original_normal_custody
        marker.require_owner()
        assert marker.locked and not marker.closed
        assert kwargs["writer"] is True
        assert args == (path.parent.parent,)
        markers.append(marker)
        assert journal_mac._JOURNAL_MATERIAL.get() is None
        original = original_material(*args, **kwargs)

        from contextlib import contextmanager

        @contextmanager
        def observed():
            with original as lease:
                assert mac._NORMAL_MATERIAL_CUSTODY.get() is marker
                marker.require_owner()
                lease.require_current()
                assert journal_mac._JOURNAL_MATERIAL.get() is lease
                leases.append(lease)
                events.append("material-entered")
                yield lease
            assert journal_mac._JOURNAL_MATERIAL.get() is None
            assert leases[-1]._state == "closed"
            assert leases[-1]._retirement_faults == ()
            events.append("material-retired")

        return observed()

    monkeypatch.setattr(journal_mac, "_journal_material_use", observed_material)
    assert not path.exists()
    result = cm.prepare_frame_key()
    assert result is True  # Never the original key bytes or an FD/permission object.
    assert events == ["material-entered", "material-retired"]
    assert len(markers) == len(leases) == 1
    assert markers[0].closed and not markers[0].locked
    assert mac._NORMAL_MATERIAL_CUSTODY.get() is None
    assert journal_mac._JOURNAL_MATERIAL.get() is None
    info = path.stat(follow_symlinks=False)
    assert stat.S_ISREG(info.st_mode) and info.st_size == 32
    assert info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o600
    identity = mac._retained_fd_identity(info)
    assert set(mac._NORMAL_DENIAL_RECORDS) == {identity}
    owner = mac._NORMAL_DENIAL_RECORDS[identity]
    assert type(owner) is mac._NormalKeyDenialRecord
    assert owner.identity == identity
    owner.require_current()
    assert mac._NORMAL_DENIAL_SEALED is False


def test_existing_original_default_reader_keeps_frame_roundtrip(preparation_case):
    cm, mac, path = preparation_case
    content = b"D" * 32
    path.parent.mkdir(mode=0o700)
    path.write_bytes(content)
    path.chmod(0o600)
    before = path.stat(follow_symlinks=False)
    assert cm._read_existing_key is cm._DEFAULT_READ_EXISTING_KEY
    assert cm.prepare_frame_key() is True
    # Monotonic state-only unit seam, NOT a child-terminal/launch receipt.
    mac._NORMAL_DENIAL_SEALED = True
    document = {"target_path": "synthetic", "files": []}
    slot = cm.frame_binding(path.parent / "owned-slot")
    token = cm.mint_frame(document, slot, cm.FORM_SINGLE)
    assert type(token) is dict
    stamped = {**document, cm.FRAME_TOKEN_KEY: token}
    assert cm.frame_provenance(stamped, slot, cm.FORM_SINGLE) == cm.FRAME_VERIFIED
    after = path.stat(follow_symlinks=False)
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert path.read_bytes() == content
    identity = mac._retained_fd_identity(after)
    assert set(mac._NORMAL_DENIAL_RECORDS) == {identity}
    mac._NORMAL_DENIAL_RECORDS[identity].require_current()


def test_opaque_reader_override_cannot_claim_original_participation(preparation_case, monkeypatch):
    cm, mac, path = preparation_case
    assert cm.prepare_frame_key() is True
    before = path.stat(follow_symlinks=False)
    mac._NORMAL_DENIAL_SEALED = True  # Never clear it; fresh selector process.
    calls = []

    def opaque(candidate):
        calls.append(candidate)
        return b"O" * 32

    monkeypatch.setattr(cm, "_read_existing_key", opaque)
    with pytest.raises(mac.ExistingKeyRefused,
                       match="custom key reader requires verified child retirement: .*Start RAPTOR again"):
        cm.mint_frame({"files": []}, "synthetic-slot", cm.FORM_SINGLE)
    assert calls == []
    assert mac._NORMAL_DENIAL_CALLBACK is None
    assert mac._NORMAL_DENIAL_SEALED is True
    after = path.stat(follow_symlinks=False)
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)


def test_symlink_key_is_refused_without_replacement(preparation_case):
    cm, _mac, path = preparation_case
    path.parent.mkdir(mode=0o700)
    target = path.with_name("owned-symlink-target")
    content = b"S" * 32
    target.write_bytes(content)
    target.chmod(0o600)
    path.symlink_to(target)
    before = path.lstat()
    assert cm.prepare_frame_key() is False
    after = path.lstat()
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert stat.S_ISLNK(after.st_mode) and os.readlink(path) == str(target)
    assert target.read_bytes() == content


@pytest.mark.parametrize("mode", (0o604, 0o640, 0o660),
                         ids=("other-readable", "group-readable", "group-writable"))
def test_permissive_existing_key_is_refused_without_replacement(preparation_case, mode):
    cm, _mac, path = preparation_case
    content = b"P" * 32
    path.parent.mkdir(mode=0o700)
    path.write_bytes(content)
    path.chmod(mode)
    before = path.stat(follow_symlinks=False)
    assert cm.prepare_frame_key() is False
    after = path.stat(follow_symlinks=False)
    assert (after.st_dev, after.st_ino) == (before.st_dev, before.st_ino)
    assert stat.S_IMODE(after.st_mode) == mode
    assert path.read_bytes() == content


@pytest.mark.parametrize("phase", ("sealed", "failure", "pending", "preparing", "callback"))
def test_preparation_refuses_before_creator_on_one_way_phase_fault(
        preparation_case, monkeypatch, phase):
    cm, mac, path = preparation_case
    calls = []

    def forbidden_creator():
        calls.append(True)
        raise AssertionError("preparation reached creator after a phase refusal")

    monkeypatch.setattr(cm, "_load_or_create_key", forbidden_creator)
    flag = {
        "sealed": "_NORMAL_DENIAL_SEALED",
        "failure": "_NORMAL_DENIAL_FAILURE",
        "pending": "_NORMAL_DENIAL_IMPORT_PENDING",
        "preparing": "_NORMAL_DENIAL_PREPARING",
        "callback": "_NORMAL_DENIAL_CALLBACK",
    }[phase]
    assert getattr(mac, flag) is (None if phase == "callback" else False)
    # Explicit monotonic fault injection, not a child or retirement receipt.
    setattr(mac, flag, object() if phase == "callback" else True)
    with pytest.raises((mac.ExistingKeyRefused, mac.ParentDataExclusionRefused)):
        cm.prepare_frame_key()
    assert calls == []
    assert not path.exists()
    if phase == "callback":
        assert getattr(mac, flag) is not None
    else:
        assert getattr(mac, flag) is True


def test_preparation_refuses_before_creator_in_actual_active_epoch(
        preparation_case, monkeypatch):
    cm, mac, path = preparation_case
    calls = []

    def forbidden_creator():
        calls.append(True)
        raise AssertionError("preparation reached creator in a live original epoch")

    monkeypatch.setattr(cm, "_load_or_create_key", forbidden_creator)
    # Original epoch, with the fixture's owned current config. This negative
    # phase test grants no execution/read permission, even for an empty set.
    with mac.normal_key_launch_epoch() as epoch:
        assert mac._NORMAL_DENIAL_ACTIVE is epoch and epoch.active is True
        with pytest.raises(mac.ParentDataExclusionRefused):
            cm.prepare_frame_key()
        assert calls == []
        assert not path.exists()
    assert epoch.active is False and mac._NORMAL_DENIAL_ACTIVE is None


def test_preparation_refuses_xdg_drift_after_actual_creator(
        preparation_case, monkeypatch, tmp_path):
    cm, mac, path = preparation_case
    real_creator = cm._load_or_create_key
    calls = []
    with monkeypatch.context() as environment:
        def create_then_drift():
            key = real_creator()
            calls.append(True)
            assert type(key) is bytes and len(key) == 32
            environment.setenv("XDG_DATA_HOME", str(tmp_path / "different-owned-data"))
            return key

        monkeypatch.setattr(cm, "_load_or_create_key", create_then_drift)
        with pytest.raises(mac.ExistingKeyRefused, match="^checklist preparation changed or is uncertain$"):
            cm.prepare_frame_key()
        assert calls == [True] and path.is_file()


def _replace_with_owned_key(path):
    replacement = path.with_name(path.name + ".replacement")
    descriptor = os.open(replacement, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        assert os.write(descriptor, b"R" * 32) == 32
    finally:
        os.close(descriptor)  # One original owned positive; no close retry.
    os.replace(replacement, path)


def test_preparation_rejects_replaced_actual_owner_after_creator(
        preparation_case, monkeypatch):
    cm, mac, path = preparation_case
    real_creator = cm._load_or_create_key
    calls = []

    def create_then_replace():
        key = real_creator()
        calls.append(True)
        assert type(key) is bytes and len(key) == 32
        _replace_with_owned_key(path)
        return key

    monkeypatch.setattr(cm, "_load_or_create_key", create_then_replace)
    with pytest.raises(mac.ExistingKeyRefused, match="^original checklist denial owner required$"):
        cm.prepare_frame_key()
    assert calls == [True]


def test_preparation_rechecks_actual_owner_mode_after_creator(
        preparation_case, monkeypatch):
    cm, mac, path = preparation_case
    real_creator = cm._load_or_create_key
    calls = []

    def create_then_change_mode():
        key = real_creator()
        calls.append(True)
        assert type(key) is bytes and len(key) == 32
        os.chmod(path, 0o644)  # OWN synthetic file, not a permission waiver.
        return key

    monkeypatch.setattr(cm, "_load_or_create_key", create_then_change_mode)
    with pytest.raises(mac.ExistingKeyRefused):
        cm.prepare_frame_key()
    assert calls == [True]


def test_original_loader_refuses_new_identity_after_one_way_seal(
        preparation_case):
    cm, mac, path = preparation_case
    assert cm.prepare_frame_key() is True
    original_identity = mac._retained_fd_identity(os.stat(path, follow_symlinks=False))
    _replace_with_owned_key(path)
    assert mac._retained_fd_identity(os.stat(path, follow_symlinks=False)) != original_identity
    assert mac._NORMAL_DENIAL_SEALED is False
    mac._NORMAL_DENIAL_SEALED = True  # Explicit phase injection, no native claim.
    with pytest.raises(mac.ExistingKeyRefused):
        cm._load_or_create_key()  # Original actual loader, not a positive mock.
    assert mac._NORMAL_DENIAL_SEALED is True


@pytest.mark.parametrize("terminal", ("budget", "interrupt"))
def test_preparation_preserves_original_creator_terminal(
        preparation_case, monkeypatch, terminal):
    cm, mac, path = preparation_case
    from core.llm.budget_errors import LLMBudgetExceededError
    fault = (LLMBudgetExceededError("owned preparation terminal")
             if terminal == "budget" else KeyboardInterrupt())
    real_creator = cm._load_or_create_key

    def create_then_interrupt():
        key = real_creator()
        assert type(key) is bytes and len(key) == 32
        raise fault

    monkeypatch.setattr(cm, "_load_or_create_key", create_then_interrupt)
    with pytest.raises(type(fault)) as caught:
        cm.prepare_frame_key()
    assert caught.value is fault


