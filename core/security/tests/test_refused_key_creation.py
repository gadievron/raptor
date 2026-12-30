"""A refused key creation leaves no empty key file, and removes nothing else."""

import os
import signal
import sys

import pytest

from core.security import mac_key

pytestmark = [
    pytest.mark.skipif(sys.platform != "linux", reason="Linux key registration"),
    pytest.mark.fresh_process,  # Leaves refused key state behind.
]


@pytest.fixture(params=["default", "strict"])
def load(request, tmp_path):
    folder = tmp_path / "keys"
    folder.mkdir(mode=0o700)
    path = folder / "purpose-mac.key"
    options = {"cooperative_material": True} if request.param == "strict" else {}
    warnings = []

    def call():
        return mac_key.load_or_create_key(
            path, key_len=32, warn=lambda *args: warnings.append(args), **options)

    call.path, call.warnings = path, warnings
    return call


def _seal():
    mac_key._NORMAL_DENIAL_SEALED = True  # State only: no launch, so no retirement proof.


def test_refused_creation_leaves_no_file(load):
    _seal()
    with pytest.raises(mac_key.ExistingKeyRefused, match="requires verified child retirement"):
        load()
    assert os.listdir(load.path.parent) == []
    assert mac_key._NORMAL_DENIAL_FAILURE is True
    remedy = mac_key.launch_refusal_remedy()
    assert str(load.path) in remedy and "start RAPTOR again" in remedy
    for cause in ("missing", "refused", "ended with an error", "not have stopped in time", "another thread"):
        assert cause in remedy
    assert "less busy" not in remedy
    assert remedy in str(mac_key._live_launch_refusal())


def test_accepted_creation_is_kept(load):
    key = load()
    assert len(key) == 32 and load.path.read_bytes() == key


@pytest.mark.parametrize("sealed", [False, True])
def test_existing_empty_key_is_never_replaced(load, sealed):
    load.path.touch(mode=0o600)
    os.utime(load.path, (1, 1))  # Left by an earlier run, not a creator mid-write.
    before = load.path.stat()
    if sealed:
        _seal()
        with pytest.raises(mac_key.ExistingKeyRefused):
            load()
    else:
        assert load() is None
        assert load.warnings
    after = load.path.stat()
    assert (after.st_ino, after.st_size, after.st_mtime) == (before.st_ino, 0, 1)


@pytest.mark.parametrize("content", [b"", b"K" * 32], ids=["empty", "full"])
def test_file_that_took_the_path_meanwhile_is_kept(load, monkeypatch, content):
    def swap_then_refuse(path, fd):
        other = path.with_name("other")
        other.write_bytes(content)
        other.replace(path)
        raise mac_key.ExistingKeyRefused("refused")

    monkeypatch.setattr(mac_key, "_normal_register_consumed_key", swap_then_refuse)
    with pytest.raises(mac_key.ExistingKeyRefused, match="^refused$"):
        load()
    assert load.path.read_bytes() == content


def test_failed_removal_does_not_hide_the_refusal(load, monkeypatch):
    _seal()

    def denied(path, **kwargs):
        raise PermissionError("no")

    monkeypatch.setattr(mac_key.os, "unlink", denied)
    with pytest.raises(mac_key.ExistingKeyRefused) as caught:
        load()
    assert "could not be removed" in caught.value.__notes__[0]


def test_interrupted_registration_leaves_no_file(load, monkeypatch):
    # A background shell job starts with this signal ignored.
    previous = signal.signal(signal.SIGINT, signal.default_int_handler)
    monkeypatch.setattr(mac_key, "_normal_register_consumed_key",
                        lambda path, fd: signal.raise_signal(signal.SIGINT))
    try:
        with pytest.raises(KeyboardInterrupt):
            load()
    finally:
        signal.signal(signal.SIGINT, previous)
    assert os.listdir(load.path.parent) == []


def test_file_with_content_is_kept(load, monkeypatch):
    def fill_then_refuse(path, fd):
        os.write(fd, b"K" * 32)
        raise mac_key.ExistingKeyRefused("refused")

    monkeypatch.setattr(mac_key, "_normal_register_consumed_key", fill_then_refuse)
    with pytest.raises(mac_key.ExistingKeyRefused):
        load()
    assert load.path.read_bytes() == b"K" * 32
