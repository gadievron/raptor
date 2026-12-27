"""Original models-input registration; each expanded case owns a fresh process."""

import sys

import pytest

from core.security import mac_key

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key metadata")


@pytest.mark.parametrize("present", [False, True], ids=["missing", "present"])
def test_registered_key_protects_present_or_absent_models_config(tmp_path, monkeypatch, present):
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_PREPARING is False
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert not mac_key._RETAINED_KEYS
    parent = tmp_path / "owned"
    parent.mkdir(mode=0o700)
    key = parent / "anchor-key"
    key.write_bytes(b"R" * 32)
    key.chmod(0o600)
    config = parent / "models.json"
    if present:
        config.write_text('{"models": []}\n', encoding="utf-8")
        config.chmod(0o600)
    monkeypatch.setenv("RAPTOR_CONFIG", str(config))
    warnings = []
    assert mac_key.read_existing_key(
        key, key_len=32, warn=lambda *args: warnings.append(args)) == b"R" * 32
    assert warnings == []
    key_identity = mac_key._retained_fd_identity(key.stat(follow_symlinks=False))
    assert set(mac_key._NORMAL_DENIAL_RECORDS) == {key_identity}

    if not present:
        with mac_key.normal_key_launch_epoch() as epoch:
            assert key_identity in epoch.identities
            # Where the file could appear is excluded, all the way up.
            for directory in (parent, *parent.parents):
                assert mac_key._retained_fd_identity(directory.stat()) in epoch.identities
        assert not config.exists()
        assert set(mac_key._NORMAL_DENIAL_RECORDS) == {key_identity}
        assert mac_key._NORMAL_DENIAL_FAILURE is False
    else:
        with mac_key.normal_key_launch_epoch() as epoch:
            assert mac_key._NORMAL_DENIAL_ACTIVE is epoch
            assert mac_key._NORMAL_DENIAL_FAILURE is False
            assert key_identity in epoch.identities
            config_identity = mac_key._retained_fd_identity(config.stat(follow_symlinks=False))
            assert config_identity in epoch.identities
        assert epoch.active is False
        assert mac_key._NORMAL_DENIAL_FAILURE is False

    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert mac_key._NORMAL_DENIAL_PREPARING is False
    assert mac_key._NORMAL_DENIAL_IMPORT_PENDING is False
    # Original process-owned denial records live until this worker retires.
    # No test teardown clears fault, registry or another owner's scope.
