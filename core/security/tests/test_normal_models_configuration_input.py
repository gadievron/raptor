"""Original models-input registration; each expanded case owns a fresh process."""

import sys

import pytest

from core.security import mac_key

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux key metadata")


@pytest.mark.parametrize("present", [False, True], ids=["missing", "present"])
def test_registered_key_requires_real_models_resource(tmp_path, monkeypatch, present):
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
        with pytest.raises(mac_key.ExistingKeyRefused,
                           match="current models config cannot be protected") as caught:
            with mac_key.normal_key_launch_epoch():
                pytest.fail("a missing required config must not enter the epoch")
        assert isinstance(caught.value.__cause__, FileNotFoundError)
        assert caught.value.__cause__.filename == str(config)
        assert not config.exists()
        assert mac_key._NORMAL_DENIAL_FAILURE is True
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
