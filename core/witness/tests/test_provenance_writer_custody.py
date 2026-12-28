"""Original witness writer custody; run each node in a fresh process."""

import sys

import pytest

from core.coverage import journal_mac
from core.security import mac_key
from core.witness import provenance

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="Linux writer custody")


@pytest.fixture
def witness_root(tmp_path, monkeypatch):
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert mac_key._NORMAL_DENIAL_FAILURE is False
    assert mac_key._NORMAL_DENIAL_SEALED is False
    assert not mac_key._NORMAL_DENIAL_RECORDS
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert journal_mac._JOURNAL_MATERIAL.get() is None
    root = tmp_path / "owned-data"
    root.mkdir(mode=0o700)
    (root / "raptor").mkdir(mode=0o700)
    monkeypatch.setenv("XDG_DATA_HOME", str(root))
    return root


def test_original_creator_runs_with_genuine_writer_custody(witness_root, monkeypatch):
    original = mac_key.load_or_create_key
    observed = []

    def observe(path, **kwargs):
        custody = mac_key._NORMAL_MATERIAL_CUSTODY.get()
        assert type(custody) is mac_key._original_normal_custody
        custody.require_owner()
        assert custody.locked and not custody.closed
        assert custody.metadata_epoch is None
        material = journal_mac._JOURNAL_MATERIAL.get()
        assert journal_mac._require_material_lease(material, witness_root, True) is material
        assert path == witness_root / "raptor" / "witness-mac.key"
        assert kwargs["read_existing"] is None
        observed.append(material)
        return original(path, **kwargs)

    monkeypatch.setattr(mac_key, "load_or_create_key", observe)
    fields = {"kind": "witness-writer-custody", "fixture": "owned"}
    token = provenance.mint(fields)
    assert type(token) is str and len(token) == 64
    assert provenance.verify(fields, token) is True
    assert provenance.verify({**fields, "fixture": "changed"}, token) is False
    assert observed and all(item._state == "closed" for item in observed)
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert journal_mac._JOURNAL_MATERIAL.get() is None
    assert mac_key._NORMAL_DENIAL_FAILURE is False


def test_live_epoch_refuses_before_witness_creator(witness_root, monkeypatch):
    calls = []
    monkeypatch.setattr(mac_key, "load_or_create_key", lambda *a, **k: calls.append(a))
    with mac_key.normal_key_launch_epoch():
        with pytest.raises(mac_key.ParentDataExclusionRefused):
            provenance._load_or_create_key()
        assert calls == []
        assert not provenance._key_path().exists()
    assert mac_key._NORMAL_DENIAL_ACTIVE is None
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None


@pytest.mark.fresh_process  # Leaves failed key state behind.
def test_actual_registration_fault_refuses_before_witness_creator(witness_root, monkeypatch):
    mac_key._normal_register_consumed_key(provenance._key_path(), -1)
    assert mac_key._NORMAL_DENIAL_FAILURE is True
    calls = []
    monkeypatch.setattr(mac_key, "load_or_create_key", lambda *a, **k: calls.append(a))
    with pytest.raises(mac_key.ParentDataExclusionRefused):
        provenance._load_or_create_key()
    assert calls == []
    assert not provenance._key_path().exists()
    assert mac_key._NORMAL_DENIAL_FAILURE is True


def test_witness_path_drift_refuses_token_return(witness_root, monkeypatch):
    assert provenance._load_or_create_key() is not None
    original = provenance._read_existing_key
    captured = provenance._key_path()
    calls = []

    def drift(path):
        assert path == captured
        calls.append(path)
        result = original(path)
        monkeypatch.setenv("XDG_DATA_HOME", str(witness_root / "different"))
        return result

    monkeypatch.setattr(provenance, "_read_existing_key", drift)
    with pytest.raises(mac_key.ExistingKeyRefused, match="witness key path changed during writer use"):
        provenance.mint({"kind": "owned-path-drift"})
    assert calls == [captured]
    assert not (witness_root / "different").exists()
    assert mac_key._NORMAL_MATERIAL_CUSTODY.get() is None
    assert journal_mac._JOURNAL_MATERIAL.get() is None
