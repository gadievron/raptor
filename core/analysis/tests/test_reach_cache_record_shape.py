"""Cache record containers retain their JSON-array shape."""

import json

import pytest

from core.analysis import _reach_cache
from core.analysis.reachability import _AdjacencyIndex


@pytest.fixture
def owned_cache(tmp_path, monkeypatch):
    root = tmp_path / "reach"
    root.mkdir(mode=0o700)
    monkeypatch.setattr(_reach_cache, "_CACHE_DIR", root)
    fingerprint = "9" * 64
    path = _reach_cache._cache_path_for(fingerprint)
    assert path is not None

    def load(field, value):
        document = _reach_cache._index_to_jsonable(_AdjacencyIndex())
        document[field] = value
        payload = _reach_cache._HEADER_MAGIC + json.dumps(document).encode()
        path.write_bytes(payload)
        path.chmod(0o600)
        restored = _reach_cache.load_index(fingerprint)
        assert path.read_bytes() == payload
        return restored

    return load


@pytest.mark.parametrize("record", ["Am", {"A": None, "m": None}], ids=["string", "object"])
def test_non_array_override_record_is_miss(owned_cache, record):
    assert owned_cache("override_methods", [record]) is None


def test_array_override_record_remains_valid(owned_cache):
    restored = owned_cache("override_methods", [["Marker", "method"]])
    assert restored is not None
    assert restored.override_methods == {("Marker", "method")}


def test_scalar_test_path_entries_remain_valid(owned_cache):
    restored = owned_cache("test_paths", ["tests/owned_marker.py"])
    assert restored is not None
    assert restored.test_paths == frozenset({"tests/owned_marker.py"})


@pytest.mark.parametrize("definition_id", [1, True, None, {}, []],
                         ids=["integer", "boolean", "none", "object", "array"])
def test_non_string_fourth_identity_slot_is_miss(owned_cache, definition_id):
    record = ["owned.py", "same", 3, definition_id]
    assert owned_cache("definitions", [["owned.py", "same", [record]]]) is None


def test_valid_fourth_identity_slot_and_legacy_three_slot_both_remain_valid(owned_cache):
    from core.analysis.reachability import InternalFunction

    records = [["owned.py", "same", 3, "owned.py::physical"], ["owned.py", "same", 3]]
    restored = owned_cache("definitions", [["owned.py", "same", records]])
    assert restored is not None
    assert restored.definitions[("owned.py", "same")] == {
        InternalFunction("owned.py", "same", 3, definition_id="owned.py::physical"),
        InternalFunction("owned.py", "same", 3),
    }


@pytest.mark.parametrize("value", ["loss.go", [1], [True], [{}]],
                         ids=["scalar-container", "integer-path", "boolean-path", "object-path"])
def test_unresolved_file_records_keep_string_list_contract(owned_cache, value):
    assert owned_cache("unresolved_files", value) is None


def test_scalar_unresolved_file_path_remains_valid(owned_cache):
    restored = owned_cache("unresolved_files", ["loss.go"])
    assert restored is not None and restored.unresolved_files == {"loss.go"}
