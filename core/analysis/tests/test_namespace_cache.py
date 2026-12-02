"""Physical namespace identities survive the explicit reachability cache codec."""

from __future__ import annotations

from copy import deepcopy

import pytest

from core.analysis import _reach_cache
from core.analysis.reachability import InternalFunction, _AdjacencyIndex


def test_same_line_definitions_round_trip_without_merging(tmp_path, monkeypatch):
    first = InternalFunction("owned.cpp", "run", 1, definition_id="first")
    second = InternalFunction("owned.cpp", "run", 1, definition_id="second")
    index = _AdjacencyIndex(
        forward={first: {second}},
        reverse={second: {first}},
        definitions={("owned.cpp", "run"): {first, second}},
        qualified_to_internal={"A.run": first, "B.run": second},
        call_lines={(first, second): (1,)},
        uncertain_callees={second: {"dynamic"}},
        framework_callable={first},
        method_match={"run": {(second, "B")}},
    )

    encoded = _reach_cache._index_to_jsonable(index)
    restored = _reach_cache._index_from_jsonable(encoded)

    assert restored == index
    assert len(restored.definitions[("owned.cpp", "run")]) == 2
    assert restored.forward[first] == {second}
    assert restored.reverse[second] == {first}
    monkeypatch.setattr(_reach_cache, "_CACHE_DIR", tmp_path)
    fingerprint = "b" * 64
    _reach_cache.save_index(fingerprint, index)
    persisted = _reach_cache.load_index(fingerprint)
    assert persisted == index
    assert restored.qualified_to_internal["A.run"] != restored.qualified_to_internal["B.run"]


def test_legacy_three_cell_records_keep_legacy_identity():
    legacy = InternalFunction("owned.py", "run", 3)
    index = _AdjacencyIndex(definitions={("owned.py", "run"): {legacy}})

    encoded = _reach_cache._index_to_jsonable(index)

    assert encoded["definitions"] == [["owned.py", "run", [["owned.py", "run", 3]]]]
    assert _reach_cache._index_from_jsonable(encoded) == index


@pytest.mark.parametrize("invalid_id", [None, 3, True, [], {}], ids=["null", "number", "bool", "list", "object"])
def test_four_cell_record_requires_string_identity(invalid_id):
    encoded = _reach_cache._index_to_jsonable(_AdjacencyIndex())
    encoded["definitions"] = [["owned.cpp", "run", [["owned.cpp", "run", 1, invalid_id]]]]

    with pytest.raises(ValueError, match="bad internal-function record"):
        _reach_cache._index_from_jsonable(encoded)


def test_namespace_schema_and_parse_configuration_change_fingerprint():
    original = {"files": [{"path": "owned.cpp", "sha256": "a" * 64}]}
    namespaced = deepcopy(original)
    namespaced["files"][0]["call_graph"] = {"symbol_schema": 2}
    configured = deepcopy(namespaced)
    configured["parse_fingerprint"] = "configuration"

    fingerprints = [_reach_cache.compute_fingerprint(value)
                    for value in (original, namespaced, configured)]

    assert None not in fingerprints
    assert len(set(fingerprints)) == 3
    assert fingerprints[1] == _reach_cache.compute_fingerprint(deepcopy(namespaced))


def test_previous_cache_header_is_not_admitted(tmp_path, monkeypatch):
    monkeypatch.setattr(_reach_cache, "_CACHE_DIR", tmp_path)
    fingerprint = "a" * 64
    stale = tmp_path / f"{fingerprint}.json"
    stale.write_bytes(b"RAPTOR-REACHABILITY-CACHE-V13\n{}")
    stale.chmod(0o600)

    assert _reach_cache.load_index(fingerprint) is None
