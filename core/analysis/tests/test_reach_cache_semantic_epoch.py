"""Index-content changes require rebuilding valid prior-epoch entries."""
import hashlib
import json
import pytest
from core.analysis import _reach_cache as cache
from core.analysis import reachability as reach
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.testing.reachability_state import isolated_reachability_caches


@pytest.mark.parametrize("legacy_version", [13, 14])
def test_valid_previous_entry_misses_and_rebuilds_without_schema_or_security_migration(tmp_path, monkeypatch, legacy_version):
    monkeypatch.setattr(cache, "_CACHE_DIR", tmp_path / "owned-cache")
    source = "import dep\ndef caller():\n    dep.run()\n"
    inventory = {"files": [{
        "path": "sample.py", "language": "python",
        "sha256": hashlib.sha256(source.encode()).hexdigest(),
        "items": [item.to_dict() for item in PythonExtractor().extract("sample.py", source)],
        "call_graph": extract_call_graph_python(source).to_dict(),
    }]}
    target = reach.ExternalFunction("dep.run")
    caller = reach.InternalFunction("sample.py", "caller", 2)
    assert cache._CACHE_VERSION == 15
    assert cache._HEADER_MAGIC == b"RAPTOR-REACHABILITY-CACHE-V15\n"
    # Use the original cache writer/reader with only the declared historical
    # epoch constants selected. The JSON format and source/API facts are real.
    with monkeypatch.context() as legacy_epoch:
        legacy_epoch.setattr(cache, "_CACHE_VERSION", legacy_version)
        legacy_epoch.setattr(cache, "_HEADER_MAGIC", f"RAPTOR-REACHABILITY-CACHE-V{legacy_version}\n".encode("ascii"))
        with isolated_reachability_caches():
            legacy_fingerprint = cache.compute_fingerprint(inventory)
            assert legacy_fingerprint is not None
            assert reach.callers_of(inventory, target).definitive == (caller,)
            loaded = cache.load_index(legacy_fingerprint)
            assert loaded is not None and loaded.reverse[target] == {caller}
            legacy_path = cache._cache_path_for(legacy_fingerprint)
            assert legacy_path is not None
            legacy_bytes = legacy_path.read_bytes()
            assert legacy_bytes.startswith(cache._HEADER_MAGIC)
            legacy_json = json.loads(legacy_bytes[len(cache._HEADER_MAGIC):])
    current_fingerprint = cache.compute_fingerprint(inventory)
    assert current_fingerprint is not None and current_fingerprint != legacy_fingerprint
    assert cache.load_index(legacy_fingerprint) is None
    assert legacy_path.read_bytes() == legacy_bytes
    # A prior entry copied under the new key is still rejected by header,
    # independently of the epoch salt in compute_fingerprint.
    current_path = cache._cache_path_for(current_fingerprint)
    assert current_path is not None
    current_path.write_bytes(legacy_bytes)
    current_path.chmod(0o600)
    assert cache.load_index(current_fingerprint) is None
    with isolated_reachability_caches():
        assert reach.callers_of(inventory, target).definitive == (caller,)
        assert reach.call_lines_of(inventory, caller, target) == (3,)
        loaded = cache.load_index(current_fingerprint)
        assert loaded is not None and loaded.reverse[target] == {caller}
    rebuilt = current_path.read_bytes()
    assert rebuilt.startswith(cache._HEADER_MAGIC)
    rebuilt_json = json.loads(rebuilt[len(cache._HEADER_MAGIC):])
    assert rebuilt_json == legacy_json  # Semantic epoch, no schema migration.
    assert current_path.stat().st_mode & 0o777 == 0o600
    assert legacy_path.read_bytes() == legacy_bytes  # No clearing/deleting old entries.
