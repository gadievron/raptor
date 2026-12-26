"""Keep current caller facts when strict recording bypasses adjacency caches."""
import pytest

from core.analysis import reachability as reach
from core.inventory.call_graph import extract_call_graph_python
from core.inventory.extractors import PythonExtractor
from core.testing.reachability_state import isolated_reachability_caches


@pytest.fixture(autouse=True)
def owned_indexes(tmp_path, monkeypatch):
    with isolated_reachability_caches():
        monkeypatch.setattr(reach._reach_cache, "_CACHE_DIR", tmp_path / "reach")
        try:
            yield
        finally:
            monkeypatch.undo()


def inventory(source):
    return {"files": [{
        "path": "sample.py", "language": "python",
        "items": [item.to_dict() for item in PythonExtractor().extract("sample.py", source)],
        "call_graph": extract_call_graph_python(source).to_dict(),
    }]}


OUTER = "import dep\ndef helper():\n    def helper():\n        pass\n    dep.run()\n"
HEADER = "import dep\ndef helper():\n    def helper(value=dep.run()):\n        pass\n    return helper\n"
TARGET = reach.ExternalFunction("dep.run")


def deny_disk_cache(monkeypatch):
    events = []
    for name in ("compute_fingerprint", "load_index", "save_index"):
        def forbidden(*args, _name=name, **kwargs):
            events.append(_name)
            raise AssertionError("uncached adjacency query touched disk-cache machinery")
        monkeypatch.setattr(reach._reach_cache, name, forbidden)
    return events


@pytest.mark.parametrize("source,expected,uncertain", [
    (OUTER, (reach.InternalFunction("sample.py", "helper", 2),), False),
    (HEADER, (), True),
])
def test_uncached_original_api_keeps_current_physical_caller_facts(
        source, expected, uncertain, monkeypatch):
    data = inventory(source)
    events = deny_disk_cache(monkeypatch)
    before = tuple(reach._INDEX_CACHE.items())
    result = reach.callers_of(data, TARGET, use_cache=False)
    assert result.definitive == expected
    if uncertain:
        assert result.uncertain
    assert tuple(reach._INDEX_CACHE.items()) == before
    assert events == []


def test_uncached_build_does_not_consume_or_replace_real_warm_adjacency(monkeypatch):
    data = inventory(OUTER)
    warm = reach._get_or_build_index(data, exclude_test_files=True)
    saved = reach._INDEX_CACHE[id(data)]
    assert saved[0] is data and saved[1] is warm
    events = deny_disk_cache(monkeypatch)
    fresh = reach._get_or_build_index(data, exclude_test_files=True, use_cache=False)
    assert fresh is not warm
    assert reach._INDEX_CACHE[id(data)] is saved
    assert reach.callers_of(data, TARGET, use_cache=False).definitive == (
        reach.InternalFunction("sample.py", "helper", 2),
    )
    assert events == []


def test_default_and_explicit_true_keep_original_helper_call_shape(monkeypatch):
    original = reach._get_or_build_index
    calls = []

    def observe(data, *, exclude_test_files):
        calls.append(exclude_test_files)
        return original(data, exclude_test_files=exclude_test_files)

    monkeypatch.setattr(reach, "_get_or_build_index", observe)
    data = inventory(OUTER)
    expected = (reach.InternalFunction("sample.py", "helper", 2),)
    assert reach.callers_of(data, TARGET).definitive == expected
    assert reach.callers_of(data, TARGET, use_cache=True).definitive == expected
    assert calls == [True, True]


def test_non_boolean_cache_option_refuses_without_coercion_or_cache(monkeypatch):
    class NotABoolean:
        def __bool__(self):
            raise AssertionError("cache option must not be coerced")

    data = inventory(OUTER)
    events = deny_disk_cache(monkeypatch)
    with pytest.raises(TypeError, match="use_cache must be a bool"):
        reach.callers_of(data, TARGET, use_cache=NotABoolean())
    assert events == []
