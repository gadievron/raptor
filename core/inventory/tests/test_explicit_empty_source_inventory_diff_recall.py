"""An explicitly empty source inventory can acquire its first code unit."""
import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import diff as original_diff
from core.inventory import extractors
from core.inventory.diff import compare_inventories, function_level_diff
from core.inventory.extractors import PythonExtractor


def _origin():
    root = Path(__file__).resolve().parents[3]
    for module, relative in (
        (original_diff, "core/inventory/diff.py"),
        (extractors, "core/inventory/extractors.py"),
    ):
        assert Path(module.__file__).resolve() == root / relative
    pins = tuple(os.environ.get(key) for key in (
        "ANALYSIS_EMPTY_SOURCE_ROOT", "ANALYSIS_EMPTY_SOURCE_DIFF_SHA256"))
    if any(value is not None for value in pins):
        assert all(pins), "partial empty-source diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(original_diff.__file__).read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _origin()


def _file(path="added.py", name="first", body="return value"):
    source = f"def {name}(value):\n    {body}\n"
    items = [item.to_dict() for item in PythonExtractor().extract(path, source)]
    return {"path": path, "sha256": hashlib.sha256(source.encode()).hexdigest(), "items": items}


def _observations(old, new):
    before = copy.deepcopy((old, new))
    change = compare_inventories(old, new)
    priority = function_level_diff(old, new)
    assert (old, new) == before
    return change, priority


def test_first_real_source_function_is_added_to_known_empty_inventory():
    old = {"files": []}
    new = {"files": [_file()]}
    change, priority = _observations(old, new)
    assert change is not None
    assert change["source_changed"] is True
    assert change["added"] == ["added.py"]
    assert change["removed"] == change["modified"] == []
    assert priority == {"functions_added": ["added.py:first"], "functions_changed": []}


@pytest.mark.parametrize("reverse", [False, True])
def test_first_source_paths_and_function_priorities_are_sorted(reverse):
    files = [_file("z.py", "zed"), _file("a.py", "alpha")]
    if reverse:
        files.reverse()
    change, priority = _observations({"files": []}, {"files": files})
    assert change is not None and change["added"] == ["a.py", "z.py"]
    assert priority == {"functions_added": ["a.py:alpha", "z.py:zed"], "functions_changed": []}


@pytest.mark.parametrize("old", [{}, {"files": [{"path": "legacy.py"}]}],
                         ids=["missing-source-carrier", "unhashed-legacy-record"])
def test_unknown_old_source_set_keeps_the_legacy_refusal(old, caplog):
    change, priority = _observations(old, {"files": [_file()]})
    # ad000c6 treats unverifiable source as changed, never unchanged credit.
    assert change == {
        "source_changed": True, "binary_changed": False,
        "added": ["added.py"],
        "removed": ["legacy.py"] if old.get("files") else [],
        "modified": [],
    }
    assert priority == {"functions_added": ["added.py:first"], "functions_changed": []}
    if old.get("files"):
        assert "Old inventory has no SHA-256 checksums" in caplog.text
    else:
        assert "Old inventory has no SHA-256 checksums" not in caplog.text


@pytest.mark.parametrize("api", [compare_inventories, function_level_diff],
                         ids=["file-diff", "function-priority"])
def test_none_source_carrier_is_not_newly_admitted(api):
    with pytest.raises(TypeError):
        api({"files": None}, {"files": [_file()]})


def test_empty_to_empty_and_identical_sources_stay_unchanged():
    empty_change, empty_priority = _observations({"files": []}, {"files": []})
    same = {"files": [_file()]}
    same_change, same_priority = _observations(same, copy.deepcopy(same))
    assert empty_change is same_change is None
    assert empty_priority == same_priority == {"functions_added": [], "functions_changed": []}


def test_existing_modified_and_removed_source_contracts_are_preserved():
    old_file = _file()
    new_file = _file(body="return value + 1")
    modified, priority = _observations({"files": [old_file]}, {"files": [new_file]})
    removed, removed_priority = _observations({"files": [old_file]}, {"files": []})
    assert modified is not None and modified["source_changed"] is True
    assert modified["added"] == modified["removed"] == []
    assert modified["modified"] == ["added.py"]
    assert priority == {"functions_added": [], "functions_changed": ["added.py:first"]}
    assert removed is not None and removed["removed"] == ["added.py"]
    assert removed["added"] == removed["modified"] == []
    assert removed_priority == {"functions_added": [], "functions_changed": []}


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    monkeypatch.delenv("ANALYSIS_EMPTY_SOURCE_ROOT", raising=False)
    monkeypatch.delenv("ANALYSIS_EMPTY_SOURCE_DIFF_SHA256", raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(("ANALYSIS_EMPTY_SOURCE_ROOT", "ANALYSIS_EMPTY_SOURCE_DIFF_SHA256"), pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial empty-source"):
        _origin()
