"""Lookup cache identity includes the frame of a configured relative root."""

import copy
import hashlib
import os
from pathlib import Path

import pytest
from core.inventory import extractors, lookup

_PINS = ("ANALYSIS_LOOKUP_ROOT_SOURCE", "ANALYSIS_LOOKUP_ROOT_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    for module, name in ((lookup, "lookup.py"), (extractors, "extractors.py")):
        assert Path(module.__file__).resolve() == root / "core/inventory" / name
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial lookup-root diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(lookup.__file__).read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_sources():
    _origin()


def _owned_sources(tmp_path, *, identical=False):
    left = tmp_path / "left" / "repo" / "unit.py"
    right = tmp_path / "right" / "repo" / "unit.py"
    first = "def owned_alpha(value):\n    return value\n"
    second = first if identical else "def owned_beta(value):\n    return value + 1\n"
    for path, text in ((left, first), (right, second)):
        path.parent.mkdir(parents=True)
        path.write_text(text)
    items = [item.to_dict() for item in extractors.PythonExtractor().extract(str(left), first)]
    checklist = {"files": [{"path": str(left), "language": "python",
                              "sha256": hashlib.sha256(first.encode()).hexdigest(), "items": items}]}
    return left, right, checklist


def _observations(checklist, path, root):
    function = lookup.lookup_function(checklist, str(path), 2, root)
    language = lookup.lookup_file_language(checklist, str(path), root)
    return function, language


def test_original_lookups_do_not_borrow_absolute_entry_after_relative_root_rebases(tmp_path, monkeypatch):
    left, right, checklist = _owned_sources(tmp_path)
    original = copy.deepcopy(checklist)
    monkeypatch.chdir(left.parent.parent)
    warm = _observations(checklist, left, "repo")
    monkeypatch.chdir(right.parent.parent)
    reused = _observations(checklist, right, "repo")
    fresh = _observations(copy.deepcopy(checklist), right, "repo")
    # Both authentic lookup APIs and a fresh-checklist control were evaluated
    # before the stale-source assertion. Neither target function is executed.
    assert warm[0]["name"] == "owned_alpha" and warm[1] == "python"
    assert fresh == (None, None)
    assert reused == (None, None)
    assert checklist == original


def test_dot_relative_configured_root_has_the_same_source_frame_boundary(tmp_path, monkeypatch):
    left, right, checklist = _owned_sources(tmp_path)
    monkeypatch.chdir(left.parent.parent)
    warm = _observations(checklist, left, "./repo")
    monkeypatch.chdir(right.parent.parent)
    reused = _observations(checklist, right, "./repo")
    fresh = _observations(copy.deepcopy(checklist), right, "./repo")
    assert warm[0]["name"] == "owned_alpha" and warm[1] == "python"
    assert fresh == reused == (None, None)


def test_absolute_configured_root_is_independent_of_cwd(tmp_path, monkeypatch):
    left, right, checklist = _owned_sources(tmp_path)
    root = str(left.parent)
    monkeypatch.chdir(left.parent.parent)
    first = _observations(checklist, left, root)
    monkeypatch.chdir(right.parent.parent)
    repeated = _observations(checklist, left, root)
    unrelated = _observations(checklist, right, root)
    assert first[0]["name"] == repeated[0]["name"] == "owned_alpha"
    assert first[1] == repeated[1] == "python"
    assert unrelated == (None, None)


def test_relative_checklist_entries_remain_portable_between_equal_source_roots(tmp_path, monkeypatch):
    left, right, checklist = _owned_sources(tmp_path, identical=True)
    checklist["files"][0]["path"] = "unit.py"
    original = copy.deepcopy(checklist)
    monkeypatch.chdir(left.parent.parent)
    first = _observations(checklist, left, "repo")
    monkeypatch.chdir(right.parent.parent)
    repeated = _observations(checklist, right, "repo")
    assert first[0]["name"] == repeated[0]["name"] == "owned_alpha"
    assert first[1] == repeated[1] == "python"
    assert checklist == original


def test_absolute_query_without_configured_root_keeps_existing_refusal(tmp_path):
    left, _, checklist = _owned_sources(tmp_path)
    language = lookup.lookup_file_language(checklist, str(left))
    with pytest.raises(ValueError, match="requires non-empty repo_root"):
        lookup.lookup_function(checklist, str(left), 2)
    assert language is None


def test_unknown_source_path_stays_unknown_with_relative_root(tmp_path, monkeypatch):
    left, _, checklist = _owned_sources(tmp_path)
    monkeypatch.chdir(left.parent.parent)
    result = _observations(checklist, left.with_name("absent.py"), "repo")
    assert result == (None, None)


def test_ordinary_environment_needs_no_diagnostic_pins(monkeypatch):
    for key in _PINS:
        monkeypatch.delenv(key, raising=False)
    _origin()


@pytest.mark.parametrize("pins", [("x", None), (None, "x"), ("", "x"), ("x", "")])
def test_partial_or_empty_diagnostic_pins_refuse(monkeypatch, pins):
    for key, value in zip(_PINS, pins):
        if value is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, value)
    with pytest.raises(AssertionError, match="partial lookup-root"):
        _origin()
