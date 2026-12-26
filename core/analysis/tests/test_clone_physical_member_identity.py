"""Actual clone-index locations must join their physical definitions."""

import hashlib
import os
from pathlib import Path

import pytest

from core.analysis import clone_index, peer_groups
from core.analysis.clone_index import _build_clone_index
from core.analysis.peer_groups import resolve_peer_groups
from core.inventory import extractors
from core.inventory.extractors import PythonExtractor

_PINS = ("ANALYSIS_CLONE_MEMBERS_ROOT", "ANALYSIS_CLONE_MEMBERS_SHA256")


def _origin():
    root = Path(__file__).resolve().parents[3]
    for module, relative in (
        (peer_groups, "core/analysis/peer_groups.py"),
        (clone_index, "core/analysis/clone_index.py"),
        (extractors, "core/inventory/extractors.py"),
    ):
        assert Path(module.__file__).resolve() == root / relative
    pins = tuple(os.environ.get(key) for key in _PINS)
    if any(value is not None for value in pins):
        assert all(pins), "partial or empty clone-member diagnostic pins"
        assert Path(pins[0]).resolve() == root
        assert hashlib.sha256(Path(peer_groups.__file__).read_bytes()).hexdigest() == pins[1]


@pytest.fixture(autouse=True)
def _original_source():
    _origin()


def _source():
    body = (
        "    total = 0\n"
        "    for value in values:\n"
        "        total = total + value * 3\n"
        "        if total > limit:\n"
        "            total = total - limit\n"
        "        else:\n"
        "            total = total + limit\n"
        "    emit(total, values, limit)\n"
        "    finish(total, limit)\n"
        "    return total\n"
    )
    method = "    def run(self, values, limit):\n" + "".join(
        "    " + line for line in body.splitlines(keepends=True))
    source = ("class Decoy:\n    def run(self):\n        return 0\n\n"
              + "class One:\n" + method + "\nclass Two:\n" + method
              + "\ndef partner(self, values, limit):\n" + body)
    headers = [at for at, row in enumerate(source.splitlines(), 1)
               if row.lstrip().startswith("def ")]
    assert len(headers) == 4
    return source, headers


def _original_inputs():
    source, headers = _source()
    index = _build_clone_index({"sample.py": source}, seed=b"physical-clone-v1")
    assert index is not None, "original retained Python frontend required"
    expected = {("sample.py", "run", headers[1]),
                ("sample.py", "run", headers[2]),
                ("sample.py", "partner", headers[3])}
    # Prove the producer retained source rows before testing the join.
    assert len(index.families) == 1
    assert {(m["file"], m["function"], m["line"])
            for m in index.families[0]["members"]} == expected
    assert index.caps_hit is False
    functions = [{**item.to_dict(), "file": "sample.py", "line": item.line_start}
                 for item in PythonExtractor().extract("sample.py", source)
                 if item.kind == "function"]
    assert {(f["name"], f["line"]) for f in functions} == {
        ("run", headers[0]), ("run", headers[1]), ("run", headers[2]),
        ("partner", headers[3])}
    return index, functions, expected, headers


def _clone_groups(index, functions):
    return [group for group in resolve_peer_groups(functions, clone_index=index)
            if group.sibling_type == "clone_family"]


@pytest.mark.parametrize("reverse", [False, True])
def test_clone_members_join_physical_rows_and_exclude_short_decoy(reverse):
    index, functions, expected, headers = _original_inputs()
    if reverse:
        functions.reverse()
    groups = _clone_groups(index, functions)
    assert len(groups) == 1
    assert {(s.file, s.function, s.line) for s in groups[0].siblings} == expected
    assert all(s.line != headers[0] for s in groups[0].siblings)
    assert "similarity" in groups[0].shared_context


def test_missing_source_locations_cannot_borrow_remaining_homonym():
    index, functions, _, headers = _original_inputs()
    functions = [f for f in functions if f["line"] not in headers[1:3]]
    assert {f["line"] for f in functions} == {headers[0], headers[3]}
    assert _clone_groups(index, functions) == []


def test_duplicate_physical_record_is_ambiguous_but_other_members_survive():
    index, functions, expected, headers = _original_inputs()
    duplicate = next(f for f in functions if f["line"] == headers[1])
    functions.append(dict(duplicate))
    groups = _clone_groups(index, functions)
    assert len(groups) == 1
    assert {(s.file, s.function, s.line) for s in groups[0].siblings} == {
        member for member in expected if member[2] != headers[1]}


@pytest.mark.parametrize("bad_line", [True, False, "6", -1, 0, None, []])
def test_unknown_or_malformed_function_row_cannot_replace_index_location(bad_line):
    index, functions, expected, headers = _original_inputs()
    row = next(f for f in functions if f["line"] == headers[1])
    row["line"] = bad_line
    groups = _clone_groups(index, functions)
    assert len(groups) == 1
    assert {(s.file, s.function, s.line) for s in groups[0].siblings} == {
        member for member in expected if member[2] != headers[1]}


def test_origin_ordinary_unpinned_mode(monkeypatch):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    _origin()


@pytest.mark.parametrize("present", _PINS)
def test_origin_partial_pins_are_rejected(monkeypatch, present):
    for name in _PINS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(present, "partial")
    with pytest.raises(AssertionError, match="partial or empty"):
        _origin()


def test_origin_complete_actual_pins_are_accepted(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], hashlib.sha256(
        Path(peer_groups.__file__).read_bytes()).hexdigest())
    _origin()


def test_origin_complete_wrong_hash_is_rejected(monkeypatch):
    monkeypatch.setenv(_PINS[0], str(Path(__file__).resolve().parents[3]))
    monkeypatch.setenv(_PINS[1], "0" * 64)
    with pytest.raises(AssertionError):
        _origin()
