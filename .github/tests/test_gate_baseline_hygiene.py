"""Reject duplicate keys in every JSON data file beside CI gate scripts.

Discover actual data, not filenames mentioned in comments or optional CLI
baseline defaults. Adding/removing a gate's data requires no count floor or
filename catalogue update. The loader rejects duplicates at every nesting
level; real data and independent malformed examples both exercise it.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"

def _script_json_names(directory: Path) -> tuple[str, ...]:
    """Top-level script data only; scratch test fixtures are not gate inputs."""
    return tuple(sorted(path.name for path in directory.glob('*.json')))


CHECKED_JSON = _script_json_names(SCRIPTS_DIR)


class DuplicateKeyError(ValueError):
    pass


def _reject_duplicates(pairs: list[tuple[str, object]]) -> dict:
    seen: dict[str, object] = {}
    for key, value in pairs:
        if key in seen:
            msg = f"duplicate JSON key: {key!r}"
            raise DuplicateKeyError(msg)
        seen[key] = value
    return seen


def _load_rejecting_duplicates(text: str) -> object:
    """Parse JSON, raising DuplicateKeyError on any duplicated object key.

    ``object_pairs_hook`` runs for every object at every nesting level,
    so nested duplicates are caught too.
    """
    return json.loads(text, object_pairs_hook=_reject_duplicates)


def test_script_json_discovery_is_not_vacuous() -> None:
    assert CHECKED_JSON, 'no CI JSON data found; check the discovery root'


def test_discovery_tracks_actual_data_without_count_or_mention_refresh(tmp_path) -> None:
    # Optional CLI defaults/docs can mention absent external baselines. They
    # must not demand that a retired repository exception file be recreated.
    (tmp_path / 'gate.py').write_text('DEFAULT = "optional_baseline.json"')
    (tmp_path / 'policy.json').write_text('{"owned": 1}')
    (tmp_path / 'notes.txt').write_text('{"ignored": 1}')
    nested = tmp_path / 'tests'
    nested.mkdir()
    (nested / 'scratch.json').write_text('{"scratch": 1}')
    assert _script_json_names(tmp_path) == ('policy.json',)
    (tmp_path / 'new-baseline.json').write_text('{"new": 2}')
    assert _script_json_names(tmp_path) == ('new-baseline.json', 'policy.json')
    (tmp_path / 'policy.json').unlink()
    assert _script_json_names(tmp_path) == ('new-baseline.json',)
    # The newly discovered file goes through the same rejecting loader.
    (tmp_path / 'new-baseline.json').write_text('{"new": {"key": 1, "key": 2}}')
    for name in _script_json_names(tmp_path):
        with pytest.raises(DuplicateKeyError):
            _load_rejecting_duplicates((tmp_path / name).read_text())


@pytest.mark.parametrize("name", CHECKED_JSON)
def test_gate_baseline_has_no_duplicate_keys(name: str) -> None:
    path = SCRIPTS_DIR / name
    assert path.exists(), f"gate baseline missing: {path}"
    _load_rejecting_duplicates(path.read_text(encoding="utf-8"))


def _first_populated_object(node: object) -> dict | None:
    """Depth-first: the first non-empty dict inside *node*."""
    if isinstance(node, dict):
        if node:
            return node
        return None
    if isinstance(node, list):
        for item in node:
            found = _first_populated_object(item)
            if found is not None:
                return found
    return None


@pytest.mark.parametrize("name", CHECKED_JSON)
def test_oracle_fires_on_a_shadowed_row(name: str) -> None:
    """Self-check against each REAL JSON data file: re-serialising its own
    row object with one key duplicated must fire — proves every
    member of the discovered universe flows through a shape the
    duplicate-rejecting loader actually polices, not one it ignores
    (e.g. rows kept in a list)."""
    path = SCRIPTS_DIR / name
    data = json.loads(path.read_text(encoding="utf-8"))
    obj = _first_populated_object(data)
    if obj is None:
        # Nothing to shadow yet (an empty baseline) — but it must at
        # least BE a keyed object so future rows are policed.
        assert isinstance(data, dict), f"{name}: not a keyed object"
        return
    key = next(iter(obj))
    shadowed = (
        "{"
        + ", ".join(f"{json.dumps(k)}: {json.dumps(v)}"
                    for k, v in obj.items())
        + f", {json.dumps(key)}: {json.dumps(obj[key])}"
        + "}"
    )
    with pytest.raises(DuplicateKeyError):
        _load_rejecting_duplicates(shadowed)


def test_oracle_fires_on_duplicate_key() -> None:
    """The oracle itself can fail: a shadowing duplicate is detected."""
    shadowing = '{"a::LIST": {"count": 1, "reviewed": "x"}, "a::LIST": {"count": 1}}'
    with pytest.raises(DuplicateKeyError):
        _load_rejecting_duplicates(shadowing)


def test_oracle_fires_on_nested_duplicate_key() -> None:
    nested = '{"row": {"note": "n", "note": "shadow"}}'
    with pytest.raises(DuplicateKeyError):
        _load_rejecting_duplicates(nested)
