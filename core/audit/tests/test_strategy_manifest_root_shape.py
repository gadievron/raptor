"""Non-object run manifests cannot supply strategy-history target identity."""

import json
from pathlib import Path

import pytest

from core.audit import strategy_stats


@pytest.fixture(autouse=True)
def original_module_origin():
    expected = Path(__file__).resolve().parents[1] / "strategy_stats.py"
    assert Path(strategy_stats.__file__).resolve() == expected


def _history(root, name, manifest):
    sibling = root / name
    sibling.mkdir()
    row = {"action": "orchestrator_review", "status": "finding",
           "strategies": ["general"]}
    (sibling / ".audit-log.jsonl").write_text(json.dumps(row) + "\n", encoding="utf-8")
    (sibling / ".raptor-run.json").write_text(json.dumps(manifest), encoding="utf-8")
    return sibling


@pytest.mark.parametrize("manifest", [[], "text", 7, True])
def test_filtered_discovery_declines_nonobject_roots(tmp_path, manifest):
    _history(tmp_path, "prior", manifest)
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=tmp_path / "target",
    ) == []


def test_target_looking_object_in_array_is_not_a_manifest(tmp_path):
    target = tmp_path / "target"
    _history(tmp_path, "prior", [{"target_path": str(target)}])
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=target,
    ) == []


def test_null_manifest_remains_unavailable(tmp_path):
    _history(tmp_path, "prior", None)
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=tmp_path / "target",
    ) == []


@pytest.mark.parametrize("field", ["target_path", "target"])
def test_object_identity_preserves_canonical_and_legacy_fields(tmp_path, field):
    target = tmp_path / "target"
    sibling = _history(tmp_path, "prior", {field: str(target)})
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=target,
    ) == [sibling]


def test_nonobject_sibling_does_not_abort_valid_history(tmp_path):
    target = tmp_path / "target"
    _history(tmp_path, "invalid", [])
    _history(tmp_path, "valid", {"target_path": str(target)})
    assert strategy_stats.load_strategy_weights(
        tmp_path / "current", target_path=target, min_samples=1,
    ) == {"general": 1.5}


def test_unfiltered_discovery_still_does_not_require_manifest_schema(tmp_path):
    sibling = _history(tmp_path, "prior", [])
    assert strategy_stats.find_project_log_dirs(tmp_path / "current") == [sibling]
