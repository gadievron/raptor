"""Target identity boundaries for strategy-history discovery."""

import json
from pathlib import Path

import pytest

from core.audit import strategy_stats


@pytest.fixture(autouse=True)
def original_module_origin():
    expected = Path(__file__).resolve().parents[1] / "strategy_stats.py"
    assert Path(strategy_stats.__file__).resolve() == expected


def history(root, manifest):
    sibling = root / "prior"
    sibling.mkdir()
    (sibling / ".audit-log.jsonl").write_text(
        json.dumps({"action": "orchestrator_review", "status": "finding",
                    "strategies": ["general"]}) + "\n", encoding="utf-8",
    )
    if manifest is not None:
        (sibling / ".raptor-run.json").write_text(json.dumps(manifest), encoding="utf-8")
    return sibling


@pytest.mark.parametrize("manifest", [{}, {"target_path": ""}, {"target_path": None},
                                      {"target_path": 7}, {"target_path": []}])
def test_filtered_discovery_declines_unknown_target(tmp_path, manifest):
    history(tmp_path, manifest)
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=tmp_path / "target",
    ) == []


@pytest.mark.parametrize("key", ["target_path", "target"])
def test_matching_identity_accepts_canonical_and_legacy_fields(tmp_path, key):
    target = tmp_path / "target"
    sibling = history(tmp_path, {key: str(target)})
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=target,
    ) == [sibling]


def test_equivalent_path_spelling_matches(tmp_path):
    target = tmp_path / "target"
    sibling = history(tmp_path, {"target_path": str(tmp_path / "nested" / ".." / "target")})
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=target,
    ) == [sibling]


def test_different_identity_is_declined(tmp_path):
    history(tmp_path, {"target_path": str(tmp_path / "other")})
    assert strategy_stats.find_project_log_dirs(
        tmp_path / "current", target_path=tmp_path / "target",
    ) == []


def test_unfiltered_history_still_accepts_manifestless_run(tmp_path):
    sibling = history(tmp_path, None)
    assert strategy_stats.find_project_log_dirs(tmp_path / "current") == [sibling]


def test_unknown_target_history_cannot_supply_weights(tmp_path):
    history(tmp_path, {})
    assert strategy_stats.load_strategy_weights(
        tmp_path / "current", target_path=tmp_path / "target", min_samples=1,
    ) is None
