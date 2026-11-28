"""Tests for the shared evidence-feed recorder
(:mod:`core.llm.scorecard.feed`). The package feeds (cve_diff /
cve_env ``infra/scorecard.py``) keep their adjudication policies; the
recording substrate is pinned here once.
"""

from __future__ import annotations

from core.llm.scorecard.feed import record_adjudicated_event


def test_records_event_into_named_cell(tmp_path):
    from core.llm.scorecard.scorecard import ModelScorecard

    path = tmp_path / "llm_scorecard.json"
    sc = ModelScorecard(path)
    assert record_adjudicated_event(
        "pkg:feed-test", "model-x", "correct", scorecard=sc, context="CVE-0",
    )
    raw = path.read_text()
    assert "pkg:feed-test" in raw
    assert "tool_evidence" in raw
    assert "model-x" in raw


def test_records_incorrect_outcome(tmp_path):
    from core.llm.scorecard.scorecard import ModelScorecard

    path = tmp_path / "llm_scorecard.json"
    sc = ModelScorecard(path)
    assert record_adjudicated_event(
        "pkg:feed-test", "model-y", "incorrect", scorecard=sc,
    )
    assert '"incorrect": 1' in path.read_text()


def test_missing_model_skips_without_raising(tmp_path, monkeypatch):
    # Point the default sidecar at tmp so a bug here can never touch a
    # real file — the skip must happen before any resolution anyway.
    monkeypatch.setenv("RAPTOR_SCORECARD_PATH", str(tmp_path / "sc.json"))
    assert record_adjudicated_event("pkg:feed-test", "", "correct") is False
    assert not (tmp_path / "sc.json").exists()


def test_scorecard_errors_are_swallowed():
    class _Broken:
        def record_event(self, *a, **k):
            raise OSError("disk full")

    assert record_adjudicated_event(
        "pkg:feed-test", "m", "correct", scorecard=_Broken(), context="CVE-1",
    ) is False


def test_default_sidecar_resolved_through_env_override(tmp_path, monkeypatch):
    path = tmp_path / "isolated_scorecard.json"
    monkeypatch.setenv("RAPTOR_SCORECARD_PATH", str(path))
    assert record_adjudicated_event("pkg:feed-test", "m-z", "correct")
    assert path.exists()
    assert "pkg:feed-test" in path.read_text()
